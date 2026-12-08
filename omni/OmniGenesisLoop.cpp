#include "OmniGenesisLoop.hpp"
#include <algorithm>
#include <condition_variable>
#include <cstdint>
#include <thread>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace OmniGenesis {

// Static member definitions
bool OmniGenesisLoop::s_initialized = false;
std::atomic<OmniGenesisLoopState> OmniGenesisLoop::s_state{OmniGenesisLoopState::Stopped};
std::unique_ptr<std::thread> OmniGenesisLoop::s_loopThread;
OmniGenesisLoop::Config OmniGenesisLoop::s_config;

std::mutex OmniGenesisLoop::s_callbackMutex;
std::vector<OmniGenesisTickCallback> OmniGenesisLoop::s_tickCallbacks;
std::vector<OmniGenesisUpdateCallback> OmniGenesisLoop::s_updateCallbacks;
std::vector<OmniGenesisRenderCallback> OmniGenesisLoop::s_renderCallbacks;

std::atomic<int64_t> OmniGenesisLoop::s_tickCount{0};
std::atomic<float> OmniGenesisLoop::s_currentTPS{0.0f};
std::atomic<float> OmniGenesisLoop::s_currentFPS{0.0f};
std::atomic<float> OmniGenesisLoop::s_averageFrameTime{0.0f};
std::atomic<float> OmniGenesisLoop::s_lastFrameTime{0.0f};
std::chrono::steady_clock::time_point OmniGenesisLoop::s_lastTickTime;
std::chrono::steady_clock::time_point OmniGenesisLoop::s_lastFrameTimestamp;
std::mutex OmniGenesisLoop::s_metricsMutex;

namespace {

// Serialises Init/Shutdown/Start/Stop. It is never held while the loop thread is
// joined or while callbacks run, so callbacks may call any public function.
std::mutex g_lifecycleMutex;
// Signalled whenever s_state becomes Stopped after a join.
std::condition_variable g_stoppedCv;
// Bumped by Resume() before the state returns to Running; the loop thread
// restarts its timing window (elapsed time, frame and tick counters) on change.
std::atomic<std::uint64_t> g_resumeEpoch{0};
// Id of the running loop thread (default id when none). Lets Stop() requested
// from inside a callback avoid joining its own thread.
std::atomic<std::thread::id> g_loopThreadId{};

bool OnLoopThread() {
    return g_loopThreadId.load(std::memory_order_acquire) == std::this_thread::get_id();
}

#ifdef _WIN32
// MSVC's std::this_thread::sleep_for rounds short waits up to the ~15.6 ms
// system timer tick, so the loop's idle wait turned a 60 TPS target into ~32.
// A high-resolution waitable timer (Windows 10 1803+) waits with ~0.5 ms
// granularity without changing the global timer resolution. One timer per
// thread; falls back to sleep_for if the timer cannot be created.
class HighResolutionTimer {
public:
    HighResolutionTimer() {
#ifndef CREATE_WAITABLE_TIMER_HIGH_RESOLUTION
#define CREATE_WAITABLE_TIMER_HIGH_RESOLUTION 0x00000002
#endif
        m_handle =
            ::CreateWaitableTimerExW(nullptr, nullptr, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
    }
    ~HighResolutionTimer() {
        if (m_handle) CloseHandle(m_handle);
    }
    HighResolutionTimer(const HighResolutionTimer&) = delete;
    HighResolutionTimer& operator=(const HighResolutionTimer&) = delete;
    HANDLE get() const { return m_handle; }

private:
    HANDLE m_handle = nullptr;
};
#endif

template <class Rep, class Period>
void PreciseSleepFor(std::chrono::duration<Rep, Period> d) {
    if (d <= std::chrono::duration<Rep, Period>::zero()) return;
#ifdef _WIN32
    thread_local HighResolutionTimer timer;
    if (timer.get()) {
        const auto hundredNs = std::chrono::duration_cast<std::chrono::nanoseconds>(d).count() / 100;
        LARGE_INTEGER due;
        due.QuadPart = -static_cast<LONGLONG>(hundredNs > 0 ? hundredNs : 1);  // relative
        if (SetWaitableTimer(timer.get(), &due, 0, nullptr, nullptr, FALSE)) {
            WaitForSingleObject(timer.get(), INFINITE);
            return;
        }
    }
#endif
    std::this_thread::sleep_for(d);
}
} // namespace

// Joins a loop thread whose stop was requested (state Stopping) and publishes
// Stopped. Called with g_lifecycleMutex held via `lk`; the lock is released
// while joining so the exiting thread's callbacks can still use the API.
static void JoinStoppingLoop(std::unique_lock<std::mutex>& lk,
                             std::atomic<OmniGenesisLoopState>& state,
                             std::unique_ptr<std::thread>& thread) {
    while (state.load() == OmniGenesisLoopState::Stopping) {
        if (thread) {
            std::unique_ptr<std::thread> joining = std::move(thread);
            lk.unlock();
            if (joining->joinable()) joining->join();
            lk.lock();
            state.store(OmniGenesisLoopState::Stopped);
            g_stoppedCv.notify_all();
        } else {
            // Another caller owns the join; wait for it to publish Stopped.
            g_stoppedCv.wait(lk, [&] { return state.load() != OmniGenesisLoopState::Stopping; });
        }
    }
}

void OmniGenesisLoop::Init(const Config& config) {
    std::lock_guard<std::mutex> lk(g_lifecycleMutex);
    if (s_initialized) return;
    {
        std::lock_guard<std::mutex> cfg(s_metricsMutex);
        s_config = config;
    }
    s_initialized = true;
    if (!s_loopThread) s_state = OmniGenesisLoopState::Stopped;
}

void OmniGenesisLoop::Shutdown() {
    {
        std::lock_guard<std::mutex> lk(g_lifecycleMutex);
        if (!s_initialized) {
            // A stop requested from a callback may still need its thread joined.
            if (s_state.load() != OmniGenesisLoopState::Stopping) return;
        }
    }
    Stop();
    UnregisterAllCallbacks();
    std::lock_guard<std::mutex> lk(g_lifecycleMutex);
    s_initialized = false;
}

bool OmniGenesisLoop::IsInitialized() {
    std::lock_guard<std::mutex> lk(g_lifecycleMutex);
    return s_initialized;
}

bool OmniGenesisLoop::IsRunning() {
    return s_state == OmniGenesisLoopState::Running;
}

void OmniGenesisLoop::Start() {
    std::unique_lock<std::mutex> lk(g_lifecycleMutex);
    if (OnLoopThread()) return;  // the loop is already running on this thread
    if (s_state.load() == OmniGenesisLoopState::Stopping) {
        JoinStoppingLoop(lk, s_state, s_loopThread);
    }
    if (!s_initialized || s_state != OmniGenesisLoopState::Stopped) return;

    // A new run has no samples yet: metrics read 0 until frames are measured.
    s_tickCount = 0;
    s_currentTPS.store(0.0f, std::memory_order_release);
    s_currentFPS.store(0.0f, std::memory_order_release);
    s_averageFrameTime.store(0.0f, std::memory_order_release);
    s_lastFrameTime.store(0.0f, std::memory_order_release);
    s_lastTickTime = std::chrono::steady_clock::now();
    s_lastFrameTimestamp = s_lastTickTime;

    s_state = OmniGenesisLoopState::Starting;
    try {
        s_loopThread = std::make_unique<std::thread>(LoopThreadFunc);
    } catch (...) {
        s_state = OmniGenesisLoopState::Stopped;
        throw;
    }
    // A callback may already have requested Stop(); never overwrite that.
    OmniGenesisLoopState expected = OmniGenesisLoopState::Starting;
    s_state.compare_exchange_strong(expected, OmniGenesisLoopState::Running);
}

void OmniGenesisLoop::Stop() {
    std::unique_lock<std::mutex> lk(g_lifecycleMutex);
    const OmniGenesisLoopState st = s_state.load();
    if (st == OmniGenesisLoopState::Stopped) return;
    if (!s_initialized && st != OmniGenesisLoopState::Stopping) return;

    s_state = OmniGenesisLoopState::Stopping;
    if (OnLoopThread()) {
        // Called from a loop callback: the thread cannot join itself. It exits
        // after the current iteration; the next Stop/Start/Shutdown from another
        // thread joins it and publishes Stopped.
        return;
    }
    JoinStoppingLoop(lk, s_state, s_loopThread);
}

void OmniGenesisLoop::Pause() {
    OmniGenesisLoopState expected = OmniGenesisLoopState::Running;
    s_state.compare_exchange_strong(expected, OmniGenesisLoopState::Paused);
}

void OmniGenesisLoop::Resume() {
    if (s_state.load() != OmniGenesisLoopState::Paused) return;
    // Publish the window reset before the loop can observe Running again.
    g_resumeEpoch.fetch_add(1, std::memory_order_acq_rel);
    OmniGenesisLoopState expected = OmniGenesisLoopState::Paused;
    s_state.compare_exchange_strong(expected, OmniGenesisLoopState::Running);
}

OmniGenesisLoopState OmniGenesisLoop::GetState() {
    return s_state;
}

void OmniGenesisLoop::RegisterTickCallback(const OmniGenesisTickCallback& callback) {
    std::lock_guard<std::mutex> lock(s_callbackMutex);
    s_tickCallbacks.push_back(callback);
}

void OmniGenesisLoop::RegisterUpdateCallback(const OmniGenesisUpdateCallback& callback) {
    std::lock_guard<std::mutex> lock(s_callbackMutex);
    s_updateCallbacks.push_back(callback);
}

void OmniGenesisLoop::RegisterRenderCallback(const OmniGenesisRenderCallback& callback) {
    std::lock_guard<std::mutex> lock(s_callbackMutex);
    s_renderCallbacks.push_back(callback);
}

void OmniGenesisLoop::UnregisterAllCallbacks() {
    std::lock_guard<std::mutex> lock(s_callbackMutex);
    s_tickCallbacks.clear();
    s_updateCallbacks.clear();
    s_renderCallbacks.clear();
}

float OmniGenesisLoop::GetCurrentTPS() {
    return s_currentTPS.load(std::memory_order_acquire);
}

float OmniGenesisLoop::GetCurrentFPS() {
    return s_currentFPS.load(std::memory_order_acquire);
}

int64_t OmniGenesisLoop::GetTickCount() {
    return s_tickCount.load();
}

float OmniGenesisLoop::GetAverageFrameTime() {
    return s_averageFrameTime.load(std::memory_order_acquire);
}

float OmniGenesisLoop::GetLastFrameTime() {
    return s_lastFrameTime.load(std::memory_order_acquire);
}

void OmniGenesisLoop::SetTargetTPS(int tps) {
    std::lock_guard<std::mutex> lk(s_metricsMutex);
    s_config.targetTPS = std::max(1, tps);
}

int OmniGenesisLoop::GetTargetTPS() {
    std::lock_guard<std::mutex> lk(s_metricsMutex);
    return s_config.targetTPS;
}

void OmniGenesisLoop::SetMaxFPS(int fps) {
    std::lock_guard<std::mutex> lk(s_metricsMutex);
    s_config.maxFPS = std::max(1, fps);
}

int OmniGenesisLoop::GetMaxFPS() {
    std::lock_guard<std::mutex> lk(s_metricsMutex);
    return s_config.maxFPS;
}

void OmniGenesisLoop::EnableFrameLimiting(bool enable) {
    std::lock_guard<std::mutex> lk(s_metricsMutex);
    s_config.enableFrameLimiting = enable;
}

bool OmniGenesisLoop::IsFrameLimitingEnabled() {
    std::lock_guard<std::mutex> lk(s_metricsMutex);
    return s_config.enableFrameLimiting;
}

void OmniGenesisLoop::LoopThreadFunc() {
    using namespace std::chrono;

    g_loopThreadId.store(std::this_thread::get_id(), std::memory_order_release);

    // Configuration is shared with the setters; take a consistent snapshot.
    auto snapshotConfig = [] {
        std::lock_guard<std::mutex> lk(s_metricsMutex);
        return s_config;
    };

    Config cfg = snapshotConfig();
    const auto tickInterval = duration<double>(1.0 / cfg.targetTPS);
    auto lastTick = steady_clock::now();
    auto lastFrame = lastTick;
    auto lastMetricsUpdate = lastTick;

    int tickCountThisSecond = 0;
    int frameCountThisSecond = 0;
    double frameTimeAccumSeconds = 0.0;
    // False until the first full metrics window of this run has completed;
    // until then the average is the mean of the frames measured so far.
    bool windowCompleted = false;
    std::uint64_t seenResumeEpoch = g_resumeEpoch.load(std::memory_order_acquire);

    while (s_state != OmniGenesisLoopState::Stopping) {
        if (s_state == OmniGenesisLoopState::Paused) {
            PreciseSleepFor(milliseconds(10));
            continue;
        }

        const std::uint64_t resumeEpoch = g_resumeEpoch.load(std::memory_order_acquire);
        if (resumeEpoch != seenResumeEpoch) {
            // Resumed: time spent paused belongs to no window.
            seenResumeEpoch = resumeEpoch;
            const auto resumedAt = steady_clock::now();
            lastTick = resumedAt;
            lastFrame = resumedAt;
            lastMetricsUpdate = resumedAt;
            tickCountThisSecond = 0;
            frameCountThisSecond = 0;
            frameTimeAccumSeconds = 0.0;
            s_lastTickTime = resumedAt;
            s_lastFrameTimestamp = resumedAt;
        }

        cfg = snapshotConfig();
        auto now = steady_clock::now();

        // Tick processing
        if (now - lastTick >= tickInterval) {
            auto deltaTime = duration<float>(now - lastTick).count();
            lastTick = now;

            s_tickCount++;
            tickCountThisSecond++;

            NotifyTickCallbacks(s_tickCount.load());
            NotifyUpdateCallbacks(deltaTime);

            // Frame limiting
            if (cfg.enableFrameLimiting) {
                auto frameInterval = duration<double>(1.0 / cfg.maxFPS);
                if (now - lastFrame < frameInterval) {
                    PreciseSleepFor(frameInterval - (now - lastFrame));
                    now = steady_clock::now();
                }
            }

            NotifyRenderCallbacks();
            frameCountThisSecond++;
            if (cfg.enableMetrics) {
                const float deltaSeconds = duration<float>(now - s_lastFrameTimestamp).count();
                s_lastFrameTime.store(deltaSeconds, std::memory_order_release);
                frameTimeAccumSeconds += static_cast<double>(deltaSeconds);
                if (!windowCompleted) {
                    s_averageFrameTime.store(static_cast<float>(frameTimeAccumSeconds / frameCountThisSecond),
                                             std::memory_order_release);
                }
            }
            s_lastFrameTimestamp = now;
            lastFrame = now;

            // Metrics update
            if (cfg.enableMetrics && now - lastMetricsUpdate >= seconds(1)) {
                s_currentTPS.store(static_cast<float>(tickCountThisSecond), std::memory_order_release);
                s_currentFPS.store(static_cast<float>(frameCountThisSecond), std::memory_order_release);
                if (frameCountThisSecond > 0) {
                    s_averageFrameTime.store(static_cast<float>(frameTimeAccumSeconds / frameCountThisSecond),
                                             std::memory_order_release);
                }
                windowCompleted = true;
                tickCountThisSecond = 0;
                frameCountThisSecond = 0;
                frameTimeAccumSeconds = 0.0;
                lastMetricsUpdate = now;
            }
        }

        // Small sleep to prevent busy-waiting
        PreciseSleepFor(microseconds(100));
    }

    g_loopThreadId.store(std::thread::id{}, std::memory_order_release);
}

// Callbacks are copied under the lock and invoked outside it, so a callback may
// register callbacks or call UnregisterAllCallbacks() without deadlocking.
void OmniGenesisLoop::NotifyTickCallbacks(int64_t tickCount) {
    std::vector<OmniGenesisTickCallback> callbacks;
    {
        std::lock_guard<std::mutex> lock(s_callbackMutex);
        callbacks = s_tickCallbacks;
    }
    for (auto& callback : callbacks) {
        if (callback) callback(tickCount);
    }
}

void OmniGenesisLoop::NotifyUpdateCallbacks(float deltaTime) {
    std::vector<OmniGenesisUpdateCallback> callbacks;
    {
        std::lock_guard<std::mutex> lock(s_callbackMutex);
        callbacks = s_updateCallbacks;
    }
    for (auto& callback : callbacks) {
        if (callback) callback(deltaTime);
    }
}

void OmniGenesisLoop::NotifyRenderCallbacks() {
    std::vector<OmniGenesisRenderCallback> callbacks;
    {
        std::lock_guard<std::mutex> lock(s_callbackMutex);
        callbacks = s_renderCallbacks;
    }
    for (auto& callback : callbacks) {
        if (callback) callback();
    }
}

} // namespace OmniGenesis
