// Behavioral regression for omni/OmniGenesisLoop: lifecycle, timing metrics,
// pause/resume window reset, metrics-disabled behavior and callback safety.
// Every check runs the real loop thread against the wall clock; no mocks.
#include "OmniGenesisLoop.hpp"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <thread>
#include <vector>

using namespace OmniGenesis;
using Clock = std::chrono::steady_clock;

static int g_failures = 0;
#define CHECK(cond, ...)                                                   \
    do {                                                                   \
        if (!(cond)) {                                                     \
            ++g_failures;                                                  \
            std::printf("FAIL %s:%d: %s :: ", __FILE__, __LINE__, #cond);  \
            std::printf(__VA_ARGS__);                                      \
            std::printf("\n");                                             \
        }                                                                  \
    } while (0)

// printf varargs: widen floats explicitly (-Wdouble-promotion).
static double D(float f) { return static_cast<double>(f); }
static void sleepMs(int ms) { std::this_thread::sleep_for(std::chrono::milliseconds(ms)); }

static double msSince(Clock::time_point t) {
    return std::chrono::duration<double, std::milli>(Clock::now() - t).count();
}

// Waits until GetCurrentFPS() becomes non-zero (first completed window).
static bool waitFirstWindow(int timeoutMs, double& elapsedMs) {
    const auto t0 = Clock::now();
    while (msSince(t0) < timeoutMs) {
        if (OmniGenesisLoop::GetCurrentFPS() > 0.0f) {
            elapsedMs = msSince(t0);
            return true;
        }
        sleepMs(2);
    }
    elapsedMs = msSince(t0);
    return false;
}

static void testNotInitialized() {
    std::printf("[case] not initialized\n");
    CHECK(!OmniGenesisLoop::IsInitialized(), "initialized at program start");
    OmniGenesisLoop::Start();
    CHECK(OmniGenesisLoop::GetState() == OmniGenesisLoopState::Stopped, "Start before Init must be a no-op");
    OmniGenesisLoop::Stop();
    OmniGenesisLoop::Pause();
    OmniGenesisLoop::Resume();
    OmniGenesisLoop::Shutdown();
    CHECK(OmniGenesisLoop::GetState() == OmniGenesisLoopState::Stopped, "control calls before Init changed state");
}

static void testStartupAndSteadyState() {
    std::printf("[case] startup and steady-state metrics\n");
    OmniGenesisLoop::Init();
    CHECK(OmniGenesisLoop::IsInitialized(), "Init() did not initialize");
    CHECK(OmniGenesisLoop::GetTargetTPS() == 60 && OmniGenesisLoop::GetMaxFPS() == 60, "default config");
    CHECK(OmniGenesisLoop::GetLastFrameTime() == 0.0f, "last frame before start = %f", D(OmniGenesisLoop::GetLastFrameTime()));
    CHECK(OmniGenesisLoop::GetAverageFrameTime() == 0.0f, "avg before start = %f", D(OmniGenesisLoop::GetAverageFrameTime()));
    CHECK(OmniGenesisLoop::GetCurrentFPS() == 0.0f && OmniGenesisLoop::GetCurrentTPS() == 0.0f, "fps/tps before start");

    OmniGenesisLoop::Start();
    CHECK(OmniGenesisLoop::IsRunning(), "not running after Start");
    sleepMs(150);
    const float last150 = OmniGenesisLoop::GetLastFrameTime();
    const float avg150 = OmniGenesisLoop::GetAverageFrameTime();
    const float fps150 = OmniGenesisLoop::GetCurrentFPS();
    std::printf("  t=150ms last=%.6f avg=%.6f fps=%.1f ticks=%lld\n", D(last150), D(avg150), D(fps150),
                (long long)OmniGenesisLoop::GetTickCount());
    CHECK(last150 > 0.005f && last150 < 0.1f, "last frame %f s", D(last150));
    CHECK(avg150 > 0.005f && avg150 < 0.1f, "running avg during first window %f s", D(avg150));
    CHECK(fps150 == 0.0f, "FPS must stay 0 until the first 1 s window completes, got %f", D(fps150));

    sleepMs(1400);
    const float tps = OmniGenesisLoop::GetCurrentTPS();
    const float fps = OmniGenesisLoop::GetCurrentFPS();
    const float avg = OmniGenesisLoop::GetAverageFrameTime();
    const long long ticks = OmniGenesisLoop::GetTickCount();
    std::printf("  t=1550ms tps=%.1f fps=%.1f avg=%.6f ticks=%lld\n", D(tps), D(fps), D(avg), ticks);
    CHECK(tps >= 40.0f && tps <= 62.0f, "TPS %f outside [40,62] for target 60", D(tps));
    CHECK(fps >= 40.0f && fps <= 62.0f, "FPS %f outside [40,62] for max 60", D(fps));
    CHECK(avg >= 1.0f / 62.0f && avg <= 1.0f / 40.0f, "window avg %f s", D(avg));
    CHECK(ticks >= 60 && ticks <= 100, "tick count %lld after ~1.55 s", ticks);

    OmniGenesisLoop::Stop();
    CHECK(OmniGenesisLoop::GetState() == OmniGenesisLoopState::Stopped, "not stopped");
    const long long ticksAtStop = OmniGenesisLoop::GetTickCount();
    sleepMs(100);
    CHECK(OmniGenesisLoop::GetTickCount() == ticksAtStop, "ticks advanced after Stop");

    // A new run starts without samples again.
    OmniGenesisLoop::Start();
    CHECK(OmniGenesisLoop::GetCurrentFPS() == 0.0f, "FPS carried over into new run");
    OmniGenesisLoop::Stop();
    OmniGenesisLoop::Shutdown();
    CHECK(!OmniGenesisLoop::IsInitialized(), "still initialized after Shutdown");
}

static void testPauseResumeWindowReset() {
    std::printf("[case] pause/resume resets the metrics window\n");
    OmniGenesisLoop::Init();
    OmniGenesisLoop::Start();
    sleepMs(300);
    CHECK(OmniGenesisLoop::GetCurrentFPS() == 0.0f, "window completed too early");
    OmniGenesisLoop::Pause();
    CHECK(OmniGenesisLoop::GetState() == OmniGenesisLoopState::Paused, "not paused");
    sleepMs(30);
    const long long ticksPaused = OmniGenesisLoop::GetTickCount();
    sleepMs(600);
    CHECK(OmniGenesisLoop::GetTickCount() == ticksPaused, "ticks advanced while paused");
    CHECK(OmniGenesisLoop::GetCurrentFPS() == 0.0f, "window completed while paused");

    OmniGenesisLoop::Resume();
    const auto resumedAt = Clock::now();
    CHECK(OmniGenesisLoop::GetState() == OmniGenesisLoopState::Running, "not running after Resume");
    double elapsed = 0.0;
    const bool got = waitFirstWindow(2500, elapsed);
    const float fps = OmniGenesisLoop::GetCurrentFPS();
    const float tps = OmniGenesisLoop::GetCurrentTPS();
    std::printf("  first window after resume: after %.1f ms fps=%.1f tps=%.1f avg=%.6f\n", elapsed, D(fps), D(tps),
                D(OmniGenesisLoop::GetAverageFrameTime()));
    // Without the reset, the window opened at Start closes ~100 ms after resume
    // with only ~24 frames counted (pause time included).
    CHECK(got, "no window completed within 2.5 s of resume");
    CHECK(elapsed >= 950.0, "window closed %.1f ms after resume: pause time leaked into the window", elapsed);
    CHECK(fps >= 40.0f && tps >= 40.0f, "post-resume window fps=%f tps=%f", D(fps), D(tps));

    // The first update after resume must not include the paused time.
    std::atomic<float> maxDelta{0.0f};
    OmniGenesisLoop::RegisterUpdateCallback([&](float dt) {
        float prev = maxDelta.load();
        while (dt > prev && !maxDelta.compare_exchange_weak(prev, dt)) {}
    });
    OmniGenesisLoop::Pause();
    sleepMs(400);
    maxDelta = 0.0f;
    OmniGenesisLoop::Resume();
    sleepMs(200);
    std::printf("  max update delta after 400 ms pause: %.6f s (resume after %.1f ms)\n", D(maxDelta.load()),
                msSince(resumedAt));
    CHECK(maxDelta.load() > 0.0f && maxDelta.load() < 0.1f, "update delta %f s includes pause", D(maxDelta.load()));
    OmniGenesisLoop::Shutdown();
}

static void testMetricsDisabled() {
    std::printf("[case] enableMetrics=false\n");
    OmniGenesisLoop::Config cfg;
    cfg.enableMetrics = false;
    OmniGenesisLoop::Init(cfg);
    std::atomic<int> renders{0};
    OmniGenesisLoop::RegisterRenderCallback([&] { renders++; });
    OmniGenesisLoop::Start();
    sleepMs(1300);
    const long long ticks = OmniGenesisLoop::GetTickCount();
    std::printf("  ticks=%lld renders=%d last=%f avg=%f fps=%f tps=%f\n", ticks, renders.load(),
                D(OmniGenesisLoop::GetLastFrameTime()), D(OmniGenesisLoop::GetAverageFrameTime()),
                D(OmniGenesisLoop::GetCurrentFPS()), D(OmniGenesisLoop::GetCurrentTPS()));
    CHECK(ticks > 30 && renders.load() > 30, "loop must still tick and render with metrics off");
    CHECK(OmniGenesisLoop::GetLastFrameTime() == 0.0f, "last frame published with metrics off");
    CHECK(OmniGenesisLoop::GetAverageFrameTime() == 0.0f, "avg published with metrics off");
    CHECK(OmniGenesisLoop::GetCurrentFPS() == 0.0f && OmniGenesisLoop::GetCurrentTPS() == 0.0f,
          "fps/tps published with metrics off");
    OmniGenesisLoop::Shutdown();
}

static void testRepeatedLifecycle() {
    std::printf("[case] repeated Init/Start/Pause/Resume/Stop/Shutdown\n");
    for (int cycle = 0; cycle < 25; ++cycle) {
        OmniGenesisLoop::Config cfg;
        cfg.targetTPS = 120;
        cfg.maxFPS = 120;
        OmniGenesisLoop::Init(cfg);
        OmniGenesisLoop::Init();  // second Init must not replace the config
        CHECK(OmniGenesisLoop::GetTargetTPS() == 120, "cycle %d: re-Init replaced config", cycle);
        std::atomic<int> ticks{0};
        OmniGenesisLoop::RegisterTickCallback([&](int64_t) { ticks++; });
        OmniGenesisLoop::Start();
        OmniGenesisLoop::Start();  // no-op while running
        sleepMs(30);
        OmniGenesisLoop::Pause();
        CHECK(OmniGenesisLoop::GetState() == OmniGenesisLoopState::Paused, "cycle %d: pause", cycle);
        OmniGenesisLoop::Pause();
        OmniGenesisLoop::Resume();
        CHECK(OmniGenesisLoop::GetState() == OmniGenesisLoopState::Running, "cycle %d: resume", cycle);
        OmniGenesisLoop::Resume();
        sleepMs(30);
        if (cycle % 2) OmniGenesisLoop::Pause();  // Stop while paused on odd cycles
        OmniGenesisLoop::Stop();
        CHECK(OmniGenesisLoop::GetState() == OmniGenesisLoopState::Stopped, "cycle %d: stop", cycle);
        OmniGenesisLoop::Stop();
        CHECK(ticks.load() > 0, "cycle %d: no ticks", cycle);
        OmniGenesisLoop::Shutdown();
        CHECK(!OmniGenesisLoop::IsInitialized(), "cycle %d: shutdown", cycle);
        OmniGenesisLoop::Shutdown();
    }
}

static void testConcurrentCallbacksDuringShutdown() {
    std::printf("[case] concurrent callbacks during shutdown\n");
    for (int round = 0; round < 10; ++round) {
        OmniGenesisLoop::Config cfg;
        cfg.targetTPS = 240;
        cfg.maxFPS = 240;
        OmniGenesisLoop::Init(cfg);
        std::atomic<int> calls{0};
        std::atomic<bool> inShutdown{false};
        std::atomic<int> callsAfterShutdown{0};
        auto body = [&] {
            calls++;
            if (inShutdown.load()) callsAfterShutdown++;
            std::this_thread::sleep_for(std::chrono::microseconds(200));
        };
        OmniGenesisLoop::RegisterTickCallback([&](int64_t) { body(); });
        OmniGenesisLoop::RegisterUpdateCallback([&](float) { body(); });
        OmniGenesisLoop::RegisterRenderCallback([&] {
            body();
            // Re-entrant registration from inside a callback must not deadlock.
            if (calls.load() == 30) OmniGenesisLoop::RegisterRenderCallback([&] { calls++; });
        });
        OmniGenesisLoop::Start();

        std::atomic<bool> stopRegistrar{false};
        std::thread registrar([&] {
            while (!stopRegistrar.load()) {
                OmniGenesisLoop::RegisterUpdateCallback([&](float) { body(); });
                (void)OmniGenesisLoop::GetCurrentFPS();
                (void)OmniGenesisLoop::IsInitialized();
                std::this_thread::sleep_for(std::chrono::microseconds(300));
            }
        });
        std::thread pauser([&] {
            for (int i = 0; i < 20; ++i) {
                OmniGenesisLoop::Pause();
                OmniGenesisLoop::Resume();
                std::this_thread::sleep_for(std::chrono::microseconds(500));
            }
        });
        sleepMs(60);
        OmniGenesisLoop::Shutdown();
        inShutdown = true;
        const int callsAtShutdown = calls.load();
        pauser.join();
        stopRegistrar = true;
        registrar.join();
        sleepMs(30);
        CHECK(calls.load() == callsAtShutdown, "round %d: %d callbacks ran after Shutdown returned", round,
              calls.load() - callsAtShutdown);
        CHECK(callsAfterShutdown.load() == 0, "round %d: callback observed post-shutdown", round);
        CHECK(OmniGenesisLoop::GetState() == OmniGenesisLoopState::Stopped, "round %d: state", round);
        CHECK(callsAtShutdown > 0, "round %d: no callbacks ran", round);
        // Callbacks registered by the racing thread after Shutdown are cleared by the next Shutdown.
        OmniGenesisLoop::UnregisterAllCallbacks();
    }
}

static void testStopFromCallback() {
    std::printf("[case] Stop()/Shutdown() requested from a loop callback\n");
    OmniGenesisLoop::Init();
    std::atomic<int> ticks{0};
    OmniGenesisLoop::RegisterTickCallback([&](int64_t n) {
        ticks++;
        if (n == 5) OmniGenesisLoop::Stop();
    });
    OmniGenesisLoop::Start();
    sleepMs(300);
    CHECK(ticks.load() == 5, "loop kept ticking after in-callback Stop: %d", ticks.load());
    CHECK(OmniGenesisLoop::GetState() == OmniGenesisLoopState::Stopping, "state %d", (int)OmniGenesisLoop::GetState());
    OmniGenesisLoop::Stop();  // joins the finished thread
    CHECK(OmniGenesisLoop::GetState() == OmniGenesisLoopState::Stopped, "not stopped after outer Stop");

    // Restart after an in-callback stop without an outer Stop: Start reaps it.
    ticks = 0;
    OmniGenesisLoop::Start();
    sleepMs(300);
    CHECK(OmniGenesisLoop::GetState() == OmniGenesisLoopState::Stopping, "second in-callback stop");
    // Deterministic in-callback Shutdown: swap in the shutdown callback while
    // the loop is still Stopping (its thread has exited and is only waiting to
    // be joined), i.e. before the restart. Start() then resets the tick count
    // to 0, so the new run's ticks are numbered 1, 2, 3, ... and tick 3 cannot
    // be missed. No clock or tick hook exists in the public API; this ordering
    // makes the exact-count assertion below independent of wall-clock timing.
    OmniGenesisLoop::UnregisterAllCallbacks();
    std::atomic<int> shutdownCallbackCalls{0};
    std::atomic<int64_t> shutdownTick{-1};
    OmniGenesisLoop::RegisterTickCallback([&](int64_t n) {
        shutdownCallbackCalls.fetch_add(1);
        if (n == 3 && shutdownTick.load() < 0) {
            shutdownTick.store(n);
            OmniGenesisLoop::Shutdown();
        }
    });
    OmniGenesisLoop::Start();
    CHECK(OmniGenesisLoop::IsRunning(), "Start did not restart after reaping");
    sleepMs(300);
    const int calls = shutdownCallbackCalls.load();
    const long long total = static_cast<long long>(OmniGenesisLoop::GetTickCount());
    std::printf("  in-callback Shutdown: callback tick=%lld callback calls=%d tick count=%lld\n",
                static_cast<long long>(shutdownTick.load()), calls, total);
    CHECK(!OmniGenesisLoop::IsInitialized(), "in-callback Shutdown did not deinitialize");
    CHECK(shutdownTick.load() == 3, "Shutdown requested on tick %lld, expected 3",
          static_cast<long long>(shutdownTick.load()));
    // Bounded on both sides: exactly 3 callback invocations and exactly 3 ticks.
    // Lower bound 3: fewer means the callback never reached tick 3 (Shutdown not
    // requested). Upper bound 3: more means the loop kept ticking after the
    // in-callback Shutdown. The bound does not depend on TPS or timer jitter:
    // the loop re-checks its state before every tick, and 300 ms allows >= 9
    // ticks even at the ~32 TPS seen on MSVC before the high-resolution timer fix.
    CHECK(calls == 3, "shutdown callback ran %d times, expected exactly 3", calls);
    CHECK(total == 3, "tick count %lld after in-callback Shutdown, expected exactly 3", total);
    OmniGenesisLoop::Shutdown();  // joins the thread left by the in-callback shutdown
    CHECK(OmniGenesisLoop::GetState() == OmniGenesisLoopState::Stopped, "not stopped after outer Shutdown");
}


// Stress: one thread toggles Pause/Resume and the runtime metric/config setters
// while another hammers every getter. Under TSan this proves the shared state is
// synchronised. enableMetrics has no runtime setter in the public API, so it is
// toggled through Shutdown()/Init(cfg) cycles in the second phase.
static void testPauseResumeGetterStress() {
    std::printf("[case] stress: pause/resume + setters vs getters\n");
    OmniGenesisLoop::Config cfg;
    cfg.targetTPS = 240;
    cfg.maxFPS = 240;
    OmniGenesisLoop::Init(cfg);
    std::atomic<int> callbacks{0};
    OmniGenesisLoop::RegisterUpdateCallback([&](float dt) {
        if (dt >= 0.0f) callbacks++;
    });
    OmniGenesisLoop::Start();

    std::atomic<bool> stop{false};
    std::atomic<long long> getterReads{0};
    std::atomic<int> badReads{0};
    std::thread getters([&] {
        while (!stop.load()) {
            const float tps = OmniGenesisLoop::GetCurrentTPS();
            const float fps = OmniGenesisLoop::GetCurrentFPS();
            const float avg = OmniGenesisLoop::GetAverageFrameTime();
            const float last = OmniGenesisLoop::GetLastFrameTime();
            const int target = OmniGenesisLoop::GetTargetTPS();
            const int maxFps = OmniGenesisLoop::GetMaxFPS();
            (void)OmniGenesisLoop::IsFrameLimitingEnabled();
            (void)OmniGenesisLoop::GetTickCount();
            (void)OmniGenesisLoop::GetState();
            (void)OmniGenesisLoop::IsRunning();
            (void)OmniGenesisLoop::IsInitialized();
            if (tps < 0 || fps < 0 || avg < 0 || last < 0 || avg > 5.0f || last > 5.0f || target < 1 || maxFps < 1)
                badReads++;
            getterReads++;
        }
    });
    std::thread toggler([&] {
        for (int i = 0; i < 400; ++i) {
            OmniGenesisLoop::Pause();
            OmniGenesisLoop::SetMaxFPS(i % 2 ? 120 : 240);
            OmniGenesisLoop::EnableFrameLimiting(i % 3 != 0);
            OmniGenesisLoop::Resume();
            OmniGenesisLoop::SetTargetTPS(i % 2 ? 120 : 240);
            std::this_thread::sleep_for(std::chrono::microseconds(1500));
        }
    });
    toggler.join();

    // Ticks must not advance while paused (after any in-flight tick completes).
    OmniGenesisLoop::Pause();
    sleepMs(40);
    const long long pausedTicks = OmniGenesisLoop::GetTickCount();
    const int pausedCallbacks = callbacks.load();
    sleepMs(250);
    CHECK(OmniGenesisLoop::GetTickCount() == pausedTicks, "ticks advanced while paused: %lld -> %lld", pausedTicks,
          (long long)OmniGenesisLoop::GetTickCount());
    CHECK(callbacks.load() == pausedCallbacks, "update callbacks ran while paused");
    OmniGenesisLoop::Resume();
    sleepMs(60);
    CHECK(OmniGenesisLoop::GetTickCount() > pausedTicks, "ticks did not resume");
    OmniGenesisLoop::Shutdown();

    // Phase 2: toggle enableMetrics through re-initialisation while getters run.
    for (int i = 0; i < 12; ++i) {
        OmniGenesisLoop::Config c2;
        c2.targetTPS = 240;
        c2.maxFPS = 240;
        c2.enableMetrics = (i % 2 == 0);
        OmniGenesisLoop::Init(c2);
        OmniGenesisLoop::Start();
        sleepMs(40);
        OmniGenesisLoop::Pause();
        OmniGenesisLoop::Resume();
        sleepMs(20);
        if (!c2.enableMetrics) {
            CHECK(OmniGenesisLoop::GetLastFrameTime() == 0.0f && OmniGenesisLoop::GetAverageFrameTime() == 0.0f,
                  "iteration %d: metrics published while disabled", i);
        } else {
            CHECK(OmniGenesisLoop::GetLastFrameTime() > 0.0f, "iteration %d: no last frame while enabled", i);
        }
        OmniGenesisLoop::Shutdown();
    }
    stop = true;
    getters.join();
    std::printf("  getter reads=%lld bad=%d callbacks=%d\n", getterReads.load(), badReads.load(), callbacks.load());
    CHECK(badReads.load() == 0, "%d invalid getter reads", badReads.load());
    CHECK(getterReads.load() > 1000, "getter thread barely ran");
}

int main() {
    const auto t0 = Clock::now();
    testNotInitialized();
    testStartupAndSteadyState();
    testPauseResumeWindowReset();
    testMetricsDisabled();
    testRepeatedLifecycle();
    testConcurrentCallbacksDuringShutdown();
    testStopFromCallback();
    testPauseResumeGetterStress();
    std::printf("omni_genesis_loop_behavior_test: %s (%d failures, %.0f ms)\n", g_failures ? "FAIL" : "PASS",
                g_failures, msSince(t0));
    return g_failures ? 1 : 0;
}
