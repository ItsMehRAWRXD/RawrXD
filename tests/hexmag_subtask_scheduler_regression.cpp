// ============================================================================
// hexmag_subtask_scheduler_regression.cpp
//
// Standalone headless regression test for src/agentic/HexMagSubtaskScheduler.hpp,
// the scheduling core of HexMagSwarmOrchestrator::executeParallelAgents.
// Standard library only. Build/run (Linux, ThreadSanitizer):
//
//   g++ -std=c++17 -O1 -g -fsanitize=thread -Isrc/agentic
//       tests/hexmag_subtask_scheduler_regression.cpp -o hexmag_subtask_scheduler_regression
//       -pthread && ./hexmag_subtask_scheduler_regression
//
// Regressions covered (all were defects of the previous inline loop):
//   * a launch rejected by the launcher made `launched - complete.size()`
//     (size_t) underflow, so nothing else was ever launched and the loop spun
//     forever                                       -> rejection_terminates
//   * a subtask blocked by a failed prerequisite pushed a duplicate error on
//     every 5 ms iteration and was never resolved   -> blocked_reported_once
//   * cyclic / invalid dependencies                 -> cycle_terminates, invalid_dependency
//   * negative dependency indices cast to size_t    -> invalid_dependency
// Every scenario runs under a watchdog: a hang fails the run (exit 2).
// ============================================================================
#include "HexMagSubtaskScheduler.hpp"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <mutex>
#include <set>
#include <unistd.h>

using namespace RawrXD::HexMag;
using namespace std::chrono_literals;

static int g_failures = 0;
#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::fprintf(stderr, "  CHECK FAILED %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            ++g_failures;                                                        \
        }                                                                        \
    } while (0)

template <class F>
static void run_test(const char* name, F body) {
    std::printf("[ RUN  ] %s\n", name);
    std::fflush(stdout);
    const int before = g_failures;
    std::promise<void> done;
    auto fut = done.get_future();
    std::thread t([&] { body(); done.set_value(); });
    if (fut.wait_for(30s) != std::future_status::ready) {
        std::fprintf(stderr, "[ HANG ] %s did not finish within 30s (scheduler spin/deadlock)\n", name);
        std::fflush(stderr);
        _exit(2);
    }
    t.join();
    std::printf("[ %s ] %s\n", g_failures == before ? " OK " : "FAIL", name);
    std::fflush(stdout);
}

static bool isFailure(const std::string& s) { return s.find("[ERROR]") != std::string::npos; }

// Launcher that runs "work(i)" asynchronously; indices in `reject` are refused.
struct Harness {
    std::set<size_t> reject, failTasks;
    std::mutex m;
    std::vector<size_t> startOrder;
    std::map<size_t, std::chrono::steady_clock::time_point> started, finished;
    std::atomic<int> running{0}, maxRunning{0};
    std::chrono::milliseconds work{5ms};

    std::future<std::string> operator()(size_t i) {
        if (reject.count(i)) return {};
        {
            std::lock_guard<std::mutex> lk(m);
            startOrder.push_back(i);
            started[i] = std::chrono::steady_clock::now();
        }
        return std::async(std::launch::async, [this, i]() -> std::string {
            int now = ++running;
            int prev = maxRunning.load();
            while (now > prev && !maxRunning.compare_exchange_weak(prev, now)) {}
            std::this_thread::sleep_for(work);
            --running;
            {
                std::lock_guard<std::mutex> lk(m);
                finished[i] = std::chrono::steady_clock::now();
            }
            return failTasks.count(i) ? "[ERROR] task " + std::to_string(i) + " failed"
                                      : "ok " + std::to_string(i);
        });
    }
};

static SubtaskScheduleReport go(Harness& h, size_t n, std::vector<std::pair<int, int>> deps, size_t par) {
    return scheduleSubtasks(n, deps, par, [&](size_t i) { return h(i); }, isFailure, 1ms);
}

static void dependencies_respected_and_parallel_bounded() {
    Harness h;
    // 0 -> {1,2} -> 3 ; 4,5 independent
    auto rep = go(h, 6, {{1, 0}, {2, 0}, {3, 1}, {3, 2}}, 2);
    for (auto s : rep.state) CHECK(s == SubtaskState::Succeeded);
    CHECK(rep.completionOrder.size() == 6);
    CHECK(rep.diagnostics.empty());
    CHECK(h.maxRunning.load() <= 2);
    CHECK(h.maxRunning.load() == 2);                       // parallelism is actually used
    CHECK(h.finished[0] <= h.started[1]);
    CHECK(h.finished[0] <= h.started[2]);
    CHECK(h.finished[1] <= h.started[3] && h.finished[2] <= h.started[3]);
    for (size_t i = 0; i < 6; ++i) CHECK(rep.output[i] == "ok " + std::to_string(i));
}

static void rejection_terminates() {
    Harness h;
    h.reject = {1};
    // 0 ok, 1 rejected, 2 depends on 1, 3 independent, 4 independent
    auto t0 = std::chrono::steady_clock::now();
    auto rep = go(h, 5, {{2, 1}}, 2);
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    CHECK(ms < 5000);
    CHECK(rep.state[0] == SubtaskState::Succeeded);
    CHECK(rep.state[1] == SubtaskState::Rejected);
    CHECK(rep.state[2] == SubtaskState::Blocked);
    CHECK(rep.state[3] == SubtaskState::Succeeded);        // work after the rejection still launched
    CHECK(rep.state[4] == SubtaskState::Succeeded);
    CHECK(rep.diagnostics.size() == 1);
    CHECK(rep.completionOrder.size() == 3);
}

static void all_rejected_terminates() {
    Harness h;
    h.reject = {0, 1, 2, 3};
    auto rep = go(h, 4, {}, 4);
    for (auto s : rep.state) CHECK(s == SubtaskState::Rejected);
    CHECK(rep.completionOrder.empty());
}

static void blocked_reported_once() {
    Harness h;
    h.failTasks = {0};
    h.work = 60ms;   // many 1 ms polls happen while blocked tasks wait
    // 1,2 depend on 0 (fails); 3 depends on 1 (transitively blocked)
    auto rep = go(h, 4, {{1, 0}, {2, 0}, {3, 1}}, 2);
    CHECK(rep.state[0] == SubtaskState::Failed);
    CHECK(rep.state[1] == SubtaskState::Blocked);
    CHECK(rep.state[2] == SubtaskState::Blocked);
    CHECK(rep.state[3] == SubtaskState::Blocked);
    CHECK(rep.diagnostics.size() == 3);                    // exactly one per blocked task
    std::set<std::string> uniq(rep.diagnostics.begin(), rep.diagnostics.end());
    CHECK(uniq.size() == 3);
    CHECK(h.startOrder.size() == 1);                       // blocked tasks never launched
}

static void cycle_terminates() {
    Harness h;
    auto rep = go(h, 4, {{0, 1}, {1, 0}}, 2);              // 0<->1 cycle; 2,3 free
    CHECK(rep.state[0] == SubtaskState::Blocked);
    CHECK(rep.state[1] == SubtaskState::Blocked);
    CHECK(rep.state[2] == SubtaskState::Succeeded);
    CHECK(rep.state[3] == SubtaskState::Succeeded);
    CHECK(rep.diagnostics.size() == 2);
}

static void invalid_dependency() {
    Harness h;
    auto rep = go(h, 3, {{1, -1}, {2, 99}, {7, 0}, {-3, 1}, {0, 0}}, 2);
    CHECK(rep.state[0] == SubtaskState::Blocked);          // self dependency
    CHECK(rep.state[1] == SubtaskState::Blocked);          // negative prereq (was cast to huge size_t)
    CHECK(rep.state[2] == SubtaskState::Blocked);          // prereq out of range
    CHECK(rep.diagnostics.size() == 5);                    // 3 invalid prereqs + 2 nonexistent subtasks
    CHECK(h.startOrder.empty());
}

static void exception_is_failure() {
    auto rep = scheduleSubtasks(
        2, {{1, 0}}, 2,
        [](size_t i) {
            return std::async(std::launch::async, [i]() -> std::string {
                if (i == 0) throw std::runtime_error("boom");
                return "ok";
            });
        },
        isFailure, 1ms);
    CHECK(rep.state[0] == SubtaskState::Failed);
    CHECK(rep.output[0].find("boom") != std::string::npos);
    CHECK(rep.state[1] == SubtaskState::Blocked);
}

static void parallel_limit_clamped() {
    Harness h;
    auto rep = go(h, 5, {}, 0);                            // 0 would never launch anything
    for (auto s : rep.state) CHECK(s == SubtaskState::Succeeded);
    CHECK(h.maxRunning.load() == 1);
}

static void stress_random_dags() {
    unsigned seed = 12345;
    auto rnd = [&]() { seed = seed * 1103515245u + 12345u; return (seed >> 16) & 0x7fff; };
    for (int round = 0; round < 40; ++round) {
        const size_t n = 3 + rnd() % 30;
        std::vector<std::pair<int, int>> deps;
        for (size_t i = 1; i < n; ++i)
            for (int k = 0; k < 2; ++k)
                if (rnd() % 3 == 0) deps.push_back({(int)i, (int)(rnd() % i)});   // acyclic
        Harness h;
        h.work = 1ms;
        for (size_t i = 0; i < n; ++i) {
            if (rnd() % 10 == 0) h.reject.insert(i);
            else if (rnd() % 10 == 0) h.failTasks.insert(i);
        }
        auto rep = go(h, n, deps, 1 + rnd() % 5);
        // Every task reaches a terminal state; blocked iff a prereq is dead.
        for (size_t i = 0; i < n; ++i) {
            CHECK(rep.state[i] != SubtaskState::Pending && rep.state[i] != SubtaskState::Running);
            bool dep_dead = false;
            for (auto& d : deps) if ((size_t)d.first == i) {
                auto ps = rep.state[d.second];
                if (ps != SubtaskState::Succeeded) dep_dead = true;
            }
            if (dep_dead) CHECK(rep.state[i] == SubtaskState::Blocked);
        }
        CHECK(h.running.load() == 0);
    }
}

int main() {
    run_test("dependencies_respected_and_parallel_bounded", dependencies_respected_and_parallel_bounded);
    run_test("rejection_terminates", rejection_terminates);
    run_test("all_rejected_terminates", all_rejected_terminates);
    run_test("blocked_reported_once", blocked_reported_once);
    run_test("cycle_terminates", cycle_terminates);
    run_test("invalid_dependency", invalid_dependency);
    run_test("exception_is_failure", exception_is_failure);
    run_test("parallel_limit_clamped", parallel_limit_clamped);
    run_test("stress_random_dags", stress_random_dags);
    if (g_failures) {
        std::fprintf(stderr, "HEXMAG_SCHEDULER_REGRESSION: %d check(s) FAILED\n", g_failures);
        return 1;
    }
    std::printf("HEXMAG_SCHEDULER_REGRESSION: ALL PASSED\n");
    return 0;
}
