// ============================================================================
// delegation_manager_regression.cpp
//
// Standalone headless regression test for RawrXD::Delegation::DelegationManager
// (src/agent/delegated_agents.cpp). No third-party dependencies, no CMake
// target required. Build and run on Linux with ThreadSanitizer:
//
//   g++ -std=c++17 -O1 -g -fsanitize=thread -Isrc/agent
//       tests/delegation_manager_regression.cpp src/agent/delegated_agents.cpp
//       -o delegation_manager_regression -pthread && ./delegation_manager_regression
//   clang++: same flags; also run once with -fsanitize=address,undefined.
//
// Covers the defects fixed together with this test:
//   R1  m_readyQueue pushed under one mutex and popped under another
//       (data race, lost wakeup)                         -> burst_concurrency
//   R2  destructor did not join detached runAgent threads
//       (use-after-free of the manager)                  -> destroy_while_running
//   R3  state/message callbacks invoked while holding the manager mutex
//       (re-entrant call deadlocks)                      -> reentrant_callbacks
//   R4  task/agent fields written without the lock that readers use
//                                                        -> concurrent_observers
// Every wait is bounded; a hang fails the run (exit 1) instead of blocking CI.
// ============================================================================
#include "delegated_agents.hpp"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <future>
#include <memory>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace RawrXD::Delegation;
using namespace std::chrono_literals;

static int g_failures = 0;
#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            std::fprintf(stderr, "  CHECK FAILED %s:%d: %s\n", __FILE__,       \
                         __LINE__, #cond);                                     \
            ++g_failures;                                                      \
        }                                                                      \
    } while (0)

// Run a test body on its own thread; if it does not finish within `limit`
// the process is terminated (a deadlock is a failure, not a CI timeout).
static const char* g_only = nullptr;   // optional argv[1]: run just that test

template <class F>
static void run_test(const char* name, std::chrono::seconds limit, F body) {
    if (g_only && std::string(name) != g_only) return;
    std::printf("[ RUN  ] %s\n", name);
    std::fflush(stdout);
    const int before = g_failures;
    std::promise<void> done;
    auto fut = done.get_future();
    std::thread t([&] { body(); done.set_value(); });
    if (fut.wait_for(limit) != std::future_status::ready) {
        std::fprintf(stderr, "[ HANG ] %s did not finish within %llds (deadlock)\n",
                     name, (long long)limit.count());
        std::fflush(stderr);
        _exit(2);
    }
    t.join();
    std::printf("[ %s ] %s\n", g_failures == before ? " OK " : "FAIL", name);
    std::fflush(stdout);
}

static DelegationManager::Config baseConfig(int concurrency) {
    DelegationManager::Config c;
    c.maxConcurrentAgents = concurrency;
    c.maxDelegationDepth = 4;
    return c;
}

static DelegatedTask makeTask(int i) {
    DelegatedTask t("task" + std::to_string(i), "prompt" + std::to_string(i));
    return t;
}

// R1: bursts from several producer threads; concurrency limit honoured;
// every task completes (no lost wakeup => no task stuck in the queue).
static void burst_concurrency(int limit, int producers, int perProducer) {
    DelegationManager mgr(baseConfig(limit));
    std::atomic<int> running{0}, maxSeen{0}, executed{0};
    mgr.setAgentWorkFn([&](DelegatedAgent&, const DelegatedTask& t) {
        int now = ++running;
        int prev = maxSeen.load();
        while (now > prev && !maxSeen.compare_exchange_weak(prev, now)) {}
        std::this_thread::sleep_for(1ms);
        --running;
        ++executed;
        return "done:" + t.taskId;
    });

    std::vector<std::vector<std::string>> ids(producers);
    std::vector<std::thread> threads;
    for (int p = 0; p < producers; ++p) {
        threads.emplace_back([&, p] {
            for (int i = 0; i < perProducer; ++i) {
                std::string id = mgr.delegate(makeTask(p * 100000 + i));
                if (!id.empty()) ids[p].push_back(id);
            }
        });
    }
    for (auto& t : threads) t.join();

    int ok = 0, total = 0;
    for (auto& v : ids)
        for (auto& id : v) {
            ++total;
            DelegatedResult r = mgr.waitForTask(id, 30000);
            if (r.success && r.output == "done:" + id) ++ok;
        }
    CHECK(total == producers * perProducer);
    CHECK(ok == total);
    CHECK(executed.load() == total);
    CHECK(maxSeen.load() <= limit);
    CHECK(maxSeen.load() >= 1);
    mgr.waitForIdle(30000);
    CHECK(mgr.getStats().activeAgents == 0);
    std::printf("         limit=%d tasks=%d ok=%d maxConcurrent=%d\n", limit, total, ok,
                maxSeen.load());
}

// R2: destroying the manager while agents run must wait for them, and nothing
// may execute after the destructor returned.
static void destroy_while_running() {
    std::atomic<int> started{0}, finished{0}, running{0};
    std::atomic<bool> release{false};
    {
        auto mgr = std::make_unique<DelegationManager>(baseConfig(2));
        mgr->setAgentWorkFn([&](DelegatedAgent&, const DelegatedTask&) {
            ++running;
            ++started;
            std::this_thread::sleep_for(150ms);
            ++finished;
            --running;
            return std::string("late");
        });
        for (int i = 0; i < 8; ++i) CHECK(!mgr->delegate(makeTask(i)).empty());
        while (started.load() < 2) std::this_thread::sleep_for(1ms);
        mgr.reset();   // destructor must join the 2 running agents
    }
    CHECK(running.load() == 0);                 // none still inside the work fn
    CHECK(started.load() == finished.load());   // every started agent finished
    int snapshot = started.load();
    std::this_thread::sleep_for(400ms);
    CHECK(started.load() == snapshot);          // nothing starts after destruction
    (void)release;
    std::printf("         started=%d finished=%d (of 8 queued)\n", started.load(),
                finished.load());
}

// R3: callbacks may call back into the manager.
static void reentrant_callbacks() {
    DelegationManager mgr(baseConfig(2));
    std::atomic<int> stateEvents{0}, msgEvents{0}, reentrantOk{0};
    mgr.onAgentStateChanged([&](const std::string& agentId, AgentState) {
        ++stateEvents;
        // each of these takes the manager mutex: used to self-deadlock
        (void)mgr.getStats();
        (void)mgr.getAllAgents();
        DelegatedAgent* a = mgr.getAgent(agentId);
        if (a) ++reentrantOk;
        (void)mgr.exportStateJSON();
    });
    mgr.onMessage([&](const AgentMessage& m) {
        ++msgEvents;
        (void)mgr.getMessagesFor(m.toAgentId, false);
        AgentMessage reply;
        reply.kind = "response";
        reply.subject = "re:" + m.subject;
        if (m.kind == "request") mgr.sendMessage(reply);   // nested send
    });
    mgr.setAgentWorkFn([](DelegatedAgent&, const DelegatedTask& t) { return t.title; });

    std::vector<std::string> ids;
    for (int i = 0; i < 20; ++i) ids.push_back(mgr.delegate(makeTask(i)));
    for (auto& id : ids) CHECK(mgr.waitForTask(id, 20000).success);

    AgentMessage req;
    req.kind = "request";
    req.subject = "ping";
    CHECK(mgr.sendMessage(req));
    CHECK(msgEvents.load() == 2);                // request + nested response
    CHECK(stateEvents.load() >= 40);             // Running + Completed per task
    CHECK(reentrantOk.load() >= 40);
}

// R4: observers (stats / copies / JSON / cancel) concurrently with execution.
static void concurrent_observers() {
    DelegationManager mgr(baseConfig(4));
    mgr.setAgentWorkFn([](DelegatedAgent&, const DelegatedTask& t) {
        std::this_thread::sleep_for(500us);
        return t.title;
    });
    std::atomic<bool> stop{false};
    std::thread observer([&] {
        while (!stop.load()) {
            (void)mgr.getStats();
            (void)mgr.getAllAgents();
            (void)mgr.exportStateJSON();
            (void)mgr.statusSummary();
        }
    });
    std::vector<std::string> ids;
    for (int i = 0; i < 300; ++i) {
        ids.push_back(mgr.delegate(makeTask(i)));
        if (i % 50 == 49) mgr.cancelTask(ids[i - 10]);   // races with execution
    }
    int resolved = 0;
    for (auto& id : ids) {
        DelegatedResult r = mgr.waitForTask(id, 30000);
        // either completed or explicitly cancelled; never a timeout
        if (r.success || r.errorMessage == "Cancelled") ++resolved;
    }
    CHECK(resolved == (int)ids.size());
    mgr.waitForIdle(30000);
    stop.store(true);
    observer.join();
}

// Honest failure paths.
static void failure_paths() {
    DelegationManager mgr(baseConfig(2));
    DelegatedResult noFn = mgr.waitForTask(mgr.delegate(makeTask(1)), 10000);
    CHECK(!noFn.success);                                       // no work fn => fail loudly
    CHECK(noFn.errorMessage.find("no work function") != std::string::npos);

    mgr.setAgentWorkFn([](DelegatedAgent&, const DelegatedTask&) -> std::string {
        throw std::runtime_error("boom");
    });
    DelegatedResult thrown = mgr.waitForTask(mgr.delegate(makeTask(2)), 10000);
    CHECK(!thrown.success);
    CHECK(thrown.errorMessage.find("boom") != std::string::npos);

    CHECK(mgr.waitForTask("no-such-task", 50).errorMessage == "Timeout waiting for task result");
}

int main(int argc, char** argv) {
    if (argc > 1) g_only = argv[1];
    run_test("burst_concurrency_limit1", 120s, [] { burst_concurrency(1, 4, 60); });
    run_test("burst_concurrency_limit4", 120s, [] { burst_concurrency(4, 4, 150); });
    run_test("destroy_while_running", 60s, destroy_while_running);
    run_test("reentrant_callbacks", 60s, reentrant_callbacks);
    run_test("concurrent_observers", 120s, concurrent_observers);
    run_test("failure_paths", 60s, failure_paths);
    if (g_failures) {
        std::fprintf(stderr, "DELEGATION_REGRESSION: %d check(s) FAILED\n", g_failures);
        return 1;
    }
    std::printf("DELEGATION_REGRESSION: ALL PASSED\n");
    return 0;
}
