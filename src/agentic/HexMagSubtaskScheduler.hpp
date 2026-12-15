// ============================================================================
// HexMagSubtaskScheduler.hpp
//
// Dependency-aware, bounded-parallel scheduling of swarm subtasks, extracted
// from HexMagSwarmOrchestrator::executeParallelAgents so the scheduling rules
// can be compiled and tested without the IDE / Deep2 / Win32 dependencies.
// The orchestrator calls this header; there is no second implementation.
//
// Guarantees (see tests/hexmag_subtask_scheduler_regression.cpp):
//   * terminates: every iteration either launches, collects, resolves a
//     blocked task, or waits on a task that is genuinely in flight. When
//     nothing is in flight and nothing can run (dependency cycle) the
//     remaining tasks are resolved as Blocked instead of spinning forever;
//   * a launch the launcher rejects (invalid future) is a terminal Rejected
//     state, never retried and never counted as in flight;
//   * a task whose prerequisite failed / was rejected / was blocked becomes
//     Blocked exactly once, with exactly one diagnostic;
//   * at most maxParallel tasks are in flight (maxParallel < 1 is treated as 1);
//   * invalid dependency indices are diagnosed once, not cast to huge size_t.
// Header-only, standard library only.
// ============================================================================
#pragma once

#include <chrono>
#include <exception>
#include <future>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace RawrXD {
namespace HexMag {

enum class SubtaskState {
    Pending,
    Running,
    Succeeded,
    Failed,     // ran and produced a failure result (or threw)
    Rejected,   // launcher refused to start it (quota / depth policy)
    Blocked     // a prerequisite did not succeed, or the dependency graph is unsatisfiable
};

struct SubtaskScheduleReport {
    std::vector<SubtaskState> state;           // per subtask index
    std::vector<std::string> output;           // per subtask index (empty unless it ran)
    std::vector<size_t> completionOrder;       // indices in the order results were collected
    std::vector<std::string> diagnostics;      // one entry per blocked / invalid subtask
};

// launch(i)   -> std::future<std::string>; an invalid (default) future = rejected.
// isFailure(s)-> true if a collected result string denotes failure.
template <class Launch, class IsFailure>
SubtaskScheduleReport scheduleSubtasks(size_t count,
                                       const std::vector<std::pair<int, int>>& dependencies,
                                       size_t maxParallel,
                                       Launch launch,
                                       IsFailure isFailure,
                                       std::chrono::milliseconds poll = std::chrono::milliseconds(5)) {
    SubtaskScheduleReport rep;
    rep.state.assign(count, SubtaskState::Pending);
    rep.output.assign(count, std::string());
    if (maxParallel < 1) maxParallel = 1;

    std::vector<std::vector<size_t>> prereqs(count);
    for (const auto& dep : dependencies) {
        const int task = dep.first, on = dep.second;
        if (task < 0 || static_cast<size_t>(task) >= count) {
            rep.diagnostics.push_back("dependency refers to nonexistent subtask " + std::to_string(task));
            continue;
        }
        if (on < 0 || static_cast<size_t>(on) >= count || on == task) {
            if (rep.state[task] == SubtaskState::Pending) {
                rep.state[task] = SubtaskState::Blocked;
                rep.diagnostics.push_back("subtask " + std::to_string(task) +
                                          " has an invalid dependency on " + std::to_string(on));
            }
            continue;
        }
        prereqs[task].push_back(static_cast<size_t>(on));
    }

    std::vector<std::future<std::string>> futures(count);
    size_t inFlight = 0;

    auto settled = [&](SubtaskState s) { return s == SubtaskState::Succeeded; };
    auto dead = [&](SubtaskState s) {
        return s == SubtaskState::Failed || s == SubtaskState::Rejected || s == SubtaskState::Blocked;
    };

    while (true) {
        bool progress = false;
        size_t pending = 0;

        // 1. Resolve tasks whose prerequisites can never succeed (once each).
        for (size_t i = 0; i < count; ++i) {
            if (rep.state[i] != SubtaskState::Pending) continue;
            for (size_t p : prereqs[i]) {
                if (dead(rep.state[p])) {
                    rep.state[i] = SubtaskState::Blocked;
                    rep.diagnostics.push_back("subtask " + std::to_string(i) +
                                              " blocked by prereq " + std::to_string(p));
                    progress = true;
                    break;
                }
            }
        }

        // 2. Launch ready tasks while slots are free.
        for (size_t i = 0; i < count && inFlight < maxParallel; ++i) {
            if (rep.state[i] != SubtaskState::Pending) continue;
            bool ready = true;
            for (size_t p : prereqs[i]) {
                if (!settled(rep.state[p])) { ready = false; break; }
            }
            if (!ready) continue;
            std::future<std::string> f = launch(i);
            progress = true;
            if (!f.valid()) {
                rep.state[i] = SubtaskState::Rejected;   // terminal; never retried
                continue;
            }
            futures[i] = std::move(f);
            rep.state[i] = SubtaskState::Running;
            ++inFlight;
        }

        // 3. Collect finished tasks.
        for (size_t i = 0; i < count; ++i) {
            if (rep.state[i] != SubtaskState::Running) continue;
            if (futures[i].wait_for(std::chrono::seconds(0)) != std::future_status::ready) continue;
            std::string out;
            bool threw = false;
            try {
                out = futures[i].get();
            } catch (const std::exception& e) {
                out = std::string("[ERROR] subtask threw: ") + e.what();
                threw = true;
            } catch (...) {
                out = "[ERROR] subtask threw an unknown exception";
                threw = true;
            }
            rep.output[i] = out;
            rep.state[i] = (threw || isFailure(out)) ? SubtaskState::Failed : SubtaskState::Succeeded;
            rep.completionOrder.push_back(i);
            --inFlight;
            progress = true;
        }

        for (size_t i = 0; i < count; ++i) if (rep.state[i] == SubtaskState::Pending) ++pending;
        if (pending == 0 && inFlight == 0) break;

        if (!progress) {
            if (inFlight == 0) {
                // Nothing running, nothing launchable, nothing blockable: the
                // remaining tasks wait on each other (cycle). Resolve, don't spin.
                for (size_t i = 0; i < count; ++i) {
                    if (rep.state[i] == SubtaskState::Pending) {
                        rep.state[i] = SubtaskState::Blocked;
                        rep.diagnostics.push_back("subtask " + std::to_string(i) +
                                                  " can never run: unsatisfiable dependency (cycle)");
                    }
                }
                break;
            }
            std::this_thread::sleep_for(poll);
        }
    }
    return rep;
}

} // namespace HexMag
} // namespace RawrXD
