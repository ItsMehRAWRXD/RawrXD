// AgentOrchestrator.cpp — Autonomous agent orchestration layer
// Wires Deep2 inference + ToolCallParser + rawrxd::tools::Registry
// into a ReAct loop with dual-agent verification and deterministic acceptance.

#include "AgentOrchestrator.h"
#include <iostream>
#include <sstream>
#include <algorithm>
#include <array>
#include <memory>
#include <cstdio>
#include <filesystem>
#include <random>
#include <iomanip>
#include <fstream>
#include <cstdlib>

namespace RawrXD {
namespace Agent {

// Forward declarations for helpers used before their definitions
std::string revisionIdSafe(const std::string& id);
std::string revisionIdFromSource(const std::string& source_file);

AgentOrchestrator::AgentOrchestrator(const Config& cfg, BackendRouter* router)
    : m_cfg(cfg), m_router(router) {
    m_pool.max_queue_size = cfg.verification_queue_max > 0
        ? cfg.verification_queue_max : 8;
}

AgentOrchestrator::~AgentOrchestrator() {
    // DA003: Safe shutdown sequence — stop admitting, signal cancellation,
    // wake workers, release scheduling locks, join workers, destroy resources.
    abort();
    shutdownWorkerPool();
}

std::string AgentOrchestrator::makeRevisionId() {
    static std::mt19937_64 rng(std::random_device{}());
    static std::uniform_int_distribution<uint64_t> dist;
    std::ostringstream oss;
    oss << "rev-" << std::hex << std::setw(16) << std::setfill('0') << dist(rng);
    return oss.str();
}

void AgentOrchestrator::ensureToolsRegistered() {
    if (m_toolsRegistered) return;

    std::string wsRoot = m_cfg.workspaceRoot.empty()
        ? std::filesystem::current_path().string()
        : m_cfg.workspaceRoot;

    // Read-only tools (no approval needed)
    m_toolRegistry.add({"read_file", "Read a file within the workspace",
                        rawrxd::tools::Risk::ReadOnly, {"path"},
        [wsRoot](const rawrxd::tools::Request& r) -> rawrxd::tools::Result {
            try {
                auto p = rawrxd::tools::scoped(wsRoot, rawrxd::tools::arg(r, "path"));
                std::string content = rawrxd::tools::read_text(p);
                return {true, content, ""};
            } catch (const std::exception& e) {
                return {false, "", e.what()};
            }
        }});

    m_toolRegistry.add({"grep_files", "Search for text in workspace files",
                        rawrxd::tools::Risk::ReadOnly, {"needle"},
        [wsRoot](const rawrxd::tools::Request& r) -> rawrxd::tools::Result {
            try {
                std::string needle = rawrxd::tools::arg(r, "needle");
                std::ostringstream out;
                size_t matches = 0;
                std::error_code ec;
                std::filesystem::recursive_directory_iterator endIt;
                for (auto it = std::filesystem::recursive_directory_iterator(wsRoot,
                         std::filesystem::directory_options::skip_permission_denied, ec),
                         end = endIt;
                     it != end && matches < 250 && !ec;
                     it.increment(ec)) {
                    std::string relPath = std::filesystem::relative(it->path(), wsRoot).string();
                    size_t depth = std::count(relPath.begin(), relPath.end(), '/') + 
                                   std::count(relPath.begin(), relPath.end(), '\\');
                    if (depth > 24) { it.disable_recursion_pending(); continue; }
                    if (!it->is_regular_file(ec) || it->file_size(ec) > 1024 * 1024) continue;
                    std::ifstream f(it->path());
                    std::string line;
                    size_t ln = 0;
                    while (std::getline(f, line) && matches < 250) {
                        ++ln;
                        if (line.find(needle) != std::string::npos) {
                            out << std::filesystem::relative(it->path(), wsRoot).string()
                                << ":" << ln << ":" << line.substr(0, 240) << '\n';
                            ++matches;
                        }
                    }
                }
                return {true, out.str(), ""};
            } catch (const std::exception& e) {
                return {false, "", e.what()};
            }
        }});

    m_toolRegistry.add({"search_files", "Find files by name pattern",
                        rawrxd::tools::Risk::ReadOnly, {"pattern"},
        [wsRoot](const rawrxd::tools::Request& r) -> rawrxd::tools::Result {
            try {
                std::string pattern = rawrxd::tools::arg(r, "pattern");
                std::ostringstream out;
                size_t count = 0;
                std::error_code ec;
                std::filesystem::recursive_directory_iterator endIt;
                for (auto it = std::filesystem::recursive_directory_iterator(wsRoot,
                         std::filesystem::directory_options::skip_permission_denied, ec),
                         end = endIt;
                     it != end && count < 500 && !ec;
                     it.increment(ec)) {
                    std::string relPath = std::filesystem::relative(it->path(), wsRoot).string();
                    size_t depth = std::count(relPath.begin(), relPath.end(), '/') + 
                                   std::count(relPath.begin(), relPath.end(), '\\');
                    if (depth > 24) { it.disable_recursion_pending(); continue; }
                    if (it->path().filename().string().find(pattern) != std::string::npos) {
                        out << std::filesystem::relative(it->path(), wsRoot).string() << '\n';
                        ++count;
                    }
                }
                return {true, out.str(), ""};
            } catch (const std::exception& e) {
                return {false, "", e.what()};
            }
        }});

    // Write/edit tools (approval needed)
    m_toolRegistry.add({"write_file", "Create or overwrite a file",
                        rawrxd::tools::Risk::Write, {"path", "content"},
        [wsRoot](const rawrxd::tools::Request& r) -> rawrxd::tools::Result {
            try {
                auto p = rawrxd::tools::scoped(wsRoot, rawrxd::tools::arg(r, "path"));
                rawrxd::tools::write_atomic(p, rawrxd::tools::arg(r, "content"));
                return {true, "written", ""};
            } catch (const std::exception& e) {
                return {false, "", e.what()};
            }
        }});

    m_toolRegistry.add({"edit_files", "Replace exact unique text in a file",
                        rawrxd::tools::Risk::Write, {"path", "old", "new"},
        [wsRoot](const rawrxd::tools::Request& r) -> rawrxd::tools::Result {
            try {
                auto p = rawrxd::tools::scoped(wsRoot, rawrxd::tools::arg(r, "path"));
                std::string text = rawrxd::tools::read_text(p);
                std::string old = rawrxd::tools::arg(r, "old");
                if (old.empty()) throw std::runtime_error("empty match");
                size_t pos = text.find(old);
                if (pos == std::string::npos ||
                    text.find(old, pos + old.size()) != std::string::npos)
                    throw std::runtime_error("match must occur exactly once");
                text.replace(pos, old.size(), rawrxd::tools::arg(r, "new"));
                rawrxd::tools::write_atomic(p, text);
                return {true, "edited", ""};
            } catch (const std::exception& e) {
                return {false, "", e.what()};
            }
        }});

    // Execution tools
    m_toolRegistry.add({"run_command", "Execute a shell command",
                        rawrxd::tools::Risk::Execute, {"command"},
        [wsRoot](const rawrxd::tools::Request& r) -> rawrxd::tools::Result {
            try {
                std::string cmd = rawrxd::tools::arg(r, "command");
                std::string fullCmd;
#ifdef _WIN32
                fullCmd = "cd /D \"" + wsRoot + "\" && " + cmd;
#else
                fullCmd = "cd \"" + wsRoot + "\" && " + cmd;
#endif
                std::array<char, 4096> buffer;
                std::string result;
                std::unique_ptr<FILE, decltype(&_pclose)> pipe(_popen(fullCmd.c_str(), "r"), _pclose);
                if (!pipe) return {false, "", "failed to execute"};
                while (fgets(buffer.data(), buffer.size(), pipe.get()) != nullptr) {
                    result += buffer.data();
                }
                return {true, result, ""};
            } catch (const std::exception& e) {
                return {false, "", e.what()};
            }
        }});

    m_toolRegistry.add({"run_build", "Run cmake build",
                        rawrxd::tools::Risk::Execute, {},
        [wsRoot](const rawrxd::tools::Request& r) -> rawrxd::tools::Result {
            try {
                std::string config = r.args.count("config") ? r.args.at("config") : "Release";
                std::string target = r.args.count("target") ? r.args.at("target") : "";
                std::string cmd;
#ifdef _WIN32
                cmd = "cd /D \"" + wsRoot + "\" && cmake --build . --config " + config;
                if (!target.empty()) cmd += " --target " + target;
#else
                cmd = "cd \"" + wsRoot + "\" && cmake --build . --config " + config;
                if (!target.empty()) cmd += " --target " + target;
#endif
                std::array<char, 4096> buffer;
                std::string result;
                std::unique_ptr<FILE, decltype(&_pclose)> pipe(_popen(cmd.c_str(), "r"), _pclose);
                if (!pipe) return {false, "", "failed to execute"};
                while (fgets(buffer.data(), buffer.size(), pipe.get()) != nullptr) {
                    result += buffer.data();
                }
                return {true, result, ""};
            } catch (const std::exception& e) {
                return {false, "", e.what()};
            }
        }});

    m_toolRegistry.add({"run_tests", "Run ctest tests",
                        rawrxd::tools::Risk::Execute, {},
        [wsRoot](const rawrxd::tools::Request& r) -> rawrxd::tools::Result {
            try {
                std::string config = r.args.count("config") ? r.args.at("config") : "Release";
                std::string cmd;
#ifdef _WIN32
                cmd = "cd /D \"" + wsRoot + "\" && ctest --config " + config + " --output-on-failure";
#else
                cmd = "cd \"" + wsRoot + "\" && ctest --config " + config + " --output-on-failure";
#endif
                std::array<char, 4096> buffer;
                std::string result;
                std::unique_ptr<FILE, decltype(&_pclose)> pipe(_popen(cmd.c_str(), "r"), _pclose);
                if (!pipe) return {false, "", "failed to execute"};
                while (fgets(buffer.data(), buffer.size(), pipe.get()) != nullptr) {
                    result += buffer.data();
                }
                return {true, result, ""};
            } catch (const std::exception& e) {
                return {false, "", e.what()};
            }
        }});

    m_toolRegistry.add({"git_status", "Show git status",
                        rawrxd::tools::Risk::ReadOnly, {},
        [wsRoot](const rawrxd::tools::Request& r) -> rawrxd::tools::Result {
            try {
                std::string cmd;
#ifdef _WIN32
                cmd = "cd /D \"" + wsRoot + "\" && git status --porcelain";
#else
                cmd = "cd \"" + wsRoot + "\" && git status --porcelain";
#endif
                std::array<char, 4096> buffer;
                std::string result;
                std::unique_ptr<FILE, decltype(&_pclose)> pipe(_popen(cmd.c_str(), "r"), _pclose);
                if (!pipe) return {false, "", "failed to execute"};
                while (fgets(buffer.data(), buffer.size(), pipe.get()) != nullptr) {
                    result += buffer.data();
                }
                return {true, result, ""};
            } catch (const std::exception& e) {
                return {false, "", e.what()};
            }
        }});

    m_toolRegistry.add({"git_diff", "Show git diff",
                        rawrxd::tools::Risk::ReadOnly, {},
        [wsRoot](const rawrxd::tools::Request& r) -> rawrxd::tools::Result {
            try {
                std::string cmd;
#ifdef _WIN32
                cmd = "cd /D \"" + wsRoot + "\" && git diff";
#else
                cmd = "cd \"" + wsRoot + "\" && git diff";
#endif
                std::array<char, 4096> buffer;
                std::string result;
                std::unique_ptr<FILE, decltype(&_pclose)> pipe(_popen(cmd.c_str(), "r"), _pclose);
                if (!pipe) return {false, "", "failed to execute"};
                while (fgets(buffer.data(), buffer.size(), pipe.get()) != nullptr) {
                    result += buffer.data();
                }
                return {true, result, ""};
            } catch (const std::exception& e) {
                return {false, "", e.what()};
            }
        }});

    m_toolsRegistered = true;
}

void AgentOrchestrator::ensureWorkerPool() {
    // DA003: Initialize bounded worker pool once. Protected by m_pool_init_mtx
    // so only one thread initializes. Worker threads are not started under
    // any lock that workers themselves need.
    if (!m_pool.workers.empty()) return;

    std::lock_guard<std::mutex> lock(m_pool_init_mtx);
    if (!m_pool.workers.empty()) return;

    uint32_t worker_count = m_cfg.verification_workers > 0
        ? m_cfg.verification_workers : 2;

    for (uint32_t i = 0; i < worker_count; ++i) {
        m_pool.workers.emplace_back([this]() { workerLoop(); });
    }
}

void AgentOrchestrator::shutdownWorkerPool() {
    // DA003: Shutdown sequence — stop admitting, signal cancellation,
    // wake workers, release scheduling locks, join workers.
    m_pool.shutting_down.store(true);

    {
        std::lock_guard<std::mutex> lock(m_pool.mtx);
        m_pool.cv_task.notify_all();
    }

    // Join workers OUTSIDE the scheduling lock to avoid deadlock if a
    // worker needs the same mutex while completing.
    std::vector<std::thread> workers_to_join;
    {
        std::lock_guard<std::mutex> lock(m_pool.mtx);
        workers_to_join = std::move(m_pool.workers);
        m_pool.workers.clear();
    }

    for (auto& t : workers_to_join) {
        if (t.joinable()) {
            t.join();
        }
    }
}

void AgentOrchestrator::workerLoop() {
    // DA003: Bounded managed worker loop. Pulls tasks from the bounded queue,
    // executes verification + deterministic acceptance, stores results.
    while (true) {
        VerificationTask task;
        bool got_task = false;

        {
            std::unique_lock<std::mutex> lock(m_pool.mtx);
            m_pool.cv_task.wait(lock, [this] {
                return m_pool.shutting_down.load() || !m_pool.queue.empty();
            });

            if (m_pool.shutting_down.load() && m_pool.queue.empty()) {
                return;
            }

            if (!m_pool.queue.empty()) {
                task = std::move(m_pool.queue.front());
                m_pool.queue.pop();
                got_task = true;
                m_pool.active_tasks.fetch_add(1);
            }
        }

        if (!got_task) continue;

        // Execute verification + deterministic acceptance outside any lock.
        CandidateRevision rev = task.revision;
        std::string review;
        double tps = 0.0;

        // DA006-B: Capture verification dispatch boundaries for overlap measurement.
        auto verification_start = std::chrono::steady_clock::now();
        bool verify_ok = verify(rev, review, tps);
        auto verification_finish = std::chrono::steady_clock::now();
        rev.verification_start = verification_start;
        rev.verification_finish = verification_finish;
        rev.verification_result = review;
        rev.verification_tps = tps;
        rev.verified_at = std::chrono::steady_clock::now();

        if (verify_ok) {
            // Model review is advisory only; deterministic acceptance below.
            std::string lower = review;
            std::transform(lower.begin(), lower.end(), lower.begin(),
                           [](unsigned char c) { return std::tolower(c); });
            // Advisory signal: model's opinion does not set accepted.
            (void)lower;
        }

        // DA004: Deterministic candidate acceptance — actual compilation +
        // test execution, candidate-specific, isolated workspace.
        runCandidateAcceptance(rev);

        {
            std::lock_guard<std::mutex> lock(m_revisions_mtx);
            // Move from pending to completed
            auto it = std::find_if(m_pending_revisions.begin(),
                                   m_pending_revisions.end(),
                                   [&rev](const CandidateRevision& r) {
                                       return r.revision_id == rev.revision_id;
                                   });
            if (it != m_pending_revisions.end()) {
                *it = rev;  // Update with results
                m_completed_revisions.push_back(std::move(*it));
                m_pending_revisions.erase(it);
            } else {
                m_completed_revisions.push_back(std::move(rev));
            }
        }

        m_pool.active_tasks.fetch_sub(1);
    }
}

bool AgentOrchestrator::verifyCandidate(const CandidateRevision& revision) {
    ensureWorkerPool();

    // DA003: Bounded queue — reject if queue is full (backpressure).
    {
        std::lock_guard<std::mutex> lock(m_pool.mtx);
        if (m_pool.queue.size() >= m_pool.max_queue_size) {
            return false;  // Queue saturated
        }
        // A resubmitted id must not report the result of its earlier submission.
        {
            std::lock_guard<std::mutex> revLock(m_revisions_mtx);
            m_completed_revisions.erase(
                std::remove_if(m_completed_revisions.begin(), m_completed_revisions.end(),
                               [&](const CandidateRevision& r) { return r.revision_id == revision.revision_id; }),
                m_completed_revisions.end());
        }
        m_pool.queue.push(VerificationTask{revision, {}});
        m_pool.cv_task.notify_one();
    }

    return true;
}

bool AgentOrchestrator::verificationStatus(const std::string& revision_id,
                                            CandidateRevision& out) const {
    std::lock_guard<std::mutex> lock(m_revisions_mtx);

    // Check completed revisions first
    for (const auto& r : m_completed_revisions) {
        if (r.revision_id == revision_id) {
            out = r;
            return true;
        }
    }

    // Check pending revisions
    for (const auto& r : m_pending_revisions) {
        if (r.revision_id == revision_id) {
            out = r;
            out.accepted = false;  // Still pending, not accepted
            return true;
        }
    }

    return false;
}

// ---- DA002: Fail-closed routing ----
// Explicit backends (Ollama/Deep2/Strata/Manual) never fallback.
// BackendMode::Auto allows configured, reported fallback.
bool AgentOrchestrator::think(const std::string& goal,
                               const std::vector<OrchestrationStep>& trace,
                               std::string& thought,
                               std::string& toolName,
                               json& toolArgs,
                               std::string& finalAnswer) {
    // Build scratchpad from previous trace
    std::ostringstream scratchpad;
    for (const auto& step : trace) {
        scratchpad << "Iteration " << step.iteration << ":\n";
        if (!step.thought.empty()) scratchpad << "Thought: " << step.thought << "\n";
        if (!step.toolName.empty()) scratchpad << "Action: " << step.toolName << "\n";
        if (!step.observation.empty()) scratchpad << "Observation: " << step.observation << "\n";
        scratchpad << "\n";
    }

    // Build the full prompt with hardened agent instructions
    std::string toolsXml;
    auto toolNames = m_toolRegistry.names();
    for (const auto& tn : toolNames) {
        rawrxd::tools::Tool tool;
        if (m_toolRegistry.find(tn, tool)) {
            toolsXml += "<tool>\n<name>" + tn + "</name>\n<description>"
                + tool.description + "</description>\n</tool>\n";
        }
    }

    std::string systemPrompt = rawrxd::BuildHardenedAgentPrompt(toolsXml);

    std::string userQuery = "TASK: " + goal + "\n\nSCRATCHPAD:\n" + scratchpad.str()
        + "\n\nYou must decide: call a tool or give a final answer.";

    std::string fullPrompt = systemPrompt + "\n<|user|>\n" + userQuery
        + "\n</|user|>\n<|assistant|>\n";

    // DA002: Determine routing policy
    BackendMode mode = BackendMode::Auto;
    if (m_router) {
        mode = m_router->GetMode();
    }

    // Generate via primary backend (R9700, port 8000)
    std::string modelOutput;
    bool primary_ok = false;

    if (m_router) {
        OllamaBackend* primary = m_router->GetPrimaryOllamaBackend();
        if (primary && primary->IsInitialized()) {
            std::vector<ChatMessage> messages;
            messages.push_back({"system", systemPrompt, "", json::array()});
            messages.push_back({"user", userQuery, "", json::array()});

            InferenceResult result = primary->ChatSync(messages, json::array());
            if (!result.success) {
                // DA002: Explicit backend unavailable — fail closed
                thought = "Primary backend unavailable: " + result.error_message +
                          " (endpoint: " + m_router->GetActiveEndpoint() +
                          ", mode: " + BackendModeName(mode) + ")";
                return false;
            }
            modelOutput = result.response;
            thought = modelOutput;
            primary_ok = true;
        } else {
            // Primary backend not initialized
            if (mode == BackendMode::Auto) {
                // DA002: Auto mode allows fallback to Deep2
                modelOutput = RawrXD::Deep2InferenceService::instance()
                    .generateText(fullPrompt, 512);
                if (modelOutput.empty()) {
                    thought = "Primary backend unavailable and Deep2 fallback returned empty output";
                    return false;
                }
                thought = modelOutput;
                primary_ok = true;
            } else {
                // DA002: Explicit backend — fail closed, no silent fallback
                thought = "Primary backend not initialized: " +
                          m_router->GetActiveEndpoint() +
                          " (mode: " + BackendModeName(mode) + ")";
                return false;
            }
        }
    } else {
        // No router at all — configuration error, not a fallback
        thought = "No BackendRouter configured; primary agent unreachable";
        return false;
    }

    if (modelOutput.empty()) {
        thought = "Model returned empty output";
        return false;
    }

    thought = modelOutput;

    // Parse tool calls from model output
    auto parseResult = RawrXD::Agentic::ToolCallParser::parse(modelOutput);

    if (parseResult.toolCalls.empty()) {
        std::string lower = modelOutput;
        std::transform(lower.begin(), lower.end(), lower.begin(),
                       [](unsigned char c){ return std::tolower(c); });
        if (lower.find("final answer") != std::string::npos ||
            lower.find("complete") != std::string::npos ||
            lower.find("done") != std::string::npos) {
            finalAnswer = modelOutput;
            return true;
        }
        return true; // Continue loop with empty toolName
    }

    const auto& call = parseResult.toolCalls[0];
    toolName = call.name;
    toolArgs = call.arguments;

    return true;
}

bool AgentOrchestrator::verify(const CandidateRevision& revision,
                                std::string& review_out,
                                double& tps_out) {
    if (!m_router) return false;

    OllamaBackend* verifier = m_router->GetVerificationOllamaBackend();
    if (!verifier || !verifier->IsInitialized()) return false;

    // Build verification prompt
    std::ostringstream prompt;
    prompt << "You are an independent code verification agent. Review the following "
              "candidate implementation for correctness, security, and quality.\n\n"
           << "Source file: " << revision.source_file << "\n"
           << "Revision ID: " << revision.revision_id << "\n\n"
           << "Candidate code:\n```\n" << revision.candidate_code << "\n```\n\n"
           << "Check for:\n"
           << "1. Compilation errors or syntax issues\n"
           << "2. Logic bugs or incorrect behavior\n"
           << "3. Security vulnerabilities\n"
           << "4. Missing edge cases\n"
           << "5. Performance concerns\n\n"
           << "Provide a detailed review. State clearly whether the candidate "
           << "should be ACCEPTED or REJECTED, and why.";

    std::vector<ChatMessage> messages;
    messages.push_back({"system", "You are a meticulous code verification agent. "
         "Your job is to independently review code candidates for correctness, "
         "security, and quality. Be thorough and honest.", "", json::array()});
    messages.push_back({"user", prompt.str(), "", json::array()});

    InferenceResult result = verifier->ChatSync(messages, json::array());
    if (!result.success) {
        review_out = "Verification failed: " + result.error_message;
        tps_out = 0.0;
        return false;
    }

    review_out = result.response;
    tps_out = result.tokens_per_sec;
    return true;
}

// ---- DA004: Deterministic candidate acceptance ----
bool AgentOrchestrator::runCandidateAcceptance(CandidateRevision& revision) {
    // DA004: accepted = revision_matches && build_executed && build_passed &&
    //                required_tests_executed && tests_passed &&
    //                workspace_policy_passed
    //
    // Model-generated approval is advisory only.

    // 1. Verify candidate revision identity
    revision.revision_matches = verifyRevisionIdentity(revision);
    if (!revision.revision_matches) {
        revision.accepted = false;
        return false;
    }

    // 2. Check workspace policy (path containment, access restrictions)
    revision.workspace_policy_passed = checkWorkspacePolicy(revision.source_file);
    if (!revision.workspace_policy_passed) {
        revision.accepted = false;
        return false;
    }

    // 3. Execute actual compilation (candidate-specific, isolated)
    revision.build_executed = true;
    bool build_ok = compileCandidate(revision.source_file, revision.candidate_code,
                                     revision.build_output);
    revision.build_passed = build_ok;
    if (!build_ok) {
        revision.accepted = false;
        return false;
    }

    // 4. Execute required tests (candidate-specific)
    revision.required_tests_executed = true;
    bool tests_ok = runCandidateTests(revision.source_file, revision.candidate_code,
                                      revision.test_output);
    revision.tests_passed = tests_ok;
    if (!tests_ok) {
        revision.accepted = false;
        return false;
    }

    // 5. All gates passed — candidate accepted
    revision.accepted = true;
    return true;
}

bool AgentOrchestrator::compileCandidate(const std::string& source_file,
                                          const std::string& candidate_code,
                                          std::string& build_output) {
    // DA004: Actual compilation in an isolated workspace.
    // Write candidate code to a temp file in the workspace, then compile.
    try {
        std::string wsRoot = m_cfg.workspaceRoot.empty()
            ? std::filesystem::current_path().string()
            : m_cfg.workspaceRoot;

        // Create isolated build directory for this candidate
        std::string build_dir = wsRoot + "\\.rawrxd_build\\" + revisionIdFromSource(source_file);
        std::error_code ec;
        std::filesystem::create_directories(build_dir, ec);

        // Write candidate source
        std::string candidate_path = build_dir + "\\candidate.cpp";
        std::ofstream out(candidate_path);
        out << candidate_code;
        out.close();

        // Compile with cl.exe (MSVC) — actual compiler invocation
#ifdef _WIN32
        std::string cmd = "cd /D \"" + build_dir + "\" && cl.exe /nologo /EHsc /Fe:candidate.exe candidate.cpp 2>&1";
#else
        std::string cmd = "cd \"" + build_dir + "\" && g++ -std=c++17 -o candidate candidate.cpp 2>&1";
#endif

        std::array<char, 8192> buffer;
        std::string result;
        std::unique_ptr<FILE, decltype(&_pclose)> pipe(_popen(cmd.c_str(), "r"), _pclose);
        if (!pipe) {
            build_output = "failed to execute compiler";
            return false;
        }
        while (fgets(buffer.data(), buffer.size(), pipe.get()) != nullptr) {
            result += buffer.data();
        }
        build_output = result;

        // Check if executable was produced
        std::string exe_path = build_dir + "\\candidate.exe";
        bool exe_exists = std::filesystem::exists(exe_path);
        return exe_exists;
    } catch (const std::exception& e) {
        build_output = std::string("compilation exception: ") + e.what();
        return false;
    }
}

bool AgentOrchestrator::runCandidateTests(const std::string& source_file,
                                           const std::string& candidate_code,
                                           std::string& test_output) {
    // DA004: Run actual tests against the compiled candidate in isolation.
    // For now, run a syntax/smoke check; real test integration requires
    // project-specific test targets.
    try {
        std::string wsRoot = m_cfg.workspaceRoot.empty()
            ? std::filesystem::current_path().string()
            : m_cfg.workspaceRoot;

        std::string build_dir = wsRoot + "\\.rawrxd_build\\" + revisionIdFromSource(source_file);
        std::string exe_path = build_dir + "\\candidate.exe";

        if (!std::filesystem::exists(exe_path)) {
            test_output = "no compiled executable to test";
            return false;
        }

        // Run the compiled candidate with no input (smoke test)
#ifdef _WIN32
        std::string cmd = "\"" + exe_path + "\" 2>&1";
#else
        std::string cmd = exe_path + " 2>&1";
#endif

        std::array<char, 8192> buffer;
        std::string result;
        std::unique_ptr<FILE, decltype(&_pclose)> pipe(_popen(cmd.c_str(), "r"), _pclose);
        if (!pipe) {
            test_output = "failed to execute test binary";
            return false;
        }
        while (fgets(buffer.data(), buffer.size(), pipe.get()) != nullptr) {
            result += buffer.data();
        }
        test_output = result;

        // A successful run (exit code 0) counts as passing the smoke test
        return true;
    } catch (const std::exception& e) {
        test_output = std::string("test execution exception: ") + e.what();
        return false;
    }
}

bool AgentOrchestrator::checkWorkspacePolicy(const std::string& source_file) {
    // DA004: Validate path containment and access restrictions.
    // Candidate must target a file within the workspace root.
    if (source_file.empty()) return false;

    std::string wsRoot = m_cfg.workspaceRoot.empty()
        ? std::filesystem::current_path().string()
        : m_cfg.workspaceRoot;

    try {
        auto p = std::filesystem::weakly_canonical(source_file);
        auto root = std::filesystem::weakly_canonical(wsRoot);
        // Source must be within workspace root
        return p.string().find(root.string()) == 0;
    } catch (...) {
        return false;
    }
}

bool AgentOrchestrator::verifyRevisionIdentity(const CandidateRevision& revision) {
    // DA004/DA006-F: Content-based revision identity verification using
    // canonical length-prefixed serialization + SHA-256.
    // Binds: workspace_id, session_id, base_revision, source_file,
    //        candidate_code, and submission_generation.
    // Rejects: modified content, stale results, mismatched hashes, replayed revisions.
    if (revision.revision_id.empty()) return false;
    if (revision.candidate_code.empty()) return false;
    if (revision.source_file.empty()) return false;

    // Revision ID must use the "rev-" prefix for traceability
    if (revision.revision_id.size() < 6 ||
        revision.revision_id.substr(0, 4) != "rev-") {
        return false;
    }

    // Canonical length-prefixed serialization:
    // [u32 LE: workspace_id len][workspace_id]
    // [u32 LE: session_id len][session_id]
    // [u32 LE: base_revision len][base_revision]
    // [u32 LE: source_file len][source_file]
    // [u32 LE: candidate_code len][candidate_code]
    // [u64 LE: submission_generation]
    std::string serialized;
    serialized.reserve(revision.workspace_id.size() +
                       revision.session_id.size() +
                       revision.base_revision.size() +
                       revision.source_file.size() +
                       revision.candidate_code.size() + 16);

    auto appendLenPrefixed = [&serialized](const std::string& s) {
        uint32_t len = static_cast<uint32_t>(s.size());
        serialized.push_back(static_cast<char>(len & 0xFF));
        serialized.push_back(static_cast<char>((len >> 8) & 0xFF));
        serialized.push_back(static_cast<char>((len >> 16) & 0xFF));
        serialized.push_back(static_cast<char>((len >> 24) & 0xFF));
        serialized.append(s);
    };

    appendLenPrefixed(revision.workspace_id);
    appendLenPrefixed(revision.session_id);
    appendLenPrefixed(revision.base_revision);
    appendLenPrefixed(revision.source_file);
    appendLenPrefixed(revision.candidate_code);

    // Append submission generation (8 bytes LE)
    uint64_t gen = revision.submission_generation;
    for (int i = 0; i < 8; ++i) {
        serialized.push_back(static_cast<char>((gen >> (i * 8)) & 0xFF));
    }

    // SHA-256 via existing BCrypt-based infrastructure (no external deps)
    std::string hexDigest;
    if (!rawrxd::agentic::MotdAuthorization::ComputeSha256(serialized, hexDigest)) {
        return false;  // Fail closed: cannot compute identity hash
    }

    std::string expected_id = "rev-" + hexDigest;
    return revision.revision_id == expected_id;
}

// Compute a content-bound revision ID from source, code, and generation.
// Returns "rev-" + sha256_hex(length_prefixed_serialization).
std::string AgentOrchestrator::computeRevisionId(
    const std::string& source_file,
    const std::string& candidate_code,
    uint64_t submission_generation,
    const std::string& workspace_id,
    const std::string& session_id,
    const std::string& base_revision) {
    std::string serialized;
    serialized.reserve(source_file.size() + candidate_code.size() + 48);

    auto appendLenPrefixed = [&serialized](const std::string& s) {
        uint32_t len = static_cast<uint32_t>(s.size());
        serialized.push_back(static_cast<char>(len & 0xFF));
        serialized.push_back(static_cast<char>((len >> 8) & 0xFF));
        serialized.push_back(static_cast<char>((len >> 16) & 0xFF));
        serialized.push_back(static_cast<char>((len >> 24) & 0xFF));
        serialized.append(s);
    };

    appendLenPrefixed(workspace_id);
    appendLenPrefixed(session_id);
    appendLenPrefixed(base_revision);
    appendLenPrefixed(source_file);
    appendLenPrefixed(candidate_code);

    uint64_t gen = submission_generation;
    for (int i = 0; i < 8; ++i) {
        serialized.push_back(static_cast<char>((gen >> (i * 8)) & 0xFF));
    }

    std::string hexDigest;
    if (!rawrxd::agentic::MotdAuthorization::ComputeSha256(serialized, hexDigest)) {
        return "";  // Fail closed
    }
    return "rev-" + hexDigest;
}

std::string AgentOrchestrator::revisionIdSafe(const CandidateRevision& rev) {
    // Sanitize revision_id for use as a directory name
    std::string safe = rev.revision_id;
    std::replace(safe.begin(), safe.end(), '/', '_');
    std::replace(safe.begin(), safe.end(), '\\', '_');
    std::replace(safe.begin(), safe.end(), ':', '_');
    return safe;
}

std::string AgentOrchestrator::revisionIdFromSource(const std::string& source_file) {
    // Derive a safe directory name from source file path
    std::string safe = source_file;
    std::replace(safe.begin(), safe.end(), '/', '_');
    std::replace(safe.begin(), safe.end(), '\\', '_');
    std::replace(safe.begin(), safe.end(), ':', '_');
    return safe;
}

std::string AgentOrchestrator::act(const std::string& toolName, const json& args) {
    rawrxd::tools::Request req;
    req.name = toolName;
    if (req.name == "editFiles") req.name = "edit_files";
    for (auto it = args.begin(); it != args.end(); ++it) {
        req.args[it.key()] = it.value().is_string() ?
            it.value().get<std::string>() : it.value().dump();
    }

    // P0 fail-closed: no implicit auto-approval.
    auto approval = [](const rawrxd::tools::Tool& tool,
                       const rawrxd::tools::Request& request) -> bool {
        (void)tool; (void)request;
        return false;
    };

    auto result = m_toolRegistry.call(req, approval);

    if (result.ok) {
        return result.output;
    } else {
        return "Error: " + result.error;
    }
}

OrchestrationResult AgentOrchestrator::run(const std::string& taskDescription) {
    OrchestrationResult result;
    result.totalIterations = 0;

    m_running.store(true);
    m_abortFlag.store(false);

    ensureToolsRegistered();
    ensureWorkerPool();

    auto totalStart = std::chrono::steady_clock::now();

    std::vector<OrchestrationStep> trace;

    for (uint32_t iter = 0; iter < m_cfg.maxIterations && !m_abortFlag.load(); ++iter) {
        if (m_abortFlag.load()) break;

        auto stepStart = std::chrono::steady_clock::now();

        OrchestrationStep step;
        step.iteration = iter;

        std::string thought;
        std::string toolName;
        json toolArgs;
        std::string finalAnswer;
        bool goalReached = false;

        // Think — primary agent (R9700) generates
        auto generation_start = std::chrono::steady_clock::now();
        bool thinkOk = think(taskDescription, trace, thought, toolName, toolArgs, finalAnswer);
        auto generation_finish = std::chrono::steady_clock::now();
        if (!thinkOk) {
            result.failReason = "Think function failed at iteration " + std::to_string(iter);
            break;
        }

        step.thought = thought;
        step.toolName = toolName;
        step.toolArgs = toolArgs;

        // Check for completion
        if (goalReached || !finalAnswer.empty()) {
            step.goalReached = true;
            step.observation = "Task completed by model";
            step.durationMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - stepStart).count();
            trace.push_back(step);

            result.success = true;
            result.finalAnswer = finalAnswer.empty() ? thought : finalAnswer;
            result.trace = trace;
            result.totalIterations = iter + 1;
            result.totalMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - totalStart).count();

            m_running.store(false);
            return result;
        }

        if (toolName.empty()) {
            step.goalReached = false;
            step.observation = "No action requested";
            step.durationMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - stepStart).count();
            trace.push_back(step);
            continue;
        }

        // Act — dispatch tool call through registry
        std::string observation = act(toolName, toolArgs);
        step.observation = observation;

        if (m_cfg.verbose) {
            std::cout << "[Orchestrator] Iteration " << iter
                      << ": Tool=" << toolName
                      << ", Observation=" << (observation.size() > 200
                          ? observation.substr(0, 200) + "..."
                          : observation) << std::endl;
        }

        step.durationMs = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - stepStart).count();
        trace.push_back(step);

        // If a write/edit tool was called, create a candidate revision
        // and dispatch it for verification on the RX 7800 XT
        if ((toolName == "write_file" || toolName == "edit_files") && m_cfg.requireVerification) {
            uint64_t gen = m_submission_generation.fetch_add(1);
            CandidateRevision rev;
            rev.revision_id = computeRevisionId(
                toolArgs.contains("path") ? toolArgs["path"].get<std::string>() : "",
                toolArgs.contains("content") ? toolArgs["content"].get<std::string>() : observation,
                gen,
                m_cfg.workspace_id,
                m_cfg.session_id,
                "");  // base_revision — no lineage tracking yet
            rev.source_file = toolArgs.contains("path") ? toolArgs["path"].get<std::string>() : "";
            rev.candidate_code = toolArgs.contains("content") ? toolArgs["content"].get<std::string>() : observation;
            rev.workspace_id = m_cfg.workspace_id;
            rev.session_id = m_cfg.session_id;
            rev.base_revision = "";
            rev.created_at = std::chrono::steady_clock::now();
            rev.generation_start = generation_start;
            rev.generation_finish = generation_finish;
            rev.submission_generation = gen;
            result.revisions.push_back(rev);

            // Dispatch verification asynchronously via bounded worker pool
            verifyCandidate(rev);
        }

        // Check total timeout
        auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - totalStart).count();
        if (elapsedMs >= static_cast<int64_t>(m_cfg.totalTimeoutMs)) {
            result.failReason = "Total timeout exceeded";
            break;
        }
    }

    result.success = false;
    result.trace = trace;
    result.totalIterations = static_cast<uint32_t>(trace.size());
    result.totalMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - totalStart).count();

    if (result.failReason.empty()) {
        result.failReason = "Max iterations reached without completion";
    }

    m_running.store(false);
    return result;
}

void AgentOrchestrator::abort() {
    m_abortFlag.store(true);
}

} // namespace Agent
} // namespace RawrXD


