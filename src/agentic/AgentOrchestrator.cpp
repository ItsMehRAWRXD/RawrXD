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
#include <initializer_list>
#include <utility>

namespace RawrXD {
namespace Agent {

namespace { int runShell(const std::string& cmd, std::string& output); }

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
                std::string result;
                const int status = runShell(fullCmd, result);
                if (status != 0) return {false, result, "exit=" + std::to_string(status)};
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
                std::string result;
                const int status = runShell(cmd, result);
                if (status != 0) return {false, result, "exit=" + std::to_string(status)};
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
                std::string result;
                const int status = runShell(cmd, result);
                if (status != 0) return {false, result, "exit=" + std::to_string(status)};
                return {true, result, ""};
            } catch (const std::exception& e) {
                return {false, "", e.what()};
            }
        }});

    m_toolRegistry.add({"git_status", "Show git status",
                        rawrxd::tools::Risk::ReadOnly, {},
        [wsRoot](const rawrxd::tools::Request&) -> rawrxd::tools::Result {
            try {
                std::string cmd;
#ifdef _WIN32
                cmd = "cd /D \"" + wsRoot + "\" && git status --porcelain";
#else
                cmd = "cd \"" + wsRoot + "\" && git status --porcelain";
#endif
                std::string result;
                const int status = runShell(cmd, result);
                if (status != 0) return {false, result, "exit=" + std::to_string(status)};
                return {true, result, ""};
            } catch (const std::exception& e) {
                return {false, "", e.what()};
            }
        }});

    m_toolRegistry.add({"git_diff", "Show git diff",
                        rawrxd::tools::Risk::ReadOnly, {},
        [wsRoot](const rawrxd::tools::Request&) -> rawrxd::tools::Result {
            try {
                std::string cmd;
#ifdef _WIN32
                cmd = "cd /D \"" + wsRoot + "\" && git diff";
#else
                cmd = "cd \"" + wsRoot + "\" && git diff";
#endif
                std::string result;
                const int status = runShell(cmd, result);
                if (status != 0) return {false, result, "exit=" + std::to_string(status)};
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

namespace {

namespace rfs = std::filesystem;

std::string workspaceRootOf(const std::string& configured) {
    return configured.empty() ? rfs::current_path().string() : configured;
}

// Relative paths are anchored at the workspace root, never at the process
// working directory. Containment is compared per path component.
bool resolveInWorkspace(const std::string& wsRoot, const std::string& path, rfs::path& out) {
    if (path.empty() || path.find('\0') != std::string::npos) return false;
    try {
        const rfs::path root = rawrxd::tools::canonical_root(wsRoot);
        const rfs::path given = rawrxd::tools::utf8_path(rawrxd::tools::trim_path_argument(path));
        if (given.empty()) return false;
        // Drive-relative ("C:file") and root-relative ("\\file") forms are ambiguous.
        if (!given.is_absolute() && (given.has_root_name() || given.has_root_directory())) return false;
#ifdef _WIN32
        // A colon below the drive names an alternate data stream.
        if (given.relative_path().wstring().find(L':') != std::wstring::npos) return false;
#endif
        const rfs::path resolved = rfs::weakly_canonical(given.is_absolute() ? given : root / given);
        auto a = root.begin();
        auto b = resolved.begin();
        for (; a != root.end() && !a->empty(); ++a, ++b) {
            if (b == resolved.end() || *a != *b) return false;
        }
        if (b == resolved.end() || b->empty()) return false;  // the root itself
        out = resolved;
        return true;
    } catch (...) {
        return false;
    }
}

#ifdef _WIN32
std::wstring quoteArg(const std::wstring& arg) {
    if (!arg.empty() && arg.find_first_of(L" \t\n\v\"") == std::wstring::npos) return arg;
    std::wstring out = L"\"";
    size_t slashes = 0;
    for (wchar_t c : arg) {
        if (c == L'\\') { ++slashes; continue; }
        out.append(c == L'"' ? slashes * 2 + 1 : slashes, L'\\');
        slashes = 0;
        out.push_back(c);
    }
    out.append(slashes * 2, L'\\');
    out.push_back(L'"');
    return out;
}

struct OwnedHandle {
    HANDLE h = nullptr;
    OwnedHandle() = default;
    explicit OwnedHandle(HANDLE v) : h(v == INVALID_HANDLE_VALUE ? nullptr : v) {}
    OwnedHandle(const OwnedHandle&) = delete;
    OwnedHandle& operator=(const OwnedHandle&) = delete;
    ~OwnedHandle() { reset(); }
    void reset() { if (h) CloseHandle(h); h = nullptr; }
};
#endif

struct StepOutcome {
    bool launched = false;
    bool timedOut = false;
    bool cancelled = false;
    int exitCode = -1;
    std::string output;
};

constexpr size_t MAX_STEP_OUTPUT = 16 * 1024;

StepOutcome runStep(const RepairStep& step, const std::string& defaultDir,
                    const std::atomic<bool>* cancel = nullptr) {
    StepOutcome o;
    if (cancel && cancel->load()) { o.cancelled = true; o.output = "cancelled"; return o; }
    if (step.argv.empty()) { o.output = "empty command"; return o; }
    const std::string dir = step.workingDir.empty() ? defaultDir : step.workingDir;
#ifdef _WIN32
    try {
        const rfs::path exe = rawrxd::tools::utf8_path(step.argv[0]);
        if (!exe.is_absolute()) { o.output = "command executable must be an absolute path"; return o; }
        std::wstring cmd;
        for (const auto& a : step.argv) {
            if (!cmd.empty()) cmd.push_back(L' ');
            cmd += quoteArg(rawrxd::tools::utf8_path(a).wstring());
        }
        SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
        HANDLE r = nullptr, w = nullptr;
        if (!CreatePipe(&r, &w, &sa, 0)) { o.output = "cannot create pipe"; return o; }
        OwnedHandle rd(r), wr(w);
        SetHandleInformation(r, HANDLE_FLAG_INHERIT, 0);
        OwnedHandle nul(CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    &sa, OPEN_EXISTING, 0, nullptr));
        OwnedHandle job(CreateJobObjectW(nullptr, nullptr));
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        limits.BasicLimitInformation.LimitFlags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        if (!job.h || !SetInformationJobObject(job.h, JobObjectExtendedLimitInformation, &limits, sizeof(limits))) {
            o.output = "cannot create job object";
            return o;
        }
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = nul.h;
        si.hStdOutput = w;
        si.hStdError = w;
        PROCESS_INFORMATION pi{};
        const std::wstring wdir = rfs::path(dir).wstring();
        if (!CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, TRUE,
                            CREATE_NO_WINDOW | CREATE_SUSPENDED, nullptr,
                            wdir.empty() ? nullptr : wdir.c_str(), &si, &pi)) {
            o.output = "cannot start " + step.argv[0] + " (error " + std::to_string(GetLastError()) + ")";
            return o;
        }
        OwnedHandle proc(pi.hProcess), thread(pi.hThread);
        if (!AssignProcessToJobObject(job.h, proc.h)) {
            TerminateProcess(proc.h, 1);
            o.output = "cannot isolate process";
            return o;
        }
        ResumeThread(thread.h);
        wr.reset();
        o.launched = true;

        auto drain = [&]() {
            char buf[4096];
            DWORD avail = 0;
            for (int i = 0; i < 256 && PeekNamedPipe(rd.h, nullptr, 0, nullptr, &avail, nullptr) && avail; ++i) {
                DWORD n = 0;
                if (!ReadFile(rd.h, buf, (std::min<DWORD>)(avail, sizeof(buf)), &n, nullptr) || !n) break;
                if (o.output.size() < MAX_STEP_OUTPUT)
                    o.output.append(buf, (std::min<size_t>)(n, MAX_STEP_OUTPUT - o.output.size()));
            }
        };
        const auto start = std::chrono::steady_clock::now();
        for (;;) {
            drain();
            const bool exited = WaitForSingleObject(proc.h, 10) == WAIT_OBJECT_0;
            // Checked even after exit, so a cancelled step never reports success.
            if (cancel && cancel->load()) {
                o.cancelled = true;
                TerminateJobObject(job.h, 1);
                WaitForSingleObject(proc.h, 5000);
                // Children must be gone before the caller rolls files back.
                for (int i = 0; i < 500; ++i) {
                    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info{};
                    if (!QueryInformationJobObject(job.h, JobObjectBasicAccountingInformation,
                                                   &info, sizeof(info), nullptr) || info.ActiveProcesses == 0) break;
                    Sleep(10);
                }
                break;
            }
            if (exited) break;
            const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - start).count();
            if (ms >= step.timeoutMs) {
                o.timedOut = true;
                TerminateJobObject(job.h, 1);
                WaitForSingleObject(proc.h, 5000);
                break;
            }
        }
        TerminateJobObject(job.h, 1);  // leftover children
        drain();
        DWORD code = 1;
        if (!GetExitCodeProcess(proc.h, &code)) code = 1;
        o.exitCode = (o.timedOut || o.cancelled) ? -1 : static_cast<int>(code);
        if (o.cancelled) o.output += "\n[cancelled]";
    } catch (const std::exception& e) {
        o.output = e.what();
        o.exitCode = -1;
    }
#else
    (void)dir;
    o.output = "bounded repair commands require Windows";
#endif
    return o;
}

// Captures output and the real exit status of a legacy shell command.
int runShell(const std::string& cmd, std::string& output) {
    output.clear();
#ifdef _WIN32
    FILE* pipe = _popen(cmd.c_str(), "r");
#else
    FILE* pipe = popen(cmd.c_str(), "r");
#endif
    if (!pipe) { output = "failed to execute"; return -1; }
    std::array<char, 8192> buffer;
    while (fgets(buffer.data(), static_cast<int>(buffer.size()), pipe) != nullptr) output += buffer.data();
#ifdef _WIN32
    return _pclose(pipe);
#else
    return pclose(pipe);
#endif
}

}  // namespace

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
        // An executable left by an earlier candidate must not count for this one.
        std::filesystem::remove(build_dir + "\\candidate.exe", ec);

        // Compile with cl.exe (MSVC) — actual compiler invocation
#ifdef _WIN32
        std::string cmd = "cd /D \"" + build_dir + "\" && cl.exe /nologo /EHsc /Fe:candidate.exe candidate.cpp 2>&1";
#else
        std::string cmd = "cd \"" + build_dir + "\" && g++ -std=c++17 -o candidate candidate.cpp 2>&1";
#endif

        const int status = runShell(cmd, build_output);

        // Check if executable was produced
        std::string exe_path = build_dir + "\\candidate.exe";
        bool exe_exists = std::filesystem::exists(exe_path);
        return status == 0 && exe_exists;
    } catch (const std::exception& e) {
        build_output = std::string("compilation exception: ") + e.what();
        return false;
    }
}

bool AgentOrchestrator::runCandidateTests(const std::string& source_file,
                                           const std::string&,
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
        RepairStep step;
        step.argv = {rawrxd::tools::path_utf8(std::filesystem::absolute(exe_path))};
        step.workingDir = build_dir;
        step.timeoutMs = 30000;
        const StepOutcome run = runStep(step, wsRoot);
        test_output = run.output;
        if (run.timedOut) test_output += "\n[timed out]";
        else if (run.exitCode != 0) test_output += "\n[exit code " + std::to_string(run.exitCode) + "]";
        return run.launched && !run.timedOut && run.exitCode == 0;
#else
        return runShell(exe_path + " 2>&1", test_output) == 0;
#endif
    } catch (const std::exception& e) {
        test_output = std::string("test execution exception: ") + e.what();
        return false;
    }
}

std::string AgentOrchestrator::resolveWorkspacePath(const std::string& path) const {
    rfs::path p;
    return resolveInWorkspace(workspaceRootOf(m_cfg.workspaceRoot), path, p)
        ? rawrxd::tools::path_utf8(p) : std::string();
}

bool AgentOrchestrator::checkWorkspacePolicy(const std::string& source_file) {
    // DA004: Validate path containment and access restrictions.
    // Candidate must target a file within the workspace root.
    rfs::path p;
    return resolveInWorkspace(workspaceRootOf(m_cfg.workspaceRoot), source_file, p);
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
            step.durationMs = static_cast<double>(std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - stepStart).count());
            trace.push_back(step);

            result.success = true;
            result.finalAnswer = finalAnswer.empty() ? thought : finalAnswer;
            result.trace = trace;
            result.totalIterations = iter + 1;
            result.totalMs = static_cast<double>(std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - totalStart).count());

            m_running.store(false);
            return result;
        }

        if (toolName.empty()) {
            step.goalReached = false;
            step.observation = "No action requested";
            step.durationMs = static_cast<double>(std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - stepStart).count());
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

        step.durationMs = static_cast<double>(std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - stepStart).count());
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
    result.totalMs = static_cast<double>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - totalStart).count());

    if (result.failReason.empty()) {
        result.failReason = "Max iterations reached without completion";
    }

    m_running.store(false);
    return result;
}

// ---- FG178: bounded repair ----
namespace {

constexpr uint32_t MAX_REPAIR_ATTEMPTS = 10;
constexpr uint32_t MAX_REPAIR_TURNS = 20;
constexpr size_t MAX_FEEDBACK = 6000;

std::string clip(std::string s, size_t n = MAX_FEEDBACK) {
    s.erase(std::remove(s.begin(), s.end(), '\r'), s.end());
    return s.size() <= n ? s : s.substr(0, n) + "\n...[truncated]";
}

// Process output and model text may hold invalid UTF-8, which the JSON
// transport rejects.
std::string safeText(const std::string& s) {
    return json::parse(json(s).dump(-1, ' ', false, json::error_handler_t::replace)).get<std::string>();
}

std::string describeFailures(const std::vector<RepairCheckResult>& results) {
    std::ostringstream out;
    for (const auto& r : results) {
        if (r.passed) continue;
        out << "Check '" << r.name << "' FAILED at step " << (r.failedStep + 1) << ": ";
        if (!r.launched) out << "could not start";
        else if (r.timedOut) out << "timed out";
        else out << "exit code " << r.exitCode;
        out << "\n" << clip(r.output, 3000) << "\n";
    }
    return safeText(clip(out.str()));
}

// ---- FG116: progress, cancellation, escalation and reporting ----

// A failing observer must not disturb the repair or its rollback.
void notifyProgress(const RepairRequest& req, const char* stage, const std::string& detail) {
    if (!req.onProgress) return;
    try {
        req.onProgress(stage, safeText(detail));
    } catch (...) {
    }
}

RepairCheckResult runCheckSteps(const RepairCheck& check, const std::string& workspaceRoot,
                                const std::atomic<bool>* cancel, bool* cancelled) {
    RepairCheckResult r;
    r.name = check.name;
    if (check.steps.empty()) { r.output = "check has no steps"; return r; }
    for (size_t i = 0; i < check.steps.size(); ++i) {
        StepOutcome s = runStep(check.steps[i], workspaceRoot, cancel);
        r.launched = s.launched;
        r.timedOut = s.timedOut;
        r.exitCode = s.exitCode;
        r.failedStep = i;
        r.output = std::move(s.output);
        if (s.cancelled) {
            if (cancelled) *cancelled = true;
            return r;
        }
        if (!s.launched || s.timedOut || s.exitCode != 0) return r;
    }
    r.passed = true;
    return r;
}

RepairCheckResult runObservedCheck(const RepairRequest& req, const RepairCheck& check,
                                   const std::string& root, bool& cancelled) {
    notifyProgress(req, "check", check.name);
    if (cancelled) {
        RepairCheckResult r;
        r.name = check.name;
        r.output = "cancelled";
        return r;
    }
    return runCheckSteps(check, root, req.cancel, &cancelled);
}

bool runAllChecks(const RepairRequest& req, const std::string& root, std::vector<RepairCheckResult>& out,
                  bool& cancelled) {
    out.clear();
    bool all = !req.checks.empty();
    for (const auto& c : req.checks) {
        if (req.cancel && req.cancel->load()) cancelled = true;
        if (cancelled) return false;
        out.push_back(runObservedCheck(req, c, root, cancelled));
        if (cancelled) return false;
        all = all && out.back().passed;
    }
    return all;
}

json toolSchema(const char* name, const char* description,
                std::initializer_list<std::pair<const char*, const char*>> params) {
    json props = json::object();
    json required = json::array();
    for (const auto& p : params) {
        props[p.first] = {{"type", "string"}, {"description", p.second}};
        required.push_back(p.first);
    }
    return {{"type", "function"},
            {"function", {{"name", name}, {"description", description},
                          {"parameters", {{"type", "object"}, {"properties", props}, {"required", required}}}}}};
}

// Accepts only a single explicit JSON object, optionally fenced. Prose is
// never interpreted as a tool call.
bool parseJsonCall(std::string text, std::string& name, json& args) {
    text = rawrxd::tools::trim_path_argument(text);
    if (text.rfind("```", 0) == 0) {
        const size_t open = text.find('\n');
        const size_t close = text.rfind("```");
        if (open == std::string::npos || close <= open) return false;
        text = text.substr(open + 1, close - open - 1);
    } else if (text.rfind("<tool_call>", 0) == 0) {
        const size_t close = text.find("</tool_call>");
        if (close == std::string::npos) return false;
        text = text.substr(11, close - 11);
    }
    const json j = json::parse(text, nullptr, false);
    if (!j.is_object() || !j.contains("name") || !j["name"].is_string()) return false;
    name = j["name"].get<std::string>();
    args = j.contains("arguments") ? j["arguments"] : json::object();
    return true;
}

struct RepairFile {
    std::string name;
    rfs::path path;
    std::string original;
};

// Restores every writable file unless the repair was committed.
class RollbackGuard {
public:
    explicit RollbackGuard(const std::vector<RepairFile>& files) : m_files(files) {}
    ~RollbackGuard() { if (m_armed) restore(); }
    void commit() { m_armed = false; }
    bool restore() {
        m_armed = false;
        bool ok = true;
        for (const auto& f : m_files) {
            try {
                std::error_code ec;
                if (rfs::is_regular_file(f.path, ec) && rawrxd::tools::read_text(f.path) == f.original) continue;
                rawrxd::tools::write_atomic(f.path, f.original);
                ok = (rawrxd::tools::read_text(f.path) == f.original) && ok;
            } catch (...) {
                ok = false;
            }
        }
        return ok;
    }
private:
    const std::vector<RepairFile>& m_files;
    bool m_armed = true;
};

bool samePath(const rfs::path& a, const rfs::path& b) {
    std::error_code ec;
    return a == b || (rfs::equivalent(a, b, ec) && !ec);
}

bool aliasesPath(const rfs::path& a, const rfs::path& b) {
    if (samePath(a, b)) return true;
#ifdef _WIN32
    const std::wstring x = rfs::path(a).make_preferred().wstring();
    const std::wstring y = rfs::path(b).make_preferred().wstring();
    return CompareStringOrdinal(x.c_str(), static_cast<int>(x.size()), y.c_str(), static_cast<int>(y.size()),
                                TRUE) == CSTR_EQUAL;
#else
    return false;
#endif
}

// Validates the report destination independently of the rest of the request,
// so that rejected requests can be reported too. Leaves `out` empty on error.
std::string resolveReportPath(const RepairRequest& req, const std::string& workspaceRoot, rfs::path& out) {
    out.clear();
    if (req.reportPath.empty()) return {};
    try {
        if (req.reportPath.find('\0') != std::string::npos) return "invalid report path";
        const rfs::path given = rawrxd::tools::utf8_path(req.reportPath);
        if (!given.is_absolute()) return "report path must be absolute";
        if (!given.has_filename()) return "report path must name a file";
#ifdef _WIN32
        if (given.relative_path().wstring().find(L':') != std::wstring::npos) return "invalid report path";
        const std::wstring leaf = given.filename().wstring();
        if (leaf.back() == L'.' || leaf.back() == L' ') return "invalid report path";
#endif
        const rfs::path resolved = rfs::weakly_canonical(given);
        std::error_code ec;
        if (rfs::exists(resolved, ec) && !rfs::is_regular_file(resolved, ec)) return "report path is not a file";
        const rfs::path root = rawrxd::tools::canonical_root(workspaceRootOf(workspaceRoot));
        for (const auto& name : req.writableFiles) {
            rfs::path file;
            try {
                const rfs::path rel = rawrxd::tools::utf8_path(rawrxd::tools::trim_path_argument(name));
                if (rel.empty()) continue;
                file = rfs::weakly_canonical(rel.is_absolute() ? rel : root / rel);
            } catch (...) {
                continue;
            }
            // write_atomic() stages each writable file beside it.
            rfs::path staging = file;
            staging += ".rawrxd_tmp";
            if (aliasesPath(resolved, file) || aliasesPath(resolved, staging))
                return "report path aliases writable file: " + name;
        }
        out = resolved;
        return {};
    } catch (const std::exception& e) {
        return std::string("invalid report path: ") + e.what();
    } catch (...) {
        return "invalid report path";
    }
}

bool writeReport(const RepairRequest& req, const std::string& workspaceRoot, const RepairResult& result) {
    rfs::path tmp;
    try {
        rfs::path target;
        if (!resolveReportPath(req, workspaceRoot, target).empty() || target.empty()) return false;
        const std::string body = repairResultToJson(result).dump(2, ' ', false, json::error_handler_t::replace) + "\n";
        rfs::create_directories(target.parent_path());
        static std::atomic<uint32_t> counter{0};
        const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
        tmp = target;
        tmp += "." + std::to_string(stamp) + "." + std::to_string(counter.fetch_add(1)) + ".tmp";
#ifdef _WIN32
        {
            OwnedHandle h(CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
            if (!h.h) return false;
            DWORD written = 0;
            const bool ok = WriteFile(h.h, body.data(), static_cast<DWORD>(body.size()), &written, nullptr) &&
                            written == body.size() && FlushFileBuffers(h.h);
            h.reset();
            if (ok && MoveFileExW(tmp.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
                return true;
        }
#else
        {
            std::ofstream o(tmp, std::ios::binary | std::ios::trunc);
            o.write(body.data(), static_cast<std::streamsize>(body.size()));
            o.close();
            if (o) { rfs::rename(tmp, target); return true; }
        }
#endif
    } catch (...) {
    }
    if (!tmp.empty()) { std::error_code ec; rfs::remove(tmp, ec); }
    return false;
}

void fillBlocker(RepairResult& result, const RepairRequest& req, const std::vector<RepairFile>& files,
                 const char* kind) {
    RepairBlocker b;
    b.escalated = true;
    b.kind = kind;
    b.attemptsUsed = static_cast<uint32_t>(result.attempts.size());
    b.maxAttempts = req.maxAttempts;
    for (const auto& f : files) b.files.push_back(f.name);

    // Prefer the latest observed test failure over a bare stop reason.
    for (auto it = result.attempts.rbegin(); it != result.attempts.rend() && b.lastFailure.empty(); ++it) {
        if (it->evaluated && !it->checks.empty() && !it->passed) b.lastFailure = describeFailures(it->checks);
        if (b.lastFailure.empty() && !it->passed) b.lastFailure = it->failure;
    }
    if (b.lastFailure.empty()) b.lastFailure = describeFailures(result.baseline);
    if (b.lastFailure.empty()) b.lastFailure = result.reason;

    const std::string used = std::to_string(b.attemptsUsed) + " of " + std::to_string(b.maxAttempts) + " attempts";
    std::string what;
    if (b.kind == "attempts_exhausted") what = "Automatic repair failed after " + used + ".";
    else if (b.kind == "backend_failed") what = "Automatic repair stopped because the model backend failed (" + used + " used).";
    else if (b.kind == "timeout") what = "Automatic repair ran out of time (" + used + " used).";
    else if (b.kind == "cancelled") what = "Automatic repair was cancelled (" + used + " used).";
    else if (b.kind == "rollback_failed") what = "Automatic repair failed and the original files could not be restored (" + used + " used).";
    else what = "Automatic repair stopped on an error (" + used + " used).";
    if (b.kind != "rollback_failed") what += " The original files are in place.";
    b.summary = what + " Human review is needed. Reason: " + clip(result.reason, 500);
    result.blocker = std::move(b);
}

json checksToJson(const std::vector<RepairCheckResult>& checks) {
    json out = json::array();
    for (const auto& c : checks)
        out.push_back({{"name", safeText(c.name)}, {"launched", c.launched}, {"timed_out", c.timedOut},
                       {"passed", c.passed}, {"exit_code", c.exitCode}, {"failed_step", c.failedStep},
                       {"output", safeText(c.output)}});
    return out;
}

json stringsToJson(const std::vector<std::string>& values) {
    json out = json::array();
    for (const auto& v : values) out.push_back(safeText(v));
    return out;
}

}  // namespace

const char* repairOutcomeName(RepairOutcome outcome) {
    switch (outcome) {
    case RepairOutcome::Repaired: return "repaired";
    case RepairOutcome::RolledBack: return "rolled_back";
    case RepairOutcome::RollbackFailed: return "rollback_failed";
    case RepairOutcome::NotNeeded: return "not_needed";
    case RepairOutcome::Rejected: return "rejected";
    }
    return "rejected";
}

json repairResultToJson(const RepairResult& result) {
    json attempts = json::array();
    for (const auto& a : result.attempts) {
        json actions = json::array();
        for (const auto& x : a.actions)
            actions.push_back({{"tool", safeText(x.tool)}, {"target", safeText(x.target)}, {"allowed", x.allowed},
                               {"ok", x.ok}, {"detail", safeText(x.detail)}});
        attempts.push_back({{"index", a.index}, {"feedback_given", safeText(a.feedbackGiven)},
                            {"actions", std::move(actions)}, {"checks", checksToJson(a.checks)},
                            {"revision_ids", stringsToJson(a.revisionIds)}, {"writes", a.writes},
                            {"evaluated", a.evaluated}, {"passed", a.passed}, {"failure", safeText(a.failure)}});
    }
    const RepairBlocker& b = result.blocker;
    json blocker = {{"escalated", b.escalated}, {"kind", safeText(b.kind)}, {"summary", safeText(b.summary)},
                    {"last_failure", safeText(b.lastFailure)}, {"attempts_used", b.attemptsUsed},
                    {"max_attempts", b.maxAttempts}, {"files", stringsToJson(b.files)}};
    return {{"outcome", repairOutcomeName(result.outcome)}, {"reason", safeText(result.reason)},
            {"baseline", checksToJson(result.baseline)}, {"attempts", std::move(attempts)},
            {"backend_failed", result.backendFailed}, {"completion_tokens", result.completionTokens},
            {"blocker", std::move(blocker)}};
}

RepairCheckResult AgentOrchestrator::runRepairCheck(const RepairCheck& check, const std::string& workspaceRoot) {
    return runCheckSteps(check, workspaceRoot, nullptr, nullptr);
}

RepairResult AgentOrchestrator::repair(const RepairRequest& req) {
    RepairResult result;
    rfs::path reportFile;
    const std::string reportError = resolveReportPath(req, m_cfg.workspaceRoot, reportFile);
    bool cancelSeen = false;
    auto cancelled = [&]() {
        if (req.cancel && req.cancel->load()) cancelSeen = true;
        return cancelSeen;
    };
    bool attemptOpen = false;
    auto endAttempt = [&]() {
        if (!attemptOpen || result.attempts.empty()) return;
        attemptOpen = false;
        const RepairAttempt& at = result.attempts.back();
        notifyProgress(req, "attempt_end", "attempt " + std::to_string(at.index) +
                       (at.passed ? " passed" : " failed: " + clip(at.failure, 500)));
    };
    auto execute = [&]() -> RepairResult {
    auto reject = [&](const std::string& why) {
        result.outcome = RepairOutcome::Rejected;
        result.reason = why;
        return result;
    };
    if (m_cfg.workspaceRoot.empty()) return reject("repair requires an explicit workspace root");
    if (req.maxAttempts == 0 || req.maxAttempts > MAX_REPAIR_ATTEMPTS) return reject("maxAttempts out of range");
    if (req.maxTurnsPerAttempt == 0 || req.maxTurnsPerAttempt > MAX_REPAIR_TURNS) return reject("maxTurnsPerAttempt out of range");
    if (req.maxFileBytes == 0 || req.maxFileBytes > 1024 * 1024) return reject("maxFileBytes out of range");
    if (req.writableFiles.empty()) return reject("no writable files");
    if (req.checks.empty()) return reject("no checks registered");

    std::string root;
    std::vector<RepairFile> writable, readable;
    try {
        const rfs::path r = rawrxd::tools::canonical_root(m_cfg.workspaceRoot);
        if (!rfs::is_directory(r)) return reject("workspace root is not a directory");
        root = r.string();
        auto load = [&](const std::vector<std::string>& names, std::vector<RepairFile>& into) -> std::string {
            for (const auto& n : names) {
                RepairFile f;
                f.name = n;
                if (!resolveInWorkspace(root, n, f.path)) return "path outside workspace: " + n;
                if (!rfs::is_regular_file(f.path)) return "not a file: " + n;
                for (const auto* list : {&writable, &readable})
                    for (const auto& other : *list)
                        if (samePath(other.path, f.path)) return "duplicate file: " + n;
                f.original = rawrxd::tools::read_text(f.path, req.maxFileBytes);
                into.push_back(std::move(f));
            }
            return {};
        };
        std::string err = load(req.writableFiles, writable);
        if (err.empty()) err = load(req.readableFiles, readable);
        if (!err.empty()) return reject(err);
        for (size_t i = 0; i < req.checks.size(); ++i) {
            const auto& c = req.checks[i];
            if (c.name.empty() || c.steps.empty()) return reject("invalid check");
            for (size_t k = 0; k < i; ++k)
                if (req.checks[k].name == c.name) return reject("duplicate check: " + c.name);
            for (const auto& s : c.steps) {
                if (s.argv.empty() || s.timeoutMs == 0) return reject("invalid step in check " + c.name);
                const rfs::path exe = rawrxd::tools::utf8_path(s.argv[0]);
                if (!exe.is_absolute()) return reject("check executable must be absolute: " + s.argv[0]);
                for (const auto& f : writable)
                    if (samePath(rfs::weakly_canonical(exe), f.path)) return reject("check executable is writable");
            }
        }
    } catch (const std::exception& e) {
        return reject(e.what());
    }
    if (!reportError.empty()) return reject(reportError);

    InferenceBackend* backend = req.backend;
    if (!backend && m_router && m_router->IsInitialized()) {
        const BackendMode mode = m_router->GetMode();
        if (mode == BackendMode::Ollama) backend = m_router->GetPrimaryOllamaBackend();
        else if (mode == BackendMode::Deep2) backend = m_router->GetBackendPtr(BackendKind::Deep2);
    }
    if (!backend || !backend->IsInitialized()) return reject("no explicitly selected inference backend");

    m_running.store(true);
    m_abortFlag.store(false);
    struct RunningGuard { std::atomic<bool>& f; ~RunningGuard() { f.store(false); } } running{m_running};
    const auto start = std::chrono::steady_clock::now();
    auto expired = [&]() {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - start).count() >= req.totalTimeoutMs;
    };

    RollbackGuard guard(writable);
    auto fail = [&](const std::string& why, const char* kind) {
        if (attemptOpen && !result.attempts.empty()) {
            RepairAttempt& at = result.attempts.back();
            if (at.failure.empty()) at.failure = why;
            endAttempt();
        }
        notifyProgress(req, "rollback", why);
        const bool restored = guard.restore();
        result.outcome = restored ? RepairOutcome::RolledBack : RepairOutcome::RollbackFailed;
        result.reason = restored ? why : why + "; rollback could not be verified";
        fillBlocker(result, req, writable, restored ? kind : "rollback_failed");
        return result;
    };
    auto stop = [&]() { return m_abortFlag.load() ? fail("aborted", "cancelled") : fail("cancelled", "cancelled"); };

    try {
        if (cancelled()) return stop();
        notifyProgress(req, "baseline", "running " + std::to_string(req.checks.size()) + " check(s)");
        const bool baselinePassed = runAllChecks(req, root, result.baseline, cancelSeen);
        if (cancelled()) return stop();
        if (baselinePassed) {
            guard.commit();
            result.outcome = RepairOutcome::NotNeeded;
            result.reason = "all checks already pass";
            return result;
        }
        for (const auto& b : result.baseline)
            if (!b.launched) return reject("check could not start: " + b.name + ": " + b.output);

        std::string writableList, checkList;
        for (const auto& f : writable) writableList += (writableList.empty() ? "" : ", ") + f.name;
        for (const auto& c : req.checks) checkList += (checkList.empty() ? "" : ", ") + c.name;

        const json tools = json::array({
            toolSchema("read_file", "Read an allowed file.", {{"path", "Workspace-relative path"}}),
            toolSchema("edit_file", "Replace one exact, unique piece of text in a writable file.",
                       {{"path", "Workspace-relative path"}, {"old", "Exact existing text"}, {"new", "Replacement text"}}),
            toolSchema("write_file", "Replace the whole content of a writable file.",
                       {{"path", "Workspace-relative path"}, {"content", "Complete new file content"}}),
            toolSchema("run_tests", "Run one registered test and report its result.",
                       {{"name", "Registered check name"}})});

        const std::string system =
            "You are a code repair agent. Fix the defect so that the independent tests pass.\n"
            "Act only through tool calls. Writable files: " + writableList + ". Registered tests: " + checkList + ".\n"
            "Make the smallest correct change with one edit_file or write_file call. "
            "The tests run automatically after your change. "
            "Only passing tests count as success. Do not explain in prose.";

        std::string feedback = describeFailures(result.baseline);
        std::string history;

        for (uint32_t i = 1; i <= req.maxAttempts; ++i) {
            if (cancelled()) return stop();
            result.attempts.emplace_back();
            RepairAttempt& at = result.attempts.back();
            at.index = i;
            at.feedbackGiven = feedback;
            std::string log;
            attemptOpen = true;
            notifyProgress(req, "attempt_start", "attempt " + std::to_string(i) + " of " + std::to_string(req.maxAttempts));

            // A turn that changes a file closes the attempt.
            for (uint32_t turn = 0; turn < req.maxTurnsPerAttempt && !at.writes; ++turn) {
                if (m_abortFlag.load() || cancelled()) return stop();
                if (expired()) return fail("repair time limit exceeded", "timeout");

                std::ostringstream prompt;
                prompt << "Goal: " << req.goal << "\nRepair attempt " << i << " of " << req.maxAttempts << ".\n\n";
                for (const auto& f : writable)
                    prompt << "Current content of " << f.name << ":\n```\n" << rawrxd::tools::read_text(f.path) << "\n```\n\n";
                for (const auto& f : readable)
                    prompt << "Read-only file " << f.name << ":\n```\n" << clip(f.original, 4000) << "\n```\n\n";
                if (!history.empty()) prompt << "Earlier test failures:\n" << history.substr(history.size() > 4000 ? history.size() - 4000 : 0) << "\n";
                prompt << "Independent test failures:\n" << feedback << "\n";
                if (!log.empty()) prompt << "Actions in this attempt:\n" << clip(log, 3000) << "\n";
                prompt << "Call edit_file or write_file to fix the defect.";

                std::vector<ChatMessage> messages{{"system", system, "", json::array()},
                                                  {"user", safeText(prompt.str()), "", json::array()}};
                InferenceResult reply = backend->ChatSync(messages, tools);
                if (m_abortFlag.load() || cancelled()) return stop();
                if (!reply.success) {
                    result.backendFailed = true;
                    at.failure = "inference failed: " + reply.error_message;
                    return fail(at.failure, "backend_failed");
                }
                result.completionTokens += reply.completion_tokens;

                auto calls = reply.tool_calls;
                if (calls.empty()) {
                    std::string n;
                    json a;
                    if (parseJsonCall(reply.response, n, a)) calls.emplace_back(n, a);
                }
                if (calls.empty()) {
                    at.actions.push_back({"", "", false, false, "no tool call"});
                    notifyProgress(req, "action", "no tool call");
                    log += "- No tool call received. Use one of the provided tools.\n";
                    continue;
                }
                if (calls.size() > 4) calls.resize(4);

                for (const auto& call : calls) {
                    if (cancelled()) return stop();
                    RepairAction act;
                    act.tool = call.first;
                    const json& args = call.second;
                    auto finish = [&](bool ok, const std::string& detail) {
                        act.ok = ok;
                        act.detail = detail;
                        log += "- " + act.tool + " " + act.target + ": " + (ok ? "" : "ERROR ") + clip(detail, 1500) + "\n";
                        at.actions.push_back(act);
                        notifyProgress(req, "action", act.tool + " " + act.target + ": " +
                                       (ok ? "" : "ERROR ") + clip(detail, 500));
                    };
                    std::vector<std::string> expected;
                    if (act.tool == "read_file") expected = {"path"};
                    else if (act.tool == "edit_file") expected = {"path", "old", "new"};
                    else if (act.tool == "write_file") expected = {"path", "content"};
                    else if (act.tool == "run_tests") expected = {"name"};
                    else { finish(false, "tool not permitted"); continue; }

                    bool shapeOk = args.is_object() && args.size() == expected.size();
                    for (const auto& k : expected)
                        shapeOk = shapeOk && args.contains(k) && args[k].is_string();
                    if (!shapeOk) { finish(false, "invalid arguments"); continue; }
                    auto arg = [&](const char* k) { return args[k].get<std::string>(); };

                    if (act.tool == "run_tests") {
                        act.target = arg("name");
                        const auto known = std::find_if(req.checks.begin(), req.checks.end(),
                                                        [&](const RepairCheck& c) { return c.name == act.target; });
                        if (known == req.checks.end()) { finish(false, "test command not permitted"); continue; }
                        act.allowed = true;
                        if (at.writes) { finish(true, "tests scheduled"); break; }
                        const RepairCheckResult probe = runObservedCheck(req, *known, root, cancelSeen);
                        finish(probe.passed, probe.passed ? "passed" : describeFailures({probe}));
                        if (cancelled()) return stop();
                        continue;
                    }

                    act.target = arg("path");
                    rfs::path p;
                    if (!resolveInWorkspace(root, act.target, p)) { finish(false, "path outside workspace"); continue; }
                    auto find = [&](const std::vector<RepairFile>& list) -> const RepairFile* {
                        for (const auto& f : list) if (samePath(f.path, p)) return &f;
                        return nullptr;
                    };
                    const RepairFile* file = find(writable);
                    if (act.tool == "read_file") {
                        if (!file) file = find(readable);
                        if (!file) { finish(false, "file not readable"); continue; }
                        act.allowed = true;
                        finish(true, rawrxd::tools::read_text(file->path));
                        continue;
                    }
                    if (!file) { finish(false, "file not writable"); continue; }
                    act.allowed = true;

                    const std::string before = rawrxd::tools::read_text(file->path);
                    std::string after;
                    if (act.tool == "edit_file") {
                        const std::string from = arg("old");
                        const size_t pos = from.empty() ? std::string::npos : before.find(from);
                        if (pos == std::string::npos || before.find(from, pos + 1) != std::string::npos) {
                            finish(false, "'old' must match exactly once");
                            continue;
                        }
                        after = before;
                        after.replace(pos, from.size(), arg("new"));
                    } else {
                        after = arg("content");
                    }
                    if (after == before) { finish(false, "content unchanged"); continue; }
                    if (after.empty() || after.size() > req.maxFileBytes) { finish(false, "content size out of range"); continue; }
                    if (req.validateContent) {
                        const std::string why = req.validateContent(file->name, after);
                        if (!why.empty()) { act.allowed = false; finish(false, "content refused: " + why); continue; }
                    }
                    if (cancelled()) return stop();
                    rawrxd::tools::write_atomic(file->path, after);
                    ++at.writes;
                    at.revisionIds.push_back(computeRevisionId(file->name, after, m_submission_generation.fetch_add(1),
                                                               m_cfg.workspace_id, m_cfg.session_id));
                    finish(true, "written");
                }
            }

            if (!at.writes) {
                at.failure = "no change was made in attempt " + std::to_string(i);
                feedback = at.failure + "\n" + describeFailures(result.baseline);
                for (auto prev = result.attempts.rbegin(); prev != result.attempts.rend(); ++prev)
                    if (prev->evaluated) { feedback = at.failure + "\n" + describeFailures(prev->checks); break; }
                endAttempt();
                continue;
            }
            if (m_abortFlag.load() || cancelled()) return stop();
            // The controller evaluates every change, whether or not the model asked.
            at.evaluated = true;
            at.passed = runAllChecks(req, root, at.checks, cancelSeen);
            if (m_abortFlag.load()) return fail("aborted", "cancelled");
            if (cancelled()) { at.passed = false; return stop(); }
            if (at.passed) {
                guard.commit();
                result.outcome = RepairOutcome::Repaired;
                result.reason = "all checks passed on attempt " + std::to_string(i);
                endAttempt();
                return result;
            }
            history += clip(feedback, 1500) + "\n";
            at.failure = feedback = describeFailures(at.checks);
            endAttempt();
        }
        return fail("repair attempt limit reached (" + std::to_string(req.maxAttempts) + ")", "attempts_exhausted");
    } catch (const std::exception& e) {
        return fail(std::string("repair error: ") + e.what(), "error");
    } catch (...) {
        return fail("repair error: unknown exception", "error");
    }
    };
    execute();
    if (!reportFile.empty()) result.reportWritten = writeReport(req, m_cfg.workspaceRoot, result);
    notifyProgress(req, "done", std::string(repairOutcomeName(result.outcome)) + ": " + result.reason);
    return result;
}

void AgentOrchestrator::abort() {
    m_abortFlag.store(true);
}

} // namespace Agent
} // namespace RawrXD


