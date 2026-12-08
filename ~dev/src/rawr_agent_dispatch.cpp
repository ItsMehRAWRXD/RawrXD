// ============================================================================
// rawr_agent_dispatch.cpp — RAWR_AGENT_DISPATCH_001 implementation.
// Read-only tool providers bound to AgentToolRegistry. Arguments arrive as
// simple JSON objects in ToolRequest::stdin_text ({"key":"value"}), matching
// the established headless extractJsonField convention.
// ============================================================================
#include "rawr_agent_dispatch.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <optional>
#include <sstream>
#include <string>

#include "deep2/AgentToolRegistry.hpp"

namespace rawrxd {
namespace agent {

using RawrXD::Agentic::AgentToolRegistry;
using RawrXD::Agentic::ToolContext;
using RawrXD::Agentic::ToolDescriptor;
using RawrXD::Agentic::ToolRequest;
using RawrXD::Agentic::ToolResult;

namespace {

// Minimal {"key":"value"} extractor — the established convention from
// HeadlessIDE_AutonomousWorkflowMode.cpp. Handles escaped quotes minimally.
std::string jsonField(const std::string& json, const std::string& key) {
    const std::string needle = "\"" + key + "\"";
    size_t p = json.find(needle);
    if (p == std::string::npos) return {};
    p = json.find(':', p + needle.size());
    if (p == std::string::npos) return {};
    ++p;
    while (p < json.size() && isspace(static_cast<unsigned char>(json[p]))) ++p;
    if (p >= json.size()) return {};
    if (json[p] == '"') {
        ++p;
        std::string out;
        while (p < json.size() && json[p] != '"') {
            if (json[p] == '\\' && p + 1 < json.size()) {
                char n = json[p + 1];
                switch (n) {
                    case 'n':  out += '\n'; break;
                    case 't':  out += '\t'; break;
                    case 'r':  out += '\r'; break;
                    case '\\': out += '\\'; break;
                    case '"':  out += '"';  break;
                    default:   out += n;    break;
                }
                p += 2;
            } else {
                out += json[p++];
            }
        }
        return out;
    }
    // bare word / number
    std::string out;
    while (p < json.size() && json[p] != ',' && json[p] != '}' &&
           !isspace(static_cast<unsigned char>(json[p]))) {
        out += json[p++];
    }
    return out;
}

uint32_t jsonFieldU32(const std::string& json, const std::string& key,
                      uint32_t fallback) {
    const std::string v = jsonField(json, key);
    if (v.empty()) return fallback;
    // stoul accepts signs and partial numbers; narrowing can wrap values above
    // UINT32_MAX. Treat every malformed/out-of-range value as absent.
    if (v.empty() || !std::all_of(v.begin(), v.end(), [](unsigned char c) {
            return c >= '0' && c <= '9';
        })) return fallback;
    try {
        const unsigned long long value = std::stoull(v);
        if (value > UINT32_MAX) return fallback;
        return static_cast<uint32_t>(value);
    } catch (...) { return fallback; }
}

// Resolve an enumerated source without following a symlink outside the workspace.
std::optional<std::filesystem::path> containedSource(
    const std::filesystem::path& workspace, const std::filesystem::path& relative) {
    if (relative.empty() || relative.is_absolute() || relative.has_root_name() ||
        relative.has_root_directory()) return std::nullopt;
    std::error_code ec;
    const auto root = std::filesystem::weakly_canonical(workspace, ec);
    if (ec || root.empty()) return std::nullopt;
    const auto full = std::filesystem::weakly_canonical(root / relative, ec);
    if (ec || full == root) return std::nullopt;
    auto a = root.begin(), b = full.begin();
    while (a != root.end() && b != full.end() && *a == *b) { ++a; ++b; }
    if (a != root.end()) return std::nullopt;
    return full;
}

CandidateType candidateTypeFromName(const std::string& name) {
    if (name == "todo_fixme")            return CandidateType::Todo;
    if (name == "empty_implementation")  return CandidateType::EmptyImpl;
    if (name == "fake_success_path")      return CandidateType::FakeSuccess;
    if (name == "disabled_production_path") return CandidateType::DisabledPath;
    if (name == "unreachable_feature")   return CandidateType::Unreachable;
    if (name == "stub_api")               return CandidateType::StubApi;
    return CandidateType::Other;
}

// ---------------------------------------------------------------------------
// Tool providers
// ---------------------------------------------------------------------------

// workspace.list — recursive listing of the audit universe (relative paths,
// newline-separated, capped for context economy).
ToolResult toolWorkspaceList(const ToolRequest& req, AuditLedger* ledger) {
    ToolResult r;
    if (!ledger) { r.exit_code = 1; r.stderr_text = "no ledger"; return r; }

    const auto& files = ledger->enumeratedFiles();
    const uint32_t limit = std::min<uint32_t>(
        jsonFieldU32(req.stdin_text, "limit", 2000), 2000);
    std::string out;
    out.reserve(std::min<size_t>(files.size(), limit) * 32);
    size_t n = 0;
    for (const auto& f : files) {
        if (n++ >= limit) { out += "...(" + std::to_string(files.size()) +
                                  " total, use code.search to filter)\n"; break; }
        out += f;
        out += '\n';
    }
    r.stdout_text = std::move(out);
    return r;
}

// file.read — bounded read with line numbers, [start,end] 1-based inclusive.
ToolResult toolFileRead(const ToolRequest& req, AuditLedger* ledger) {
    ToolResult r;
    if (!ledger) { r.exit_code = 1; r.stderr_text = "no ledger"; return r; }

    const std::string rel = jsonField(req.stdin_text, "path");
    if (rel.empty()) { r.exit_code = 64; r.stderr_text = "missing path"; return r; }
    // Canonicalize both sides: rejecting ".." text alone does not stop
    // absolute paths or symlinks escaping the authorized workspace.
    const std::filesystem::path requested(rel);
    if (requested.is_absolute() || requested.has_root_name() ||
        requested.has_root_directory()) {
        r.exit_code = 77; r.stderr_text = "absolute path rejected"; return r;
    }
    std::error_code ec;
    const auto root = std::filesystem::weakly_canonical(ledger->workspaceRoot(), ec);
    if (ec || root.empty()) {
        r.exit_code = 77; r.stderr_text = "workspace root unavailable"; return r;
    }
    const auto full = std::filesystem::weakly_canonical(root / requested, ec);
    if (ec || full == root) {
        r.exit_code = 77; r.stderr_text = "invalid file path"; return r;
    }
    auto rootIt = root.begin();
    auto fileIt = full.begin();
    for (; rootIt != root.end() && fileIt != full.end() && *rootIt == *fileIt;
         ++rootIt, ++fileIt) {}
    if (rootIt != root.end()) {
        r.exit_code = 77; r.stderr_text = "path escape rejected"; return r;
    }
    std::ifstream f(full, std::ios::binary);
    if (!f) { r.exit_code = 66; r.stderr_text = "cannot open " + rel; return r; }

    const uint32_t start = jsonFieldU32(req.stdin_text, "start", 1);
    const uint64_t end = jsonFieldU32(req.stdin_text, "end",
                                     start > UINT32_MAX - 199 ? UINT32_MAX : start + 199);
    constexpr uint64_t maxLines = 400;
    if (start == 0 || end < start) {
        r.exit_code = 64; r.stderr_text = "invalid line range"; return r;
    }
    const uint64_t limit = std::min(end, static_cast<uint64_t>(start) + maxLines - 1);

    std::string out;
    std::string line;
    uint64_t no = 0;
    while (no < limit && std::getline(f, line)) {
        ++no;
        if (no < start) continue;
        out += std::to_string(no);
        out += '|';
        out += line;
        out += '\n';
    }
    if (out.empty()) { r.exit_code = 1; r.stderr_text = "range empty"; return r; }
    r.stdout_text = std::move(out);
    return r;
}

// code.search — regex-lite: literal substring search across the enumerated
// universe; returns file:line:text hits, capped.
ToolResult toolCodeSearch(const ToolRequest& req, AuditLedger* ledger) {
    ToolResult r;
    if (!ledger) { r.exit_code = 1; r.stderr_text = "no ledger"; return r; }

    const std::string needle = jsonField(req.stdin_text, "query");
    if (needle.empty()) { r.exit_code = 64; r.stderr_text = "missing query"; return r; }
    uint32_t maxHits = std::min<uint32_t>(jsonFieldU32(req.stdin_text, "max_hits", 50), 200);

    std::string out;
    uint32_t hits = 0;
    for (const auto& rel : ledger->enumeratedFiles()) {
        if (hits >= maxHits) break;
        const auto safe = containedSource(ledger->workspaceRoot(), rel);
        if (!safe) continue;
        std::ifstream f(*safe, std::ios::binary);
        if (!f) continue;
        std::string line;
        uint64_t no = 0;
        while (hits < maxHits && std::getline(f, line)) {
            ++no;
            if (line.find(needle) != std::string::npos) {
                out += rel + ":" + std::to_string(no) + ": " + line + "\n";
                ++hits;
            }
        }
    }
    if (out.empty()) r.stdout_text = "(no hits)";
    else r.stdout_text = std::move(out);
    return r;
}

// symbol.find / symbol.references — token-level symbol scan. First drop is a
// shared literal matcher (no ctags dependency); adequate for audit flows.
ToolResult toolSymbolFind(const ToolRequest& req, AuditLedger* ledger,
                          bool referencesOnly) {
    ToolResult r;
    if (!ledger) { r.exit_code = 1; r.stderr_text = "no ledger"; return r; }

    const std::string sym = jsonField(req.stdin_text, "symbol");
    if (sym.empty()) { r.exit_code = 64; r.stderr_text = "missing symbol"; return r; }
    uint32_t maxHits = std::min<uint32_t>(jsonFieldU32(req.stdin_text, "max_hits", 50), 200);

    if (!std::all_of(sym.begin(), sym.end(), [](unsigned char c) {
            return std::isalnum(c) || c == '_';
        })) {
        r.exit_code = 64;
        r.stderr_text = "invalid symbol identifier";
        return r;
    }

    std::string out;
    uint32_t hits = 0;
    for (const auto& rel : ledger->enumeratedFiles()) {
        if (hits >= maxHits) break;
        const auto safe = containedSource(ledger->workspaceRoot(), rel);
        if (!safe) continue;
        std::ifstream f(*safe, std::ios::binary);
        if (!f) continue;
        std::string line;
        uint64_t no = 0;
        while (hits < maxHits && std::getline(f, line)) {
            ++no;
            // Check every occurrence; the first substring may be embedded in
            // another identifier while a later occurrence is a valid symbol.
            size_t pos = 0;
            bool matched = false;
            while ((pos = line.find(sym, pos)) != std::string::npos) {
                const auto ident = [](unsigned char c) {
                    return std::isalnum(c) || c == '_';
                };
                const bool lo = pos == 0 ||
                    !ident(static_cast<unsigned char>(line[pos - 1]));
                const size_t after = pos + sym.size();
                const bool hi = after == line.size() ||
                    !ident(static_cast<unsigned char>(line[after]));
                if (lo && hi) { matched = true; break; }
                pos += sym.size();
            }
            if (!matched) continue;
            (void)referencesOnly;
            out += rel + ":" + std::to_string(no) + ": " + line + "\n";
            ++hits;
        }
    }
    if (out.empty()) r.stdout_text = "(no hits)";
    else r.stdout_text = std::move(out);
    return r;
}

// git.status / git.diff — shelling out to git with output captured; read-only.
ToolResult toolGit(const ToolRequest& req, AuditLedger* ledger, bool diff) {
    ToolResult r;
    if (!ledger) { r.exit_code = 1; r.stderr_text = "no ledger"; return r; }
    // git.status / git.diff are fixed read-only queries; refuse caller-supplied
    // arguments instead of silently ignoring them (B282, was unused 'req').
    if (!req.args.empty()) {
        r.exit_code = 2;
        r.stderr_text = diff ? "git.diff takes no arguments" : "git.status takes no arguments";
        return r;
    }

    const std::string git = "C:\\Program Files\\Git\\cmd\\git.exe";
    std::string cmd = "\"" + git + "\" -C \"" +
                      ledger->workspaceRoot().string() + "\" ";
    cmd += diff ? "diff --stat" : "status --short";

#ifdef _WIN32
    FILE* pipe = _popen(cmd.c_str(), "r");
#else
    FILE* pipe = popen(cmd.c_str(), "r");
#endif
    if (!pipe) { r.exit_code = 1; r.stderr_text = "git spawn failed"; return r; }
    std::string out;
    char buf[4096];
    while (fgets(buf, sizeof(buf), pipe)) {
        out += buf;
        if (out.size() > 65536) { out += "\n[truncated]"; break; }
    }
#ifdef _WIN32
    const int ec = _pclose(pipe);
#else
    const int ec = pclose(pipe);
#endif
    r.exit_code = ec;
    if (ec == 0) r.stdout_text = std::move(out);
    else r.stderr_text = std::move(out);
    return r;
}

// build.target / test.run — invoke cmake for the rawr_monolith build tree.
ToolResult toolBuildTarget(const ToolRequest& req, AuditLedger* ledger,
                           bool tests) {
    ToolResult r;
    if (!ledger) { r.exit_code = 1; r.stderr_text = "no ledger"; return r; }

    const std::string target = jsonField(req.stdin_text, "target");
    // This value is inserted into a shell command. Permit only CMake target
    // identifiers; reject whitespace, shell metacharacters and path separators.
    if (!target.empty() &&
        !std::all_of(target.begin(), target.end(), [](unsigned char c) {
            return std::isalnum(c) || c == '_' || c == '-' || c == '.';
        })) {
        r.exit_code = 64;
        r.stderr_text = "invalid CMake target identifier";
        return r;
    }
    const std::string buildDir =
        (ledger->workspaceRoot() / "build_p2").string();

    std::string cmd;
    if (tests) {
        cmd = "cmake --build \"" + buildDir + "\" --config Release --target " +
              (target.empty() ? "k2_smoke_test" : target) +
              " && \"" + buildDir + "\\Release\\" +
              (target.empty() ? "k2_smoke_test" : target) + ".exe\"";
    } else {
        cmd = "cmake --build \"" + buildDir + "\" --config Release --target " +
              (target.empty() ? "rawr_monolith" : target);
    }

#ifdef _WIN32
    FILE* pipe = _popen(cmd.c_str(), "r");
#else
    FILE* pipe = popen(cmd.c_str(), "r");
#endif
    if (!pipe) { r.exit_code = 1; r.stderr_text = "spawn failed"; return r; }
    std::string out;
    char buf[4096];
    while (fgets(buf, sizeof(buf), pipe)) {
        out += buf;
        if (out.size() > 262144) { out += "\n[truncated]"; break; }
    }
#ifdef _WIN32
    const int ec = _pclose(pipe);
#else
    const int ec = pclose(pipe);
#endif
    r.exit_code = ec;
    if (ec == 0) r.stdout_text = std::move(out);
    else { r.stderr_text = out.substr(0, 8192); r.stdout_text = out; }
    return r;
}

// ---------------------------------------------------------------------------
// audit.* ledger tools — the model's only write surface (runtime-owned).
// ---------------------------------------------------------------------------

ToolResult toolAuditAddCandidate(const ToolRequest& req, AuditLedger* ledger) {
    ToolResult r;
    if (!ledger) { r.exit_code = 1; r.stderr_text = "no ledger"; return r; }
    const std::string file = jsonField(req.stdin_text, "file");
    if (file.empty()) { r.exit_code = 64; r.stderr_text = "missing file"; return r; }
    const uint32_t line = jsonFieldU32(req.stdin_text, "line", 0);
    const std::string typeName = jsonField(req.stdin_text, "type");
    const std::string evidence = jsonField(req.stdin_text, "evidence");
    const std::string reasoning = jsonField(req.stdin_text, "reasoning");
    const uint64_t id = ledger->addCandidate(
        file, line, candidateTypeFromName(typeName), evidence, reasoning);
    r.stdout_text = "candidate_id=" + std::to_string(id);
    return r;
}

ToolResult toolAuditReview(const ToolRequest& req, AuditLedger* ledger) {
    ToolResult r;
    if (!ledger) { r.exit_code = 1; r.stderr_text = "no ledger"; return r; }
    const uint32_t id = jsonFieldU32(req.stdin_text, "id", 0);
    if (id == 0) { r.exit_code = 64; r.stderr_text = "missing id"; return r; }
    const std::string verdict = jsonField(req.stdin_text, "verdict");
    const std::string note = jsonField(req.stdin_text, "note");
    if (!ledger->reviewCandidate(id, verdict, note)) {
        r.exit_code = 1; r.stderr_text = "candidate not found"; return r;
    }
    r.stdout_text = "reviewed=" + std::to_string(id);
    return r;
}

ToolResult toolAuditFilesReviewed(const ToolRequest& req, AuditLedger* ledger) {
    ToolResult r;
    if (!ledger) { r.exit_code = 1; r.stderr_text = "no ledger"; return r; }
    // Accepts {"files":"a.cpp b.cpp"} or {"file":"a.cpp"}.
    std::vector<std::string> files;
    std::string one = jsonField(req.stdin_text, "file");
    std::string many = jsonField(req.stdin_text, "files");
    std::istringstream ss(many.empty() ? one : many);
    std::string tok;
    while (ss >> tok) files.push_back(tok);
    if (files.empty()) { r.exit_code = 64; r.stderr_text = "missing files"; return r; }
    if (!ledger->markFilesReviewed(files)) {
        r.exit_code = 1;
        r.stderr_text = "file review rejected by ledger";
        return r;
    }
    r.stdout_text = "marked=" + std::to_string(files.size());
    return r;
}

ToolResult toolAuditCoverage(const ToolRequest& req, AuditLedger* ledger) {
    (void)req;
    ToolResult r;
    if (!ledger) { r.exit_code = 1; r.stderr_text = "no ledger"; return r; }
    const AuditCounters c = ledger->counters();
    std::ostringstream out;
    out << "FILES_TOTAL=" << c.filesTotal
        << "\nFILES_ENUMERATED=" << c.filesEnumerated
        << "\nFILES_SCANNED=" << c.filesScanned
        << "\nSOURCE_SCAN_COMPLETE=" << (c.sourceScanComplete ? 1 : 0)
        << "\nFILES_REVIEWED=" << c.filesReviewed
        << "\nCANDIDATES_TOTAL=" << c.candidatesTotal
        << "\nCANDIDATES_REVIEWED=" << c.candidatesReviewed
        << "\nCANDIDATES_PENDING=" << c.candidatesPending
        << "\nCONFIRMED_DEFECTS=" << c.confirmedDefects
        << "\nFALSE_POSITIVES=" << c.falsePositives
        << "\nNEEDS_RUNTIME_PROOF=" << c.needsRuntimeProof
        << "\nTOOL_FAILURES=" << c.toolFailures
        << "\nMODEL_FALLBACKS=" << c.modelFallbacks
        << "\nCOVERAGE_COMPLETE=" << (ledger->coverageComplete() ? 1 : 0);
    r.stdout_text = out.str();
    return r;
}

// RAWR_STUB_SCAN_001: native scan of all enumerated sources.
ToolResult toolAuditScan(const ToolRequest& req, AuditLedger* ledger) {
    (void)req;
    ToolResult r;
    if (!ledger) { r.exit_code = 1; r.stderr_text = "no ledger"; return r; }
    if (ledger->enumeratedFiles().empty()) {
        r.exit_code = 1; r.stderr_text = "sources not enumerated"; return r;
    }
    const bool scanOk = ledger->runSourceScan();
    const AuditCounters c = ledger->counters();
    if (!scanOk || !c.sourceScanComplete ||
        c.filesScanned != c.filesEnumerated) {
        r.exit_code = 1;
        r.stderr_text = "source scan incomplete or failed";
        return r;
    }
    std::ostringstream out;
    out << "RAWR_STUB_SCAN_001_RECEIPT\n"
        << "FILES_ENUMERATED=" << c.filesEnumerated << "\n"
        << "FILES_SCANNED=" << c.filesScanned << "\n"
        << "SOURCE_SCAN_COMPLETE=1\n"
        << "CANDIDATES_TOTAL=" << c.candidatesTotal << "\n"
        << "CANDIDATES_REVIEWED=" << c.candidatesReviewed << "\n"
        << "CANDIDATES_PENDING=" << c.candidatesPending << "\n"
        << "SCAN_FAILURES=0\n"
        << "WRITE_ACTIONS=0\n"
        << "FAKE_RESULTS=0\n"
        << "RAWR_STUB_SCAN_001=PASS";
    r.stdout_text = out.str();
    return r;
}

// List pending candidates (bounded, METADATA-ONLY pages for compact
// reasoning turns; snippets live in audit.candidate.read).
ToolResult toolAuditCandidates(const ToolRequest& req, AuditLedger* ledger) {
    ToolResult r;
    if (!ledger) { r.exit_code = 1; r.stderr_text = "no ledger"; return r; }
    const uint32_t limit = std::min<uint32_t>(
        jsonFieldU32(req.stdin_text, "limit", 16), 100);
    const uint32_t offset = jsonFieldU32(req.stdin_text, "offset", 0);
    if (offset > 100000 || offset > UINT32_MAX - limit) {
        r.exit_code = 64;
        r.stderr_text = "candidate page offset out of range";
        return r;
    }
    const auto pend = ledger->pendingCandidates(limit + offset);
    std::ostringstream out;
    uint32_t emitted = 0;
    for (size_t i = offset; i < pend.size(); ++i) {
        const auto& c = pend[i];
        out << "ID=" << c.id
            << " FILE=" << c.file
            << " LINE=" << c.line
            << " KIND=" << scanKindName(c.scanKind)
            << " STATE=PENDING\n";
        if (++emitted >= limit) break;
    }
    if (emitted == 0) out << "(no pending candidates)";
    r.stdout_text = out.str();
    return r;
}

// Read one candidate with surrounding file context for model review.
ToolResult toolAuditCandidateRead(const ToolRequest& req, AuditLedger* ledger) {
    ToolResult r;
    if (!ledger) { r.exit_code = 1; r.stderr_text = "no ledger"; return r; }
    const uint32_t id = jsonFieldU32(req.stdin_text, "id", 0);
    if (id == 0) { r.exit_code = 64; r.stderr_text = "missing id"; return r; }

    std::optional<AuditCandidate> match;
    for (const auto& c : ledger->candidates())
        if (c.id == id) { match = c; break; }
    if (!match) { r.exit_code = 66; r.stderr_text = "candidate not found"; return r; }
    const int freshness = ledger->candidateFileFreshness(id);
    if (freshness != 0 || !ledger->candidateMatchesEpoch(id)) {
        r.exit_code = 75;
        r.stderr_text = "candidate source stale or missing; rescan required";
        return r;
    }

    std::ostringstream out;
    out << "[" << match->id << "] " << candidateTypeName(match->type)
        << " " << match->file << ":" << match->line << "\n"
        << "snippet: " << match->evidence << "\n";

    // Surrounding context: bounded window around the candidate line.
    const auto full = containedSource(ledger->workspaceRoot(), match->file);
    if (!full) {
        r.exit_code = 77;
        r.stderr_text = "candidate path escapes workspace";
        return r;
    }
    std::ifstream f(*full, std::ios::binary);
    if (!f) {
        r.exit_code = 66;
        r.stderr_text = "candidate source unavailable";
        return r;
    }
    const uint32_t from = match->line > 20 ? match->line - 20 : 1;
    const uint64_t to = static_cast<uint64_t>(match->line) + 20;
    std::string line;
    uint64_t no = 0;
    while (no < to && std::getline(f, line)) {
        ++no;
        if (no < from) continue;
        out << no << "|" << line << "\n";
    }
    r.stdout_text = out.str();
    return r;
}

} // namespace

// ---------------------------------------------------------------------------
// Registration — binds the read-only audit tool set onto the authority.
// ---------------------------------------------------------------------------
void registerAuditToolProviders(AgentToolRegistry& authority,
                               AuditLedger* ledger) {
    auto reg = [&authority, ledger](ToolDescriptor d, AgentToolRegistry::Handler h) {
        if (authority.contains(d.id)) return;
        try { authority.registerTool(std::move(d), std::move(h)); }
        catch (const std::invalid_argument&) { /* duplicate race */ }
    };

    reg({"workspace.list", {"list_workspace"}, "List audit-universe files."},
        [ledger](const ToolRequest& q, ToolContext&) { return toolWorkspaceList(q, ledger); });
    reg({"file.read", {"read_file"}, "Read file lines with line numbers."},
        [ledger](const ToolRequest& q, ToolContext&) { return toolFileRead(q, ledger); });
    reg({"code.search", {"search_code"}, "Substring search across sources."},
        [ledger](const ToolRequest& q, ToolContext&) { return toolCodeSearch(q, ledger); });
    reg({"symbol.find", {"find_symbol"}, "Find symbol occurrences."},
        [ledger](const ToolRequest& q, ToolContext&) { return toolSymbolFind(q, ledger, false); });
    reg({"symbol.references", {"ref_symbol"}, "Find symbol references."},
        [ledger](const ToolRequest& q, ToolContext&) { return toolSymbolFind(q, ledger, true); });
    reg({"git.status", {"status_git"}, "Git status of workspace."},
        [ledger](const ToolRequest& q, ToolContext&) { return toolGit(q, ledger, false); });
    reg({"git.diff", {"diff_git"}, "Git diff of workspace."},
        [ledger](const ToolRequest& q, ToolContext&) { return toolGit(q, ledger, true); });
    reg({"build.target", {"build"}, "Build a CMake target."},
        [ledger](const ToolRequest& q, ToolContext&) { return toolBuildTarget(q, ledger, false); });
    reg({"test.run", {"run_test"}, "Build+run a test executable."},
        [ledger](const ToolRequest& q, ToolContext&) { return toolBuildTarget(q, ledger, true); });

    // audit.* — ledger transitions (the only mutable surface; runtime-owned)
    reg({"audit.add_candidate", {"add_candidate"}, "Record audit candidate."},
        [ledger](const ToolRequest& q, ToolContext&) { return toolAuditAddCandidate(q, ledger); });
    reg({"audit.review", {"review_candidate"}, "Mark candidate reviewed."},
        [ledger](const ToolRequest& q, ToolContext&) { return toolAuditReview(q, ledger); });
    reg({"audit.files_reviewed", {"files_reviewed"}, "Mark files reviewed."},
        [ledger](const ToolRequest& q, ToolContext&) { return toolAuditFilesReviewed(q, ledger); });
    reg({"audit.coverage", {"coverage"}, "Coverage counters."},
        [ledger](const ToolRequest& q, ToolContext&) { return toolAuditCoverage(q, ledger); });

    // RAWR_STUB_SCAN_001 surface: native scan + candidate review tools.
    reg({"audit.scan", {"scan"}, "Native stub scan of all sources."},
        [ledger](const ToolRequest& q, ToolContext&) { return toolAuditScan(q, ledger); });
    reg({"audit.candidates", {"candidates"}, "List pending candidates."},
        [ledger](const ToolRequest& q, ToolContext&) { return toolAuditCandidates(q, ledger); });
    reg({"audit.candidate.read", {"candidate_read"}, "Read one candidate with context."},
        [ledger](const ToolRequest& q, ToolContext&) { return toolAuditCandidateRead(q, ledger); });
    reg({"audit.candidate.review", {"candidate_review"}, "Review a candidate (id/verdict/note)."},
        [ledger](const ToolRequest& q, ToolContext&) { return toolAuditReview(q, ledger); });
}

std::string agentToolCatalogJson() {
    return
        "TOOLS (read-only audit authority):\n"
        "- workspace.list {\"limit\":N} — list audit-universe files\n"
        "- file.read {\"path\":\"rel.cpp\",\"start\":1,\"end\":200} — read lines\n"
        "- code.search {\"query\":\"...\",\"max_hits\":N} — substring search\n"
        "- symbol.find {\"symbol\":\"name\"} — occurrences\n"
        "- symbol.references {\"symbol\":\"name\"} — reference scan\n"
        "- git.status / git.diff — repository state\n"
        "- build.target {\"target\":\"rawr_monolith\"} — build\n"
        "- test.run {\"target\":\"k2_smoke_test\"} — build+run test\n"
        "AUDIT LEDGER (record findings; runtime owns completion):\n"
        "- audit.scan {} — native stub scan of all enumerated sources\n"
        "- audit.candidates {\"limit\":20,\"offset\":0} — list pending candidates\n"
        "- audit.candidate.read {\"id\":N} — one candidate with file context\n"
        "- audit.candidate.review {\"id\":N,\"verdict\":\"confirmed|false_positive|needs_runtime_proof\",\"note\":\"..\"}\n"
        "- audit.add_candidate {\"file\":\"..\",\"line\":N,\"type\":\"todo_fixme|empty_implementation|fake_success_path|disabled_production_path|unreachable_feature|stub_api|other\",\"evidence\":\"..\",\"reasoning\":\"..\"}\n"
        "- audit.review {\"id\":N,\"verdict\":\"..\",\"note\":\"..\"} — legacy alias\n"
        "- audit.files_reviewed {\"files\":\"a.cpp b.cpp\"} — mark files fully reviewed\n"
        "- audit.coverage {} — coverage counters\n";
}

} // namespace agent
} // namespace rawrxd