// The tools of the agent loop.
//
// The loop asks for a thing; this file does it. The tools are read, search,
// list, write, edit, shell, build and test, and they are the whole of what
// the model can reach.
//
// ---------------------------------------------------------------------------
// The rules
// ---------------------------------------------------------------------------
//
// Three rules decide what a tool call does, and none of them lives here:
//
//   the authorisation gate   rawrxd::agentcore::AuthorizationGate
//   the process runner       rawrxd::agentcore::ProcessRunner
//   the mutation ledger      rawrxd::agentcore::MutationLedger
//
// The gate decides what may be written and what may be run. The ledger
// records every write. The runner runs. A tool that is not on the list is
// not implemented, rather than refused at runtime, so the model cannot ask
// for something the loop would only say no to.
//
// ---------------------------------------------------------------------------
// The bounds
// ---------------------------------------------------------------------------
//
// A tool that reads a gigabyte or runs for an hour takes the run with it.
// So every read is capped, every search returns a capped number of matches,
// every listing is capped, and every process has a timeout.
//
// ---------------------------------------------------------------------------
// The undo
// ---------------------------------------------------------------------------
//
// A write is kept aside, with the content that was there before it, so that
// a run that ends without a proof can put the tree back.

#include "core/AgentLoopInternal.hpp"

#include "agentcore/authorization_gate.hpp"
#include "agentcore/mutation_ledger.hpp"
#include "agentcore/process_runner.hpp"
#include "agentcore/toolchain.hpp"
#include "core/TinyJson.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#endif

namespace deep2 {
namespace {

namespace fs = std::filesystem;

using rawrxd::agentcore::AuthorizationGate;
using rawrxd::agentcore::MutationLedger;
using rawrxd::agentcore::MutationRecord;
using rawrxd::agentcore::ProcessRunner;
using rawrxd::agentcore::ProcessResult;

// The bounds of the tools.
constexpr size_t kMaxToolOutput = 4000;   // characters of a tool result in the context
constexpr size_t kMaxReadBytes = 65536;    // bytes of one file read
constexpr size_t kMaxSearchMatches = 50;   // matches of one search
constexpr size_t kMaxListEntries = 200;   // entries of one listing
constexpr unsigned kToolTimeoutMs = 600000; // ten minutes for a build or a test

using agentloop::PendingWrite;
using agentloop::Sha256Hex;
using agentloop::ToolResult;

// The path of a file, resolved against the workspace.
//
// A path that leaves the workspace is refused here, before any tool looks
// at it. The gate is about what may be written; this is about what may be
// read, and the two are different questions.
bool ResolveInside(const fs::path& workspace, const std::string& relative,
                   fs::path& resolved, std::string& errorOut) {
    if (relative.empty()) {
        errorOut = "the path is empty";
        return false;
    }
    std::error_code ec;
    const fs::path base = fs::weakly_canonical(workspace, ec);
    const fs::path candidate = fs::weakly_canonical(workspace / fs::path(relative), ec);
    if (ec) {
        errorOut = "the path could not be resolved: " + relative;
        return false;
    }
    const std::string baseText = base.string();
    const std::string candidateText = candidate.string();
    if (candidateText.rfind(baseText, 0) != 0) {
        errorOut = "the path is outside the workspace: " + relative;
        return false;
    }
    resolved = candidate;
    return true;
}

std::string readFile(const fs::path& path, size_t limit, bool& truncated) {
    truncated = false;
    std::ifstream in(path, std::ios::binary);
    if (!in) return "";
    std::string out;
    char buffer[8192];
    while (in.read(buffer, sizeof(buffer)) || in.gcount() > 0) {
        out.append(buffer, static_cast<size_t>(in.gcount()));
        if (out.size() >= limit) {
            truncated = true;
            break;
        }
    }
    if (out.size() > limit) out.resize(limit);
    return out;
}

// The build directory of the workspace, when there is one.
//
// The names are the ones the tree already uses, so the agent builds the
// tree the way a person would build it.
fs::path findBuildDirectory(const fs::path& workspace) {
    const char* candidates[] = {"build",      "build-cli",  "build-release", "build-debug",
                                "out",        "build/Release", "build/x64-Release",
                                "out/build/x64-Release", "cmake-build-release", "cmake-build-debug"};
    for (const char* name : candidates) {
        const fs::path candidate = workspace / name;
        std::error_code ec;
        if (fs::exists(candidate / "CMakeCache.txt", ec)) return candidate;
    }
    return fs::path();
}

// The tool: read a file.
ToolResult toolRead(const fs::path& workspace, const tinyjson::Value& args) {
    ToolResult result;
    const tinyjson::Value* pathValue = args.find("path");
    if (!pathValue || !pathValue->isString()) {
        result.error = "the read tool needs a 'path' argument";
        return result;
    }
    fs::path resolved;
    if (!ResolveInside(workspace, pathValue->asString(), resolved, result.error)) return result;
    std::error_code ec;
    if (!fs::is_regular_file(resolved, ec)) {
        result.error = "not a file: " + pathValue->asString();
        return result;
    }
    bool truncated = false;
    const std::string content = readFile(resolved, kMaxReadBytes, truncated);
    if (content.empty() && fs::file_size(resolved, ec) > 0) {
        result.error = "the file could not be read: " + pathValue->asString();
        return result;
    }
    result.output = content;
    if (truncated) result.output += "\n[the file was truncated]";
    result.success = true;
    return result;
}

// The tool: search the workspace for a string.
ToolResult toolSearch(const fs::path& workspace, const tinyjson::Value& args) {
    ToolResult result;
    const tinyjson::Value* patternValue = args.find("pattern");
    if (!patternValue || !patternValue->isString() || patternValue->asString().empty()) {
        result.error = "the search tool needs a 'pattern' argument";
        return result;
    }
    const std::string pattern = patternValue->asString();
    std::string lowerPattern = pattern;
    std::transform(lowerPattern.begin(), lowerPattern.end(), lowerPattern.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

    fs::path root = workspace;
    const tinyjson::Value* pathValue = args.find("path");
    if (pathValue && pathValue->isString()) {
        std::string error;
        if (!ResolveInside(workspace, pathValue->asString(), root, error)) {
            result.error = error;
            return result;
        }
    }

    std::error_code ec;
    if (!fs::is_directory(root, ec)) {
        result.error = "not a directory: " + root.string();
        return result;
    }

    std::vector<std::string> matches;
    size_t scanned = 0;
    for (fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied, ec),
         end;
         it != end && matches.size() < kMaxSearchMatches && scanned < 20000; it.increment(ec)) {
        if (ec) break;
        if (!it->is_regular_file(ec)) continue;
        ++scanned;
        const fs::path file = it->path();
        const std::string extension = file.extension().string();
        if (extension == ".exe" || extension == ".dll" || extension == ".obj" ||
            extension == ".pdb" || extension == ".gguf" || extension == ".spv") {
            continue;
        }
        if (fs::file_size(file, ec) > 4u * 1024u * 1024u) continue;
        bool truncated = false;
        const std::string content = readFile(file, 1024u * 1024u, truncated);
        std::string lower = content;
        std::transform(lower.begin(), lower.end(), lower.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (lower.find(lowerPattern) != std::string::npos) {
            matches.push_back(file.lexically_relative(workspace).string());
        }
    }
    result.output = "matches for '" + pattern + "': " + std::to_string(matches.size()) + "\n";
    for (const std::string& m : matches) result.output += "  " + m + "\n";
    if (matches.size() >= kMaxSearchMatches) result.output += "  [the list was truncated]\n";
    result.success = true;
    return result;
}

// The tool: list the workspace.
ToolResult toolList(const fs::path& workspace, const tinyjson::Value& args) {
    ToolResult result;
    fs::path root = workspace;
    const tinyjson::Value* pathValue = args.find("path");
    if (pathValue && pathValue->isString()) {
        std::string error;
        if (!ResolveInside(workspace, pathValue->asString(), root, error)) {
            result.error = error;
            return result;
        }
    }
    std::error_code ec;
    if (!fs::is_directory(root, ec)) {
        result.error = "not a directory: " + root.string();
        return result;
    }
    std::vector<std::string> entries;
    for (fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied, ec),
         end;
         it != end && entries.size() < kMaxListEntries; it.increment(ec)) {
        if (ec) break;
        if (!it->is_regular_file(ec)) continue;
        entries.push_back(it->path().lexically_relative(workspace).string());
    }
    result.output = "files: " + std::to_string(entries.size()) + "\n";
    for (const std::string& e : entries) result.output += "  " + e + "\n";
    if (entries.size() >= kMaxListEntries) result.output += "  [the list was truncated]\n";
    result.success = true;
    return result;
}

// Record a write in the ledger and remember what was there before.
bool recordWrite(const std::string& relative, const std::string& previous, bool existed,
                 const std::string& content, MutationLedger& ledger, std::string& errorOut) {
    MutationRecord record;
    record.path = relative;
    record.action = existed ? "replace" : "create";
    record.reason = "agent step";
    record.sha256Before = existed ? Sha256Hex(previous) : "";
    record.sha256After = Sha256Hex(content);
    record.bytesAfter = content.size();
    record.round = 0;
    return ledger.record(record, errorOut);
}

// The tool: write a whole file.
//
// The gate decides whether the write is allowed, the ledger records it, and
// the previous content is kept so that a run that ends without a proof can
// undo it.
ToolResult toolWrite(const fs::path& workspace, const tinyjson::Value& args,
                     std::vector<PendingWrite>& pending, MutationLedger& ledger) {
    ToolResult result;
    const tinyjson::Value* pathValue = args.find("path");
    const tinyjson::Value* contentValue = args.find("content");
    if (!pathValue || !pathValue->isString()) {
        result.error = "the write tool needs a 'path' argument";
        return result;
    }
    if (!contentValue || !contentValue->isString()) {
        result.error = "the write tool needs a 'content' argument";
        return result;
    }
    const std::string relative = pathValue->asString();

    // The gate is asked about the path the model wrote, not about the path
    // the loop resolved, because the gate's rules are about the request.
    const rawrxd::agentcore::AuthorizationDecision decision =
        AuthorizationGate::checkFileWrite(relative);
    if (!decision.allowed) {
        result.error = "the write was refused: " + decision.reason;
        return result;
    }

    fs::path resolved;
    if (!ResolveInside(workspace, relative, resolved, result.error)) return result;

    std::error_code ec;
    const bool existed = fs::exists(resolved, ec);
    std::string previous;
    if (existed) {
        bool truncated = false;
        previous = readFile(resolved, 16u * 1024u * 1024u, truncated);
    }

    fs::path parent = resolved.parent_path();
    if (!parent.empty()) fs::create_directories(parent, ec);
    {
        std::ofstream out(resolved, std::ios::binary | std::ios::trunc);
        if (!out) {
            result.error = "the file could not be written: " + relative;
            return result;
        }
        out << contentValue->asString();
        out.flush();
        if (!out) {
            result.error = "the file could not be written: " + relative;
            return result;
        }
    }

    std::string ledgerError;
    if (!recordWrite(relative, previous, existed, contentValue->asString(), ledger, ledgerError)) {
        result.error = "the mutation could not be recorded: " + ledgerError;
        return result;
    }

    PendingWrite write;
    write.relativePath = relative;
    write.absolutePath = resolved.string();
    write.previousContent = previous;
    write.existed = existed;
    pending.push_back(write);

    result.output = "wrote " + std::to_string(contentValue->asString().size()) + " bytes to " + relative;
    result.success = true;
    return result;
}

// The tool: replace one exact piece of text in a file.
//
// This is the tool a model can actually use. Asking a model to reproduce a
// whole file to change one line is a request it will fail; asking it to name
// the text to replace and the text to put in its place is one it can do.
ToolResult toolEdit(const fs::path& workspace, const tinyjson::Value& args,
                    std::vector<PendingWrite>& pending, MutationLedger& ledger) {
    ToolResult result;
    const tinyjson::Value* pathValue = args.find("path");
    const tinyjson::Value* oldValue = args.find("old_string");
    const tinyjson::Value* newValue = args.find("new_string");
    if (!pathValue || !pathValue->isString()) {
        result.error = "the edit tool needs a 'path' argument";
        return result;
    }
    if (!oldValue || !oldValue->isString() || oldValue->asString().empty()) {
        result.error = "the edit tool needs an 'old_string' argument";
        return result;
    }
    if (!newValue || !newValue->isString()) {
        result.error = "the edit tool needs a 'new_string' argument";
        return result;
    }
    const std::string relative = pathValue->asString();

    const rawrxd::agentcore::AuthorizationDecision decision =
        AuthorizationGate::checkFileWrite(relative);
    if (!decision.allowed) {
        result.error = "the edit was refused: " + decision.reason;
        return result;
    }

    fs::path resolved;
    if (!ResolveInside(workspace, relative, resolved, result.error)) return result;

    std::error_code ec;
    if (!fs::is_regular_file(resolved, ec)) {
        result.error = "not a file: " + relative;
        return result;
    }
    bool truncated = false;
    const std::string previous = readFile(resolved, 16u * 1024u * 1024u, truncated);

    const std::string oldText = oldValue->asString();
    const std::string newText = newValue->asString();
    const size_t first = previous.find(oldText);
    if (first == std::string::npos) {
        result.error = "the text to replace is not in " + relative +
                       "; read the file again and copy the text exactly";
        return result;
    }
    if (previous.find(oldText, first + 1) != std::string::npos) {
        result.error = "the text to replace is in " + relative +
                       " more than once; include more surrounding text so that it is unique";
        return result;
    }

    const std::string updated = previous.substr(0, first) + newText +
                                previous.substr(first + oldText.size());
    {
        std::ofstream out(resolved, std::ios::binary | std::ios::trunc);
        if (!out) {
            result.error = "the file could not be written: " + relative;
            return result;
        }
        out << updated;
        out.flush();
        if (!out) {
            result.error = "the file could not be written: " + relative;
            return result;
        }
    }

    std::string ledgerError;
    if (!recordWrite(relative, previous, true, updated, ledger, ledgerError)) {
        result.error = "the mutation could not be recorded: " + ledgerError;
        return result;
    }

    PendingWrite write;
    write.relativePath = relative;
    write.absolutePath = resolved.string();
    write.previousContent = previous;
    write.existed = true;
    pending.push_back(write);

    result.output = "replaced " + std::to_string(oldText.size()) + " characters in " + relative;
    result.success = true;
    return result;
}

// The tool: run a command.
//
// The allowlist is the gate's, not this file's: a command that is not on it
// is refused, and the refusal is what the model sees.
ToolResult toolShell(const fs::path& workspace, const tinyjson::Value& args) {
    ToolResult result;
    const tinyjson::Value* commandValue = args.find("command");
    if (!commandValue || !commandValue->isString() || commandValue->asString().empty()) {
        result.error = "the shell tool needs a 'command' argument";
        return result;
    }
    const std::string command = commandValue->asString();

    std::vector<std::string> argv;
    const tinyjson::Value* argsValue = args.find("args");
    if (argsValue && argsValue->isArray()) {
        for (const tinyjson::Value& element : argsValue->elements()) {
            if (element.isString()) argv.push_back(element.asString());
        }
    } else if (argsValue && argsValue->isString()) {
        std::istringstream stream(argsValue->asString());
        std::string word;
        while (stream >> word) argv.push_back(word);
    }

    const rawrxd::agentcore::AuthorizationDecision decision =
        AuthorizationGate::checkCommand(command);
    if (!decision.allowed) {
        result.error = "the command was refused: " + decision.reason;
        return result;
    }

    const ProcessResult run = ProcessRunner::run(command, argv, workspace.string(), kToolTimeoutMs);
    if (!run.started) {
        result.error = "the command could not be started: " + run.error;
        return result;
    }
    std::string tail = run.stdoutText + run.stderrText;
    if (tail.size() > kMaxToolOutput) tail = tail.substr(0, kMaxToolOutput);
    std::ostringstream out;
    out << "exit code: " << run.exitCode << "\n";
    if (run.timedOut) out << "the command was killed for exceeding its timeout\n";
    out << tail;
    result.output = out.str();
    result.success = (run.exitCode == 0) && !run.timedOut;
    if (!result.success) result.error = "the command failed";
    return result;
}

// The tool: build the workspace.
//
// The command is the one the gate allows, the runner runs it with a
// timeout, and the diagnostics are parsed so that the model sees the cause
// and not the cascade.
ToolResult toolBuild(const fs::path& workspace, const tinyjson::Value& args) {
    ToolResult result;
    fs::path buildDirectory = findBuildDirectory(workspace);
    const tinyjson::Value* pathValue = args.find("path");
    if (pathValue && pathValue->isString()) {
        std::string error;
        if (!ResolveInside(workspace, pathValue->asString(), buildDirectory, error)) {
            result.error = error;
            return result;
        }
    }
    if (buildDirectory.empty()) {
        result.error = "the workspace has no configured build directory";
        return result;
    }
    const rawrxd::agentcore::AuthorizationDecision decision =
        AuthorizationGate::checkCommand("cmake.exe");
    if (!decision.allowed) {
        result.error = "the build was refused: " + decision.reason;
        return result;
    }
    const ProcessResult run = ProcessRunner::run(
        "cmake", {"--build", buildDirectory.string(), "--config", "Release"},
        workspace.string(), kToolTimeoutMs);
    if (!run.started) {
        result.error = "the build could not be started: " + run.error;
        return result;
    }
    const std::vector<rawrxd::agentcore::CompilerError> errors =
        rawrxd::agentcore::primaryCompilerErrors(run.stdoutText + run.stderrText);
    std::ostringstream out;
    out << "build exit code: " << run.exitCode << "\n";
    if (run.timedOut) out << "the build was killed for exceeding its timeout\n";
    if (errors.empty()) {
        out << "no compiler errors were reported\n";
    } else {
        out << "compiler errors:\n";
        for (const auto& e : errors) {
            out << "  " << e.file << "(" << e.line << "): " << e.code << " " << e.message << "\n";
        }
    }
    result.output = out.str();
    result.success = (run.exitCode == 0) && !run.timedOut;
    if (!result.success) {
        result.error = "the build failed";
    }
    return result;
}

// The tool: run the tests of the workspace.
ToolResult toolTest(const fs::path& workspace, const tinyjson::Value& args) {
    ToolResult result;
    fs::path buildDirectory = findBuildDirectory(workspace);
    const tinyjson::Value* pathValue = args.find("path");
    if (pathValue && pathValue->isString()) {
        std::string error;
        if (!ResolveInside(workspace, pathValue->asString(), buildDirectory, error)) {
            result.error = error;
            return result;
        }
    }
    if (buildDirectory.empty()) {
        result.error = "the workspace has no configured build directory";
        return result;
    }
    const rawrxd::agentcore::AuthorizationDecision decision =
        AuthorizationGate::checkCommand("ctest.exe");
    if (!decision.allowed) {
        result.error = "the test run was refused: " + decision.reason;
        return result;
    }
    const ProcessResult run = ProcessRunner::run(
        "ctest", {"--test-dir", buildDirectory.string(), "--output-on-failure"},
        workspace.string(), kToolTimeoutMs);
    if (!run.started) {
        result.error = "the tests could not be started: " + run.error;
        return result;
    }
    std::ostringstream out;
    out << "test exit code: " << run.exitCode << "\n";
    std::string tail = run.stdoutText + run.stderrText;
    if (tail.size() > kMaxToolOutput) tail = tail.substr(tail.size() - kMaxToolOutput);
    out << tail;
    result.output = out.str();
    result.success = (run.exitCode == 0) && !run.timedOut;
    if (!result.success) result.error = "the tests failed";
    return result;
}

// The tool dispatch.
//
// The tools are the list. A name that is not on it is refused here, and the
// refusal names the tools that are, so the model can correct itself.
ToolResult dispatchToolImpl(const std::string& tool, const std::string& argsText,
                         const fs::path& workspace, std::vector<PendingWrite>& pending,
                         MutationLedger& ledger) {
    ToolResult result;
    tinyjson::Value args;
    std::string parseError;
    if (!argsText.empty() && !tinyjson::parse(argsText, args, parseError)) {
        result.error = "the arguments are not JSON: " + parseError;
        return result;
    }
    if (!args.isObject()) args = tinyjson::Value::makeObject();

    if (tool == "read" || tool == "file.read") return toolRead(workspace, args);
    if (tool == "search" || tool == "code.search") return toolSearch(workspace, args);
    if (tool == "list" || tool == "workspace.list") return toolList(workspace, args);
    if (tool == "write" || tool == "file.write") return toolWrite(workspace, args, pending, ledger);
    if (tool == "edit" || tool == "file.edit") return toolEdit(workspace, args, pending, ledger);
    if (tool == "shell" || tool == "exec" || tool == "command") return toolShell(workspace, args);
    if (tool == "build") return toolBuild(workspace, args);
    if (tool == "test") return toolTest(workspace, args);

    result.error = "there is no tool called '" + tool +
                   "'; the tools are read, search, list, write, edit, shell, build and test";
    return result;
}

// The tool call inside a model reply is declared in core/AgentLoopInternal.hpp.
using agentloop::ParsedReply;

std::string between(const std::string& text, const std::string& open, const std::string& close) {
    const size_t a = text.find(open);
    if (a == std::string::npos) return "";
    const size_t b = text.find(close, a + open.size());
    if (b == std::string::npos) return "";
    return text.substr(a + open.size(), b - a - open.size());
}

std::string trim(std::string text) {
    const size_t b = text.find_first_not_of(" \t\r\n");
    if (b == std::string::npos) return "";
    const size_t e = text.find_last_not_of(" \t\r\n");
    return text.substr(b, e - b + 1);
}

// The JSON object that starts at or after `from`.
//
// The arguments of a tool call are JSON, and a model will put them on one
// line or on ten. The object is found by counting braces, so the line
// breaks inside it do not matter.
bool extractJsonObject(const std::string& text, size_t from, std::string& out) {
    size_t start = text.find('{', from);
    if (start == std::string::npos) return false;
    int depth = 0;
    bool inString = false;
    bool escaped = false;
    for (size_t i = start; i < text.size(); ++i) {
        const char c = text[i];
        if (inString) {
            if (escaped) {
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                inString = false;
            }
            continue;
        }
        if (c == '"') {
            inString = true;
        } else if (c == '{') {
            ++depth;
        } else if (c == '}') {
            --depth;
            if (depth == 0) {
                out = text.substr(start, i - start + 1);
                return true;
            }
        }
    }
    return false;
}

// The tool call of a JSON reply: {"tool":"read","args":{...}}.
//
// The arguments may be nested under "args" or sit beside the tool name.
std::string argsOfJsonReply(const tinyjson::Value& reply, const std::string& tool) {
    const tinyjson::Value* args = reply.find("args");
    if (args && args->isObject()) return args->dump();
    const tinyjson::Value* arguments = reply.find("arguments");
    if (arguments && arguments->isObject()) return arguments->dump();
    if (arguments && arguments->isString()) return arguments->asString();
    // The form the model's own tool-calling format uses.
    const tinyjson::Value* parameters = reply.find("parameters");
    if (parameters && parameters->isObject()) return parameters->dump();
    if (parameters && parameters->isString()) return parameters->asString();
    // The parameters sit beside the tool name: build the object from them.
    tinyjson::Value rebuilt = tinyjson::Value::makeObject();
    for (const auto& [key, value] : reply.members()) {
        if (key == "tool" || key == "name") continue;
        rebuilt.set(key, value);
    }
    if (rebuilt.members().empty()) return "{}";
    (void)tool;
    return rebuilt.dump();
}

// The arguments a model sends, with the types repaired.
//
// A small model gets the VALUES of a tool call right and the TYPES wrong:
// it sends an array as a string, an object as a string, and the agent cannot
// use the call. Measured against a local 3B model, repairing the types is
// the difference between a tool call that works and one that does not.
//
// Only the container types are repaired. A scalar that is written as a
// string stays a string, because a tool that asks for a path must not be
// handed a number.
std::string CoerceArgumentTypes(const std::string& argsJson) {
    if (argsJson.empty()) return argsJson;
    tinyjson::Value parsed;
    std::string error;
    if (!tinyjson::parse(argsJson, parsed, error) || !parsed.isObject()) return argsJson;

    bool changed = false;
    for (const auto& [key, value] : parsed.members()) {
        if (!value.isString()) continue;
        tinyjson::Value inner;
        std::string innerError;
        if (!tinyjson::parse(value.asString(), inner, innerError)) continue;
        if (!inner.isArray() && !inner.isObject()) continue;
        parsed.set(key, inner);
        changed = true;
    }
    if (!changed) return argsJson;
    return parsed.dump();
}

ParsedReply parseReplyImpl(const std::string& raw) {
    ParsedReply reply;
    const std::string toolTag = between(raw, "<tool>", "</tool>");
    if (!toolTag.empty()) {
        reply.isTool = true;
        reply.tool = trim(toolTag);
        std::string args = between(raw, "<args>", "</args>");
        reply.args = trim(args.empty() ? "{}" : args);
        reply.args = CoerceArgumentTypes(reply.args);
        return reply;
    }

    const size_t toolPos = raw.find("TOOL:");
    if (toolPos != std::string::npos) {
        size_t toolEnd = raw.find_first_of(" \t\r\n", toolPos);
        if (toolEnd == std::string::npos) toolEnd = raw.size();
        reply.isTool = true;
        reply.tool = trim(raw.substr(toolPos + 5, toolEnd - toolPos - 5));
        const size_t argsPos = raw.find("ARGS:", toolEnd);
        if (argsPos != std::string::npos) {
            std::string json;
            if (extractJsonObject(raw, argsPos + 5, json)) {
                reply.args = json;
            } else {
                size_t argsEnd = raw.find_first_of("\r\n", argsPos);
                if (argsEnd == std::string::npos) argsEnd = raw.size();
                reply.args = trim(raw.substr(argsPos + 5, argsEnd - argsPos - 5));
            }
        }
        if (reply.args.empty()) reply.args = "{}";
        reply.args = CoerceArgumentTypes(reply.args);
        return reply;
    }

    // A reply that is itself a JSON object naming a tool.
    //
    // The object is looked for anywhere in the reply, because a model that
    // was asked for a function call often says what it is about to do
    // before it does it.
    {
        std::string json;
        size_t from = 0;
        while (from < raw.size() && extractJsonObject(raw, from, json)) {
            tinyjson::Value parsed;
            std::string error;
            if (tinyjson::parse(json, parsed, error) && parsed.isObject()) {
                const tinyjson::Value* tool = parsed.find("tool");
                if (!tool) tool = parsed.find("name");
                if (tool && tool->isString()) {
                    reply.isTool = true;
                    reply.tool = trim(tool->asString());
                    reply.args = argsOfJsonReply(parsed, reply.tool);
                    reply.args = CoerceArgumentTypes(reply.args);
                    return reply;
                }
            }
            // Look in the next object of the reply.
            const size_t at = raw.find('{', from);
            if (at == std::string::npos) break;
            from = at + 1;
            if (!extractJsonObject(raw, from, json)) break;
        }
    }

    const size_t answerPos = raw.find("ANSWER:");
    if (answerPos != std::string::npos) {
        reply.isFinal = true;
        reply.text = trim(raw.substr(answerPos + 7));
        return reply;
    }

    // The pythonic form: read_file({"path": "src/main.cpp"}).
    //
    // The name of the tool is outside the JSON here, so the JSON scan above
    // does not see it. A model trained on the pythonic tool-call format
    // writes the call this way and nothing else.
    {
        size_t from = 0;
        while (from < raw.size()) {
            const size_t open = raw.find('(', from);
            if (open == std::string::npos) break;
            // The name is the identifier that ends at the bracket.
            size_t nameEnd = open;
            while (nameEnd > from) {
                const char c = raw[nameEnd - 1];
                if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '_' || c == '.') {
                    --nameEnd;
                    continue;
                }
                break;
            }
            const std::string name = raw.substr(nameEnd, open - nameEnd);
            if (!name.empty() && name[0] != '_' && (std::isalpha((unsigned char)name[0]) != 0)) {
                std::string json;
                if (extractJsonObject(raw, open + 1, json)) {
                    tinyjson::Value parsed;
                    std::string error;
                    if (tinyjson::parse(json, parsed, error) && parsed.isObject()) {
                        reply.isTool = true;
                        reply.tool = name;
                        reply.args = parsed.dump();
                        reply.args = CoerceArgumentTypes(reply.args);
                        return reply;
                    }
                }
            }
            from = open + 1;
        }
    }

    reply.text = raw;
    return reply;
}

} // namespace

namespace agentloop {

// The SHA-256 of a string, in the hex form the ledger records.
//
// The hash is the one Windows computes, so the ledger and the rest of the
// project agree on what a file is.
std::string Sha256Hex(const std::string& data) {
#ifdef _WIN32
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) {
        return "";
    }
    DWORD objectLength = 0;
    DWORD returned = 0;
    if (BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objectLength),
                          sizeof(objectLength), &returned, 0) != 0) {
        BCryptCloseAlgorithmProvider(algorithm, 0);
        return "";
    }
    std::vector<unsigned char> hashObject(objectLength);
    BCRYPT_HASH_HANDLE hash = nullptr;
    if (BCryptCreateHash(algorithm, &hash, hashObject.data(), objectLength, nullptr, 0, 0) != 0) {
        BCryptCloseAlgorithmProvider(algorithm, 0);
        return "";
    }
    bool ok = true;
    if (!data.empty()) {
        ok = BCryptHashData(hash, reinterpret_cast<PUCHAR>(const_cast<char*>(data.data())),
                            static_cast<ULONG>(data.size()), 0) == 0;
    }
    unsigned char digest[32] = {0};
    if (ok) ok = BCryptFinishHash(hash, digest, sizeof(digest), 0) == 0;
    BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(algorithm, 0);
    if (!ok) return "";

    static const char* hex = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (unsigned char c : digest) {
        out.push_back(hex[c >> 4]);
        out.push_back(hex[c & 0x0F]);
    }
    return out;
#else
    return "";
#endif
}

ParsedReply ParseReply(const std::string& raw) {
    return parseReplyImpl(raw);
}

ToolResult DispatchTool(const std::string& tool, const std::string& argsText,
                        const std::filesystem::path& workspace,
                        std::vector<PendingWrite>& pending,
                        rawrxd::agentcore::MutationLedger& ledger) {
    return dispatchToolImpl(tool, argsText, workspace, pending, ledger);
}

} // namespace agentloop

} // namespace deep2
