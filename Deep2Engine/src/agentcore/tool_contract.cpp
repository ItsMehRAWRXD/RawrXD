// The versioned tool-execution contract. See tool_contract.hpp.

#include "tool_contract.hpp"

#include "rawrxd_msvc_diagnostics.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace rawrxd::agentcore {
namespace {

namespace fs = std::filesystem;
using json = nlohmann::json;

std::string trim(const std::string& s)
{
    size_t begin = 0;
    while (begin < s.size() && std::isspace(static_cast<unsigned char>(s[begin]))) {
        ++begin;
    }
    size_t end = s.size();
    while (end > begin && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        --end;
    }
    return s.substr(begin, end - begin);
}

std::string lower(std::string s)
{
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string utcNow()
{
    const std::time_t now = std::time(nullptr);
    std::tm utc{};
#if defined(_WIN32)
    gmtime_s(&utc, &now);
#else
    gmtime_r(&now, &utc);
#endif
    char buffer[32] = {0};
    std::strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", &utc);
    return std::string(buffer);
}

// The file-block form: === FILE: path === ... === END FILE ===
bool parseFileBlock(const std::string& text, ToolRequest& requestOut)
{
    std::istringstream stream(text);
    std::string line;
    std::string path;
    std::vector<std::string> body;
    bool inBlock = false;

    while (std::getline(stream, line)) {
        const std::string trimmed = trim(line);
        if (!inBlock) {
            if (trimmed.rfind("=== FILE:", 0) == 0) {
                const size_t colon = trimmed.find(':', 8);
                if (colon != std::string::npos) {
                    std::string candidate = trim(trimmed.substr(colon + 1));
                    const size_t end = candidate.find("===");
                    if (end != std::string::npos) {
                        candidate = trim(candidate.substr(0, end));
                    }
                    path = candidate;
                    body.clear();
                    inBlock = true;
                }
            }
            continue;
        }
        if (trimmed.rfind("=== END FILE", 0) == 0) {
            inBlock = false;
            break;
        }
        body.push_back(line);
    }

    if (!inBlock && path.empty()) {
        return false;
    }

    std::vector<std::string> content = body;
    if (!content.empty() && trim(content.front()).rfind("```", 0) == 0) {
        content.erase(content.begin());
    }
    if (!content.empty() && trim(content.back()).rfind("```", 0) == 0) {
        content.pop_back();
    }
    std::string joined;
    for (const std::string& l : content) {
        joined += l;
        joined += "\n";
    }

    requestOut.schemaVersion = kToolSchemaVersion;
    requestOut.tool = "write_file";
    requestOut.origin = "legacy-fileblock";
    requestOut.arguments.emplace_back("path", path);
    requestOut.arguments.emplace_back("content", joined);
    return true;
}

} // namespace

const char* const kToolSchemaVersion = "rawrxd.tool/1";
const char* const kToolReceiptSchemaVersion = "rawrxd.tool.receipt/1";

const char* toolRequestStatusName(ToolRequestStatus status)
{
    switch (status) {
    case ToolRequestStatus::Accepted:
        return "accepted";
    case ToolRequestStatus::RejectedMalformed:
        return "rejected_malformed";
    case ToolRequestStatus::RejectedUnknownTool:
        return "rejected_unknown_tool";
    case ToolRequestStatus::RejectedTurn:
        return "rejected_turn";
    case ToolRequestStatus::RejectedPolicy:
        return "rejected_policy";
    case ToolRequestStatus::RejectedDuplicate:
        return "rejected_duplicate";
    }
    return "rejected";
}

std::string policyDigestOf(const std::set<std::string>& permittedTools)
{
    std::string joined;
    for (const std::string& tool : permittedTools) {
        joined += tool;
        joined += "\n";
    }
    // The digest only has to be stable within a run, not cryptographically
    // strong: it exists so a request that names a policy can be compared with
    // the policy in force.
    uint64_t hash = 1469598103934665603ULL;
    for (unsigned char c : joined) {
        hash ^= c;
        hash *= 1099511628211ULL;
    }
    char buffer[32] = {0};
    std::snprintf(buffer, sizeof(buffer), "%016llx", static_cast<unsigned long long>(hash));
    return std::string(buffer);
}

ToolDecision parseToolRequest(const std::string& modelOutput, ToolRequest& requestOut)
{
    requestOut = ToolRequest{};
    requestOut.raw = modelOutput;

    const std::string trimmed = trim(modelOutput);
    if (trimmed.empty()) {
        return {ToolRequestStatus::RejectedMalformed, "the request is empty"};
    }

    // The file-block form first: it is not JSON, so it would otherwise be
    // mistaken for a malformed envelope.
    if (trimmed.rfind("=== FILE:", 0) == 0) {
        if (!parseFileBlock(modelOutput, requestOut)) {
            return {ToolRequestStatus::RejectedMalformed, "the file block could not be parsed"};
        }
        if (requestOut.arguments.front().second.empty()) {
            return {ToolRequestStatus::RejectedMalformed, "the file block names no path"};
        }
        return {ToolRequestStatus::Accepted, "the legacy file block was converted"};
    }

    const size_t first = trimmed.find('{');
    const size_t last = trimmed.rfind('}');
    if (first == std::string::npos || last == std::string::npos || last <= first) {
        return {ToolRequestStatus::RejectedMalformed, "the request is neither JSON nor a file block"};
    }

    json doc = json::parse(trimmed.substr(first, last - first + 1), nullptr, false);
    if (doc.is_discarded() || !doc.is_object()) {
        return {ToolRequestStatus::RejectedMalformed, "the request is not a JSON object"};
    }

    if (doc.contains("tool") && doc["tool"].is_string()) {
        requestOut.tool = doc["tool"].get<std::string>();
    } else {
        return {ToolRequestStatus::RejectedMalformed, "the request names no tool"};
    }

    if (doc.contains("schema_version") && doc["schema_version"].is_string()) {
        requestOut.schemaVersion = doc["schema_version"].get<std::string>();
        if (requestOut.schemaVersion != kToolSchemaVersion) {
            return {ToolRequestStatus::RejectedMalformed,
                    "the schema version '" + requestOut.schemaVersion + "' is not supported"};
        }
        requestOut.origin = "envelope";
    } else {
        // The legacy flat form. Its arguments sit at the top level.
        requestOut.schemaVersion = kToolSchemaVersion;
        requestOut.origin = "legacy-flat";
    }

    if (doc.contains("turn_id") && doc["turn_id"].is_string()) {
        requestOut.turnId = doc["turn_id"].get<std::string>();
    }
    if (doc.contains("policy_digest") && doc["policy_digest"].is_string()) {
        requestOut.policyDigest = doc["policy_digest"].get<std::string>();
    }

    if (doc.contains("arguments") && doc["arguments"].is_object()) {
        for (const auto& entry : doc["arguments"].items()) {
            if (entry.value().is_string()) {
                requestOut.arguments.emplace_back(entry.key(), entry.value().get<std::string>());
            } else if (entry.value().is_number_integer()) {
                requestOut.arguments.emplace_back(entry.key(), std::to_string(entry.value().get<long long>()));
            } else if (entry.value().is_boolean()) {
                requestOut.arguments.emplace_back(entry.key(), entry.value().get<bool>() ? "true" : "false");
            }
        }
    } else {
        // The legacy flat form carries its arguments at the top level.
        for (const auto& entry : doc.items()) {
            if (entry.key() == "tool" || entry.key() == "turn_id" || entry.key() == "policy_digest" ||
                entry.key() == "schema_version") {
                continue;
            }
            if (entry.value().is_string()) {
                requestOut.arguments.emplace_back(entry.key(), entry.value().get<std::string>());
            } else if (entry.value().is_number_integer()) {
                requestOut.arguments.emplace_back(entry.key(), std::to_string(entry.value().get<long long>()));
            }
        }
    }

    if (requestOut.tool.empty()) {
        return {ToolRequestStatus::RejectedMalformed, "the request names no tool"};
    }
    return {ToolRequestStatus::Accepted, "the request was parsed as " + requestOut.origin};
}

ToolDecision authorizeToolRequest(const ToolRequest& request, const ToolSession& session)
{
    if (request.tool.empty()) {
        return {ToolRequestStatus::RejectedMalformed, "the request names no tool"};
    }

    if (session.permittedTools.find(request.tool) == session.permittedTools.end()) {
        return {ToolRequestStatus::RejectedUnknownTool, "the tool '" + request.tool + "' is not permitted"};
    }

    // The turn in the request never widens authority. A request that states a
    // turn has to state the session's turn, and a request that states none
    // inherits it.
    if (!request.turnId.empty() && request.turnId != session.turnId) {
        return {ToolRequestStatus::RejectedTurn,
                "the request claims turn '" + request.turnId + "' and the session is on turn '" + session.turnId + "'"};
    }

    if (!request.policyDigest.empty() && request.policyDigest != session.policyDigest) {
        return {ToolRequestStatus::RejectedPolicy,
                "the request claims policy '" + request.policyDigest + "' and the policy in force is '" +
                    session.policyDigest + "'"};
    }

    return {ToolRequestStatus::Accepted, "the request is authorised for turn '" + session.turnId + "'"};
}

std::string hashToolRequest(const ToolRequest& request)
{
    std::string key = request.schemaVersion + "\n" + request.tool + "\n";
    for (const auto& argument : request.arguments) {
        key += argument.first;
        key += "=";
        key += argument.second;
        key += "\n";
    }
    uint64_t hash = 1469598103934665603ULL;
    for (unsigned char c : key) {
        hash ^= c;
        hash *= 1099511628211ULL;
    }
    char buffer[32] = {0};
    std::snprintf(buffer, sizeof(buffer), "%016llx", static_cast<unsigned long long>(hash));
    return std::string(buffer);
}

bool writeToolReceiptAtomic(const std::string& path, const ToolReceipt& receipt, std::string& errorOut)
{
    if (path.empty()) {
        errorOut = "no receipt path was given";
        return false;
    }

    json doc;
    doc["schema_version"] = receipt.schemaVersion;
    doc["session_id"] = receipt.sessionId;
    doc["turn_id"] = receipt.turnId;
    doc["tool"] = receipt.tool;
    doc["policy_digest"] = receipt.policyDigest;
    doc["request_hash"] = receipt.requestHash;
    doc["result"] = receipt.result;
    doc["detail"] = receipt.detail;
    doc["executed_utc"] = receipt.executedUtc;

    const std::string temporary = path + ".tmp";
    {
        std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
        if (!out) {
            errorOut = "the receipt temporary file could not be opened: " + temporary;
            return false;
        }
        out << doc.dump(2) << "\n";
        out.flush();
        if (!out) {
            errorOut = "the receipt could not be written: " + temporary;
            std::remove(temporary.c_str());
            return false;
        }
    }
    std::remove(path.c_str());
    if (std::rename(temporary.c_str(), path.c_str()) != 0) {
        std::remove(temporary.c_str());
        errorOut = "the receipt could not be moved into place: " + path;
        return false;
    }
    return true;
}

} // namespace rawrxd::agentcore
