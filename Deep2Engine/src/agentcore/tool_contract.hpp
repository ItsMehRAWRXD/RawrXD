#pragma once
// The versioned tool-execution contract.
//
// The model proposes, the engine disposes. A model-generated turn identifier
// never grants execution authority: the session holds the authoritative turn
// and the policy digest, and a request is only authorised when it matches
// them.
//
// Three request forms are accepted:
//
//   The versioned envelope, which is what the pipeline emits internally:
//
//       { "schema_version": "rawrxd.tool/1",
//         "turn_id": "turn-001",
//         "tool": "apply_patch",
//         "policy_digest": "...",
//         "arguments": { "path": "src/main.cpp", "content": "..." } }
//
//   The legacy flat form, which is what a plain tool call looks like:
//
//       { "tool": "read", "path": "src/main.cpp" }
//
//   The legacy file-block form, which is how a file's content arrives:
//
//       === FILE: src/main.cpp ===
//       ```cpp
//       ...
//       ```
//       === END FILE ===
//
// The legacy forms are converted into the envelope before anything is
// validated, so there is exactly one internal representation.

#include <cstdint>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace rawrxd::agentcore {

// The envelope version this build produces and accepts.
extern const char* const kToolSchemaVersion;
extern const char* const kToolReceiptSchemaVersion;

// One tool request, in the internal representation.
struct ToolRequest {
    std::string schemaVersion = "rawrxd.tool/1";
    std::string turnId;        // the turn the model believes it is in
    std::string tool;          // the operation
    std::string policyDigest;  // the policy the model believes is in force
    std::vector<std::pair<std::string, std::string>> arguments;
    std::string origin;        // "envelope", "legacy-flat" or "legacy-fileblock"
    std::string raw;           // the text the request was parsed from
};

// The session a request is checked against.
//
// The session is owned by the engine, not by the model. The turn and the
// policy digest in the session are the only ones that authorise anything.
struct ToolSession {
    std::string sessionId;
    std::string turnId;
    std::string policyDigest;
    std::set<std::string> permittedTools;
    uint64_t issuedRequests = 0;
};

enum class ToolRequestStatus {
    Accepted,
    RejectedMalformed,
    RejectedUnknownTool,
    RejectedTurn,
    RejectedPolicy,
    RejectedDuplicate
};

struct ToolDecision {
    ToolRequestStatus status = ToolRequestStatus::RejectedMalformed;
    std::string reason;

    bool accepted() const { return status == ToolRequestStatus::Accepted; }
};

const char* toolRequestStatusName(ToolRequestStatus status);

// Parses a model response into a tool request.
//
// A file-block response becomes a "write_file" request whose argument is the
// file's content. A JSON response becomes either the envelope or the legacy
// flat form.
ToolDecision parseToolRequest(const std::string& modelOutput, ToolRequest& requestOut);

// Checks a parsed request against the session.
//
// The checks are, in order: the tool has to be permitted, the turn has to be
// the session's turn, and the policy digest has to be the session's. A
// request that omits the turn or the digest inherits the session's; a
// request that states a different one is refused.
ToolDecision authorizeToolRequest(const ToolRequest& request, const ToolSession& session);

// The digest of a policy, so a request and a session can be compared without
// either of them carrying the policy itself.
std::string policyDigestOf(const std::set<std::string>& permittedTools);

// The durable record of an executed request.
//
// Every transition writes one. A crash cannot leave an unverified mutation
// marked as committed, because the receipt is written after the mutation and
// a missing receipt means the mutation did not happen.
struct ToolReceipt {
    std::string schemaVersion = "rawrxd.tool.receipt/1";
    std::string sessionId;
    std::string turnId;
    std::string tool;
    std::string policyDigest;
    std::string requestHash; // the hash of the request the receipt is about
    std::string result;      // "applied" or "rejected"
    std::string detail;
    std::string executedUtc;
};

// Writes a receipt to a temporary file and renames it into place.
bool writeToolReceiptAtomic(const std::string& path, const ToolReceipt& receipt, std::string& errorOut);

// A stable hash of a request, so a receipt can be tied to the request that
// produced it.
std::string hashToolRequest(const ToolRequest& request);

} // namespace rawrxd::agentcore
