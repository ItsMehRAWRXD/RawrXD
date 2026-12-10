#pragma once
// Append-only mutation ledger.
//
// Every write the agent performs against a generated project goes through this
// ledger. It exists so a run can be audited after the fact: which files were
// created or replaced, why, and what the content hash was before and after.
//
// The ledger is deliberately a plain append-only JSON Lines file. It is the
// control point for "the agent may only mutate files inside the project root,
// and every mutation is recorded".

#include <string>
#include <vector>

namespace rawrxd::agentcore {

struct MutationRecord {
    std::string path;         // project-relative path that was written
    std::string action;       // "create" or "replace"
    std::string reason;       // why the write happened, e.g. "generated" or "repair round 2"
    std::string sha256Before; // empty when the file did not exist
    std::string sha256After;
    unsigned long long bytesAfter = 0;
    int round = 0;            // the repair round that caused the write, 0 for the initial generation
};

class MutationLedger {
public:
    // `path` is the JSON Lines file the ledger is appended to. An empty path
    // turns the ledger into a no-op recorder, which is what the unit test uses.
    explicit MutationLedger(std::string path);

    // Appends one record. Returns false and fills `errorOut` when the record
    // could not be written.
    bool record(const MutationRecord& record, std::string& errorOut);

    const std::vector<MutationRecord>& records() const { return m_records; }

private:
    std::string m_path;
    std::vector<MutationRecord> m_records;
};

} // namespace rawrxd::agentcore
