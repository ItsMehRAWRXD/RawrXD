// Append-only mutation ledger. See mutation_ledger.hpp.

#include "mutation_ledger.hpp"

#include <nlohmann/json.hpp>

#include <filesystem>
#include <fstream>

namespace rawrxd::agentcore {
namespace {

namespace fs = std::filesystem;
using json = nlohmann::json;

} // namespace

MutationLedger::MutationLedger(std::string path) : m_path(std::move(path)) {}

bool MutationLedger::record(const MutationRecord& record, std::string& errorOut)
{
    m_records.push_back(record);

    if (m_path.empty()) {
        return true;
    }

    json line;
    line["path"] = record.path;
    line["action"] = record.action;
    line["reason"] = record.reason;
    line["sha256_before"] = record.sha256Before;
    line["sha256_after"] = record.sha256After;
    line["bytes_after"] = record.bytesAfter;
    line["round"] = record.round;

    std::error_code ec;
    const fs::path parent = fs::path(m_path).parent_path();
    if (!parent.empty()) {
        fs::create_directories(parent, ec);
    }

    std::ofstream out(m_path, std::ios::app | std::ios::binary);
    if (!out) {
        errorOut = "cannot open the mutation ledger for append: " + m_path;
        return false;
    }
    out << line.dump() << "\n";
    if (!out) {
        errorOut = "failed to append to the mutation ledger: " + m_path;
        return false;
    }
    return true;
}

} // namespace rawrxd::agentcore
