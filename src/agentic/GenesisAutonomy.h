// GenesisAutonomy.h - Host for Genesis-native bounded autonomy.
//
// The native Genesis engine (rawrxd_genesis_v3_api.dll) interprets the task,
// selects a skill, plans, synthesizes code and judges the evidence. This host
// enforces the allowlist and runs the work through TaskPlanner and
// AgentOrchestrator::repair. No model server is contacted.
#pragma once

#include "AgentOrchestrator.h"
#include "TaskPlanner.h"

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>
#include <vector>

namespace RawrXD {
namespace Agent {

// Exit codes shared with rawrxd_repair.
enum class AutonomyExit : int {
    Ok = 0, Internal = 1, Rejected = 3, Unavailable = 4, RolledBack = 5,
    RollbackFailed = 6, Cancelled = 8, Abstained = 9, PlanFailed = 10,
};

struct AutonomyRequest {
    bool planOnly = false;
    json spec;
    std::filesystem::path specFile, outDir;
    std::vector<std::filesystem::path> protectedFiles;
    const std::atomic<bool>* cancel = nullptr;
    std::function<void(const std::string& stage, const std::string& detail)> onProgress;
};

struct AutonomyResult {
    AutonomyExit code = AutonomyExit::Internal;
    std::string outcome, reason;
    json report = json::object();  // plan or repair report with a "genesis" member
};

// True when the spec selects the Genesis engine.
bool isAutonomySpec(const json& spec);

AutonomyResult runAutonomy(const AutonomyRequest& request);

// Child side of the host-owned build, test and verify checks.
int runAutonomyCheck(const std::string& phase, const std::filesystem::path& context);

}  // namespace Agent
}  // namespace RawrXD
