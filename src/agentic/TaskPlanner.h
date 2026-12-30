// TaskPlanner.h - FG111: turns an objective into an ordered, validated plan
// whose steps use only the tools and resources the host makes available.
#pragma once

#include "InferenceBackend.h"

#include <cstdint>
#include <string>
#include <vector>

namespace RawrXD {
namespace Agent {

struct PlannerTool {
    std::string name;
    std::string description;
    std::vector<std::string> requiredArgs;
    bool writes = false;  // the "path" argument must be a writable file
};

struct PlanRequest {
    std::string objective;
    std::string workspaceRoot;
    std::vector<std::string> readableFiles;  // relative to workspaceRoot
    std::vector<std::string> writableFiles;  // also readable
    std::vector<std::string> checks;         // names accepted by run_tests
    std::vector<PlannerTool> tools;          // empty = defaultPlannerTools()
    uint32_t maxSteps = 12;
    uint32_t maxTries = 3;                   // model calls when a plan is invalid
    InferenceBackend* backend = nullptr;
};

struct PlanStep {
    std::string id;
    std::string tool;
    json args = json::object();
    std::string purpose;
    std::vector<std::string> dependsOn;  // ids of earlier steps
};

enum class PlanStatus { Planned, NeedsClarification, Failed };

struct Plan {
    PlanStatus status = PlanStatus::Failed;
    std::string objective;
    std::vector<PlanStep> steps;  // in execution order
    std::string clarification;    // question for the user
    std::string error;
    uint32_t tries = 0;
    uint64_t completionTokens = 0;
};

// read_file(path), edit_file(path, change), run_tests(name).
std::vector<PlannerTool> defaultPlannerTools();

Plan planTask(const PlanRequest& request);

// Returns an empty string when the steps are valid for the request.
std::string validatePlan(const PlanRequest& request, const std::vector<PlanStep>& steps);

json planToJson(const Plan& plan);

// "planned", "needs_clarification" or "failed".
const char* planStatusName(PlanStatus status);

// Inverse of planToJson. Checks structure only; call validatePlan on the
// steps before trusting them. Returns an empty string on success.
std::string planFromJson(const json& value, Plan& out);

}  // namespace Agent
}  // namespace RawrXD
