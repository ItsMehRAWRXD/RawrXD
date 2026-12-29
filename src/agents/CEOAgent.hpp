// ============================================================================
// CEOAgent.hpp - Autonomous Engineering Controller
// Top-level orchestrator for RawrXD IDE construction
// ============================================================================

#pragma once

#include "AgentMemory.hpp"
#include "Planner.hpp"
#include "../agentic/AgentTypes.hpp"
#include "../agentic/ToolRegistry.hpp"
#include <memory>
#include <functional>
#include <nlohmann/json.hpp>

// Deep2Engine is defined in src/Deep2Engine.h inside the TOP-LEVEL `namespace
// Deep2`. This declaration must live at file scope: declaring it inside
// RawrXD::Agents would create RawrXD::Agents::Deep2, which collides with the
// real Deep2::Deep2Engine and breaks every caller.
namespace Deep2 { class Deep2Engine; }

namespace RawrXD {
namespace Agents {

// Forward declarations
class AgentOrchestrator;
class HotPatcher;

// ============================================================================
// CEO Agent - Autonomous Engineering Controller
// ============================================================================
class CEOAgent {
public:
    CEOAgent();
    ~CEOAgent();
    
    // Initialize with existing RawrXD runtime
    bool Initialize(
        Deep2::Deep2Engine* engine,
        AgentOrchestrator* orchestrator,
        HotPatcher* hotpatcher
    );
    
    // Main entry: Continue building the IDE
    void ContinueBuilding();
    
    // Specific task execution
    void BuildComponent(const std::string& componentName);
    void IntegrateLayer(const std::string& layerName);
    
    // State queries
    RawrXD::Agentic::ProjectState GetCurrentState() const;
    std::vector<std::string> GetMissingComponents() const;
    bool IsComponentReady(const std::string& name) const;
    
    // Progress callbacks
    using ProgressCallback = std::function<void(const std::string& stage, float percent)>;
    void SetProgressCallback(ProgressCallback cb);
    
    // Decision logging
    using DecisionCallback = std::function<void(const std::string& decision, const std::string& reason)>;
    void SetDecisionCallback(DecisionCallback cb);

private:
    // Core components
    std::unique_ptr<AgentMemory> memory_;
    std::unique_ptr<Planner> planner_;
    std::unique_ptr<RawrXD::Agentic::ToolRegistry> tools_;
    
    // RawrXD runtime references
    Deep2::Deep2Engine* deep2Engine_ = nullptr;
    AgentOrchestrator* orchestrator_ = nullptr;
    HotPatcher* hotpatcher_ = nullptr;
    
    // Callbacks
    ProgressCallback progressCallback_;
    DecisionCallback decisionCallback_;
    
    // Execution
    void AnalyzeCurrentState();
    void CreateImplementationPlan();
    void ExecuteTaskGraph();
    void ValidateAndCommit();
    
    // Component builders
    void BuildCompletionEngine();
    void BuildRepositoryIntelligence();
    void BuildModelManager();
    void BuildIDEShell();
    
    // Integration
    void IntegrateWithDeep2();
    void IntegrateWithOrchestrator();
    void WireTelemetry();
};
// ============================================================================
// Tool Interface
// ============================================================================
class Tool {
public:
    virtual ~Tool() = default;
    virtual std::string GetName() const = 0;
    virtual std::string GetDescription() const = 0;
    virtual bool Execute(const nlohmann::json& params) = 0;
};

class RunTestsTool : public Tool {
public:
    std::string GetName() const override { return "RunTests"; }
    std::string GetDescription() const override { return "Execute test suite"; }
    bool Execute(const nlohmann::json& params) override;
};

class SearchCodeTool : public Tool {
public:
    std::string GetName() const override { return "SearchCode"; }
    std::string GetDescription() const override { return "Search codebase for patterns"; }
    bool Execute(const nlohmann::json& params) override;
};

} // namespace Agents
} // namespace RawrXD
