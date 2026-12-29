// ============================================================================
// test_provider.cpp — CP024: Provider Arbitration smoke tests
// ============================================================================
#include "provider/provider_arbitrator.h"

#include <cassert>
#include <chrono>
#include <iostream>
#include <string>

using namespace rawrxd::provider;

void test_initialization_and_registration() {
    std::cout << "[TEST] Initialization and registration...";

    ProviderArbitrator arb;
    assert(arb.initialize());

    auto caps = arb.getCapabilities(ProviderType::Genesis);
    assert(caps.size() >= 2);  // genesis_reasoning + genesis_ramf

    std::cout << " PASS (" << caps.size() << " genesis capabilities)\n";
}

void test_task_classification() {
    std::cout << "[TEST] Task classification...";

    ProviderArbitrator arb;
    arb.initialize();

    assert(arb.classifyTask("reason about knowledge") == TaskCategory::Reasoning);
    assert(arb.classifyTask("inference and prediction") == TaskCategory::Inference);
    assert(arb.classifyTask("compute tensor moe") == TaskCategory::Computation);
    assert(arb.classifyTask("resource memory budget") == TaskCategory::ResourceManagement);
    assert(arb.classifyTask("edit source file") == TaskCategory::Editing);
    assert(arb.classifyTask("complete code") == TaskCategory::Completion);
    assert(arb.classifyTask("refactor rename") == TaskCategory::Refactoring);
    assert(arb.classifyTask("test verify") == TaskCategory::Testing);
    assert(arb.classifyTask("preview launch") == TaskCategory::Preview);
    assert(arb.classifyTask("unknown task xyz") == TaskCategory::Unknown);

    std::cout << " PASS\n";
}

void test_provider_selection() {
    std::cout << "[TEST] Provider selection...";

    ProviderArbitrator arb;
    arb.initialize();

    ResourceBudget budget;  // Unlimited
    auto selection = arb.selectProvider(TaskCategory::Reasoning, budget);
    assert(selection.has_value());
    assert(selection->provider_type == ProviderType::Genesis);
    assert(selection->confidence > 0.0);

    auto stats = arb.getStats();
    assert(stats.total_selections >= 1);
    assert(stats.successful_selections >= 1);

    std::cout << " PASS (" << selection->provider_name << ")\n";
}

void test_unavailable_provider_rejection() {
    std::cout << "[TEST] Unavailable provider rejection...";

    ProviderArbitrator arb;
    arb.initialize();

    // Make Deep2 unavailable
    arb.updateProviderStatus(ProviderType::Deep2, ProviderStatus::Unavailable, 0.0, 0.0);

    ResourceBudget budget;
    auto selection = arb.selectProvider(TaskCategory::Inference, budget);
    // Should not select Deep2 (unavailable)
    if (selection.has_value()) {
        assert(selection->provider_type != ProviderType::Deep2);
    }

    auto stats = arb.getStats();
    assert(stats.unavailable_rejections >= 1);

    std::cout << " PASS\n";
}

void test_offline_mode() {
    std::cout << "[TEST] Offline mode...";

    ProviderArbitrator arb;
    arb.initialize();

    assert(arb.isOfflineCapable(ProviderType::Genesis));
    assert(arb.isOfflineCapable(ProviderType::Local));

    arb.setOfflineMode(true);
    assert(arb.isOfflineMode());

    // In offline mode, should still select Genesis (offline capable)
    ResourceBudget budget;
    auto selection = arb.selectProvider(TaskCategory::Reasoning, budget);
    assert(selection.has_value());
    assert(selection->offline_capable);

    std::cout << " PASS\n";
}

void test_capability_selection() {
    std::cout << "[TEST] Specific capability selection...";

    ProviderArbitrator arb;
    arb.initialize();

    auto genesis_caps = arb.getCapabilities(ProviderType::Genesis);
    assert(!genesis_caps.empty());

    auto cap_id = genesis_caps[0].capability_id;
    ResourceBudget budget;
    auto selection = arb.selectCapability(cap_id, budget);
    assert(selection.has_value());
    assert(selection->capability_id == cap_id);

    std::cout << " PASS\n";
}

void test_outcome_recording() {
    std::cout << "[TEST] Outcome recording...";

    ProviderArbitrator arb;
    arb.initialize();

    auto caps = arb.getCapabilities(ProviderType::Genesis);
    assert(!caps.empty());

    arb.recordSelectionOutcome(caps[0].capability_id, true, 3.0, 0.0);
    arb.recordSelectionOutcome(caps[0].capability_id, false, 10.0, 0.0);

    auto stats = arb.getStats();
    // Should not crash, stats updated internally
    (void)stats;

    std::cout << " PASS\n";
}

void test_operational_capabilities() {
    std::cout << "[TEST] Operational capabilities...";

    ProviderArbitrator arb;
    arb.initialize();

    auto reasoning_caps = arb.getOperationalCapabilities(TaskCategory::Reasoning);
    assert(!reasoning_caps.empty());

    for (const auto& cap : reasoning_caps) {
        assert(cap.operational);
        assert(cap.task_category == TaskCategory::Reasoning);
    }

    std::cout << " PASS (" << reasoning_caps.size() << " capabilities)\n";
}

int main() {
    std::cout << "========================================\n";
    std::cout << "CP024 Provider Arbitration Tests\n";
    std::cout << "========================================\n\n";

    test_initialization_and_registration();
    test_task_classification();
    test_provider_selection();
    test_unavailable_provider_rejection();
    test_offline_mode();
    test_capability_selection();
    test_outcome_recording();
    test_operational_capabilities();

    std::cout << "\n========================================\n";
    std::cout << "All CP024 tests passed\n";
    std::cout << "========================================\n";
    return 0;
}
