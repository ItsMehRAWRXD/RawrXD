#include <cstdio>
static int g_check_fails = 0;
static void check_release(bool ok, const char* expr, int line) {
    if (!ok) {
        std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, line, expr);
        ++g_check_fails;
    }
}
#define CHECK(expr) check_release(static_cast<bool>(expr), #expr, __LINE__)
#include "reap_cli_contract.hpp"

#include <cstdio>
#include <iostream>

using RawrXD::Reap::CliRequest;

int main() {
    CliRequest valid;
    valid.model = "example-moe.gguf";
    valid.targetSizeText = "30GB";
    valid.expertBudgetText = "20GB";
    valid.activeExpertsText = "64";
    valid.qualityFloorText = "0.95";
    auto parsed = RawrXD::Reap::Validate(valid);
    CHECK(parsed.ok);
    CHECK(RawrXD::Reap::ParseSizeBytes(valid.targetSizeText, valid.targetSizeBytes));
    CHECK(RawrXD::Reap::ParseSizeBytes(valid.expertBudgetText, valid.expertBudgetBytes));
    CHECK(RawrXD::Reap::ParseActiveExperts(valid.activeExpertsText, valid.activeExperts));
    CHECK(RawrXD::Reap::ParseQualityFloor(valid.qualityFloorText, valid.qualityFloor));
    const auto admission = RawrXD::Reap::EvaluateAdmission(valid);
    CHECK(!admission.transformationEnabled);
    const auto receipt = RawrXD::Reap::BlockedReceipt(valid, admission);
    // The first denied gate is intentionally environment-dependent (missing
    // evidence, inventory mismatch, stale schema, etc.).  Require the stable
    // fail-closed status and a namespaced REAP denial reason instead of
    // coupling this contract test to one particular workspace receipt.
    CHECK(receipt.find("\"status\":\"BLOCKED\"") != std::string::npos);
    CHECK(receipt.find("\"reason\":\"REAP_") != std::string::npos);
    CHECK(receipt.find("\"transformation_enabled\":false") != std::string::npos);

    RawrXD::Reap::AdmissionEvidence evidence;
    evidence.schema = "RAWRXD_REAP_ADMISSION_EVIDENCE_001";
    evidence.model = valid.model;
    evidence.modelHash = "model-sha256";
    evidence.tokenizerHash = "tokenizer-sha256";
    evidence.calibrationHash = "calibration-sha256";
    evidence.selectionMaskHash = "mask-sha256";
    evidence.generatedWindows = 256;
    evidence.requiredWindows = 256;
    evidence.observedLayers = 60;
    evidence.requiredLayers = 60;
    evidence.mlaCert001 = true;
    evidence.calibrationComplete = true;
    evidence.routeMetricsComplete = true;
    evidence.referenceParity = true;
    evidence.selectionComplete = true;
    evidence.qualityFloorPass = true;
    evidence.rewriterCertified = true;
    evidence.reducedReloadPass = true;
    const auto authorized = RawrXD::Reap::EvaluateAdmission(valid, evidence);
    CHECK(authorized.transformationEnabled);
    CHECK(authorized.reason == "REAP_ADMISSION_AUTHORIZED");

    const auto assertDenied = [&](auto mutate, const char* expected) {
        auto candidate = evidence;
        mutate(candidate);
        const auto denied = RawrXD::Reap::EvaluateAdmission(valid, candidate);
        CHECK(!denied.transformationEnabled);
        CHECK(denied.reason == expected);
    };
    assertDenied([](auto& e) { e.schema.clear(); }, "REAP_EVIDENCE_SCHEMA_INVALID");
    assertDenied([](auto& e) { e.model = "other-model"; }, "REAP_EVIDENCE_MODEL_MISMATCH");
    assertDenied([](auto& e) { e.selectionMaskHash.clear(); }, "REAP_EVIDENCE_HASH_INCOMPLETE");
    assertDenied([](auto& e) { e.generatedWindows = 255; }, "REAP_CALIBRATION_WINDOWS_INCOMPLETE");
    assertDenied([](auto& e) { e.observedLayers = 59; }, "REAP_ROUTING_TOPOLOGY_INCOMPLETE");
    assertDenied([](auto& e) { e.referenceParity = false; }, "REAP_REFERENCE_PARITY_REQUIRED");
    assertDenied([](auto& e) { e.reducedReloadPass = false; }, "REAP_REDUCED_RELOAD_REQUIRED");

    CliRequest missing = valid;
    missing.qualityFloorText.clear();
    CHECK(!RawrXD::Reap::Validate(missing).ok);

    CliRequest outOfRange = valid;
    outOfRange.qualityFloorText = "1.01";
    CHECK(!RawrXD::Reap::Validate(outOfRange).ok);

    CliRequest overBudget = valid;
    overBudget.expertBudgetText = "31GB";
    CHECK(!RawrXD::Reap::Validate(overBudget).ok);

    CHECK(!RawrXD::Reap::ParseActiveExperts("0", valid.activeExperts));
    CHECK(!RawrXD::Reap::ParseSizeBytes("30Gi", valid.targetSizeBytes));
    std::cout << "REAP_CLI_CONTRACT_PASS\n";
    return g_check_fails ? 1 : 0;
}
