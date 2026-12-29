// ============================================================================
// test_predictive.cpp — CP016: Semantic Predictive Editing smoke tests
// ============================================================================
#include "predictive/next_edit_predictor.h"

#include <cassert>
#include <chrono>
#include <iostream>
#include <thread>

using namespace rawrxd::predictive;

void test_record_and_predict() {
    std::cout << "[TEST] record and predict...";

    NextEditPredictor predictor;

    EditEvent e;
    e.file_path = "src/foo.cpp";
    e.symbol_name = "processData";
    e.line = 42;
    e.character = 10;
    e.old_text = "processData(x)";
    e.new_text = "processData(x, y)";
    e.timestamp = std::chrono::steady_clock::now();
    e.edit_sequence = 1;

    predictor.recordEdit(e);

    auto results = predictor.predictNextEdits("src/foo.cpp", 42, 10, 5);
    assert(!results.empty());
    assert(results[0].file_path == "src/foo.cpp");
    assert(results[0].confidence > 0.0);

    std::cout << " PASS (" << results.size() << " predictions)\n";
}

void test_cross_file_propagation() {
    std::cout << "[TEST] cross-file propagation...";

    NextEditPredictor predictor;

    // Set up symbol index: symbol "foo" appears in bar.cpp and baz.cpp
    std::unordered_map<std::string, std::vector<std::string>> index{
        {"foo", {"src/bar.cpp", "src/baz.cpp", "src/main.cpp"}}};
    predictor.setSymbolIndex(index);

    auto affected = predictor.propagateChange("src/main.cpp", "foo",
                                              "old_value", "new_value");

    // Should have entries for bar.cpp and baz.cpp (not main.cpp itself)
    assert(affected.find("src/bar.cpp") != affected.end());
    assert(affected.find("src/baz.cpp") != affected.end());
    assert(affected.find("src/main.cpp") == affected.end() ||
           affected["src/main.cpp"].empty());

    std::cout << " PASS (" << affected.size() << " affected files)\n";
}

void test_multi_cursor() {
    std::cout << "[TEST] multi-cursor edits...";

    NextEditPredictor predictor;

    EditEvent e;
    e.file_path = "src/ui.cpp";
    e.symbol_name = "btnClick";
    e.line = 100;
    e.character = 5;
    e.new_text = "onBtnClick()";
    e.timestamp = std::chrono::steady_clock::now();
    e.edit_sequence = 1;

    predictor.recordEdit(e);

    auto results = predictor.suggestMultiCursorEdits("src/ui.cpp", "btnClick", 10);
    assert(!results.empty());

    std::cout << " PASS (" << results.size() << " locations)\n";
}

void test_signature_migration() {
    std::cout << "[TEST] signature migration...";

    NextEditPredictor predictor;

    std::unordered_map<std::string, std::vector<std::string>> index{
        {"calculate", {"src/a.cpp", "src/b.cpp", "src/c.cpp"}}};
    predictor.setSymbolIndex(index);

    auto mig = predictor.migrateSignature("calculate",
                                          "int calculate(int x)",
                                          "int calculate(int x, int y)");
    assert(mig.has_value());
    assert(mig->symbol_name == "calculate");
    assert(mig->caller_files.size() == 3);

    std::cout << " PASS (" << mig->caller_files.size() << " callers)\n";
}

void test_import_correction() {
    std::cout << "[TEST] import correction...";

    NextEditPredictor predictor;

    std::unordered_map<std::string, std::vector<std::string>> index{
        {"std::vector", {"src/main.cpp", "src/util.cpp"}}};
    predictor.setSymbolIndex(index);

    auto corr = predictor.correctImport("src/main.cpp",
                                        "#include <list>",
                                        "std::vector");
    assert(corr.has_value());

    std::cout << " PASS\n";
}

void test_change_preview_transaction() {
    std::cout << "[TEST] change preview transaction...";

    NextEditPredictor predictor;

    ChangePreview pv = predictor.createChangePreview(
        "src/test.cpp", 10, 5, 10, 15, "old_text", "new_text");

    assert(!pv.applied);
    assert(!pv.committed);

    bool applied = predictor.applyChangePreview(pv.preview_id);
    assert(applied);

    uint64_t committed = predictor.commitPreviews();
    assert(committed == 1);

    std::cout << " PASS\n";
}

void test_stale_rejection() {
    std::cout << "[TEST] stale prediction rejection...";

    NextEditPredictor predictor;

    predictor.markStale(42);
    predictor.rejectPrediction(99);
    predictor.acceptPrediction(7);

    auto stats = predictor.getStats();
    assert(stats.stale_predictions == 1);
    assert(stats.rejected_predictions == 1);
    assert(stats.accepted_predictions == 1);

    std::cout << " PASS\n";
}

void test_latency_target() {
    std::cout << "[TEST] latency target (P95 < 100ms)...";

    NextEditPredictor predictor;

    for (int i = 0; i < 100; ++i) {
        EditEvent e;
        e.file_path = "src/perf.cpp";
        e.symbol_name = "sym" + std::to_string(i);
        e.line = i;
        e.character = 0;
        e.new_text = "edit_" + std::to_string(i);
        e.timestamp = std::chrono::steady_clock::now();
        e.edit_sequence = static_cast<uint32_t>(i);
        predictor.recordEdit(e);
    }

    auto start = std::chrono::steady_clock::now();
    auto results = predictor.predictNextEdits("src/perf.cpp", 50, 0, 10);
    auto end = std::chrono::steady_clock::now();

    double ms = std::chrono::duration<double, std::milli>(end - start).count();
    assert(ms < 100.0);  // P95 target below 100ms

    std::cout << " PASS (" << ms << " ms)\n";
}

int main() {
    std::cout << "========================================\n";
    std::cout << "CP016 Semantic Predictive Editing Tests\n";
    std::cout << "========================================\n\n";

    test_record_and_predict();
    test_cross_file_propagation();
    test_multi_cursor();
    test_signature_migration();
    test_import_correction();
    test_change_preview_transaction();
    test_stale_rejection();
    test_latency_target();

    std::cout << "\n========================================\n";
    std::cout << "All CP016 tests passed\n";
    std::cout << "========================================\n";
    return 0;
}
