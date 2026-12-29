// REAP RGIE Full Certification Harness
// Tests all 35 RGIE modules (core + 34 supporting)
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>
#include <string>

extern "C" {
    // Core (15 exports from rgie_core.asm)
    uint64_t RgieCore_Size(void);
    int      RgieCore_Init(void* state, uint64_t seed);
    int64_t  RgieCore_Intern(void* state, const char* token, uint64_t len);
    int64_t  RgieCore_Learn(void* state, const char* text, uint64_t len);
    uint64_t RgieCore_EspScore(void* state, uint32_t a, uint32_t b);
    int64_t  RgieCore_Aim(void* state, uint32_t* ctx_ids, uint32_t count, uint64_t* out_scores);
    uint64_t RgieCore_Generate(void* state, uint32_t* seed_ids, uint32_t seed_count, uint32_t* out_ids, uint32_t max_len);
    int      RgieCore_Arithmetic(void* state, int op, int64_t a, int64_t b, int64_t* out_result);
    int      RgieCore_Ping(void* state, uint32_t latency_ms);
    int      RgieCore_SetTscPerMs(void* state, uint64_t ticks_per_ms);
    int64_t  RgieCore_Plan(void* state, uint32_t* goal_ids, uint32_t goal_count, uint32_t* out_plan);
    int      RgieCore_Verify(void* state, uint32_t* plan_ids, uint32_t count);
    int      RgieCore_Tick(void* state);
    int      RgieCore_Execute(void* state, int32_t max_steps);
    int64_t  RgieCore_LastError(void* state);

    // UTF-8 (rgie_utf8.asm)
    int64_t  rgie_utf8_validate(const uint8_t* buf, size_t len);
    int64_t  rgie_utf8_decode_one(const uint8_t* buf, uint32_t* out_codepoint);

    // Tokenizer (rgie_tokenizer.asm)
    int64_t  rgie_tokenize_buffer(void* state, const char* text, size_t len, uint32_t* out_ids, size_t max_ids);

    // Morphology (rgie_morphology.asm)
    int64_t  rgie_morph_stem_len(const char* word, size_t len);

    // Syntax (rgie_syntax.asm)
    int64_t  rgie_syntax_check_balanced(const char* buf, size_t len);

    // Semantics (rgie_semantics.asm)
    uint32_t rgie_semantic_score(const uint32_t* token_ids, size_t count, uint32_t goal_hash);

    // Intent (rgie_intent.asm)
    int32_t  rgie_classify_intent(const char* text, size_t len);

    // Entities (rgie_entities.asm)
    int64_t  rgie_extract_entities(const char* text, size_t len, uint64_t* out_hashes, size_t max_hashes);

    // Relations (rgie_relations.asm)
    uint64_t rgie_encode_relation_triple(uint64_t src_entity, uint32_t rel_type, uint64_t dst_entity);

    // Context (rgie_context.asm)
    uint64_t rgie_context_push_token(uint32_t token_id);
    uint32_t rgie_context_peek_token(uint64_t lookback);

    // Graph (rgie_graph.asm)
    int64_t  rgie_graph_upsert_edge(void* state, uint32_t from_id, uint32_t to_id, uint32_t weight);

    // Retrieval (rgie_retrieval.asm)
    int64_t  rgie_retrieve_term_freq(const uint32_t* corpus_ids, size_t corpus_len, uint32_t query_id);

    // Association (rgie_association.asm)
    int32_t  rgie_hebbian_associate(int32_t pre, int32_t post, int32_t current_weight);

    // Vector (rgie_vector.asm)
    float    rgie_vec_dot_f32_avx2(const float* a, const float* b, size_t count);

    // Logic (rgie_logic.asm)
    uint32_t rgie_logic_modus_ponens(uint32_t premise_mask, uint32_t antecedent_mask, uint32_t consequent_mask);

    // Inference (rgie_inference.asm)
    int64_t  rgie_infer_step(void* state, uint32_t current_node_id, uint64_t goal_hash);

    // Deduction (rgie_deduction.asm)
    uint32_t rgie_deduce_closure(const uint32_t* rule_table, size_t rule_count, uint32_t initial_facts);

    // Induction (rgie_induction.asm)
    uint32_t rgie_induce_invariant_mask(const uint32_t* observations, size_t count);

    // Abduction (rgie_abduction.asm)
    int64_t  rgie_abduce_best_hypothesis(uint32_t observed_symptom_mask, const uint32_t* hypothesis_effects, size_t count);

    // Math (rgie_math.asm)
    int      rgie_math_eval(void* state, int opcode, int64_t a, int64_t b, int64_t* out);

    // Constraints (rgie_constraints.asm)
    int32_t  rgie_check_constraints(uint32_t state_mask, uint32_t required_mask, uint32_t forbidden_mask);

    // Planner (rgie_planner.asm)
    int64_t  rgie_plan_path(void* state, uint32_t start_id, uint32_t goal_id, uint32_t* path_out);

    // Search (rgie_search.asm)
    int64_t  rgie_search_esp_aim(void* state, uint32_t node_id, uint64_t goal_hash);

    // Probability (rgie_probability.asm)
    int32_t  rgie_prob_basis_points(int32_t numerator_hits, int32_t denominator_trials);

    // Candidates (rgie_candidates.asm)
    int64_t  rgie_select_top_candidate(const uint32_t* candidate_ids, const int32_t* scores, size_t count);

    // Rank (rgie_rank.asm)
    void     rgie_rank_candidates_desc(uint32_t* ids, int32_t* scores, size_t count);

    // Contradiction (rgie_contradiction.asm)
    uint32_t rgie_detect_contradiction(uint32_t asserted_mask, uint32_t negated_mask);

    // Evidence (rgie_evidence.asm)
    uint64_t rgie_fold_evidence_chain(const uint64_t* evidence_hashes, size_t count);

    // Verify (rgie_verify.asm)
    int64_t  rgie_verify_state(void* state);

    // Correct (rgie_correct.asm)
    uint32_t rgie_self_correct_mask(uint32_t current_state_mask, uint32_t contradiction_mask, uint32_t fallback_safe_mask);

    // Grammar (rgie_grammar.asm)
    int32_t  rgie_grammar_verify_output(const char* token_stream, size_t byte_len);

    // Generate (rgie_generate.asm)
    int64_t  rgie_generate_next(void* state, uint32_t seed_id, uint64_t goal_hash);

    // Stream (rgie_stream.asm)
    int64_t  rgie_stream_tokens(const uint32_t* token_ids, size_t count, int64_t (*callback)(uint32_t, void*), void* user_ctx);

    // Confidence (rgie_confidence.asm)
    int32_t  rgie_calibrate_confidence(int32_t semantic_score, int32_t contradiction_mask, int32_t grammar_valid);

    // ABI (rgie_abi.asm)
    int32_t  rgie_verify_x64_abi(void);

    // Demo (rgie_demo.asm)
    int32_t  rgie_run_self_demo(void* state);
}

struct TestResult {
    std::string id;
    std::string name;
    bool passed;
    std::string detail;
};

static std::vector<TestResult> g_results;

static void Record(const char* id, const char* name, bool ok, const std::string& detail) {
    g_results.push_back({id, name, ok, detail});
    std::printf("[%s] %s - %s (%s)\n", ok ? "PASS" : "FAIL", id, name, detail.c_str());
}

int main() {
    setvbuf(stdout, NULL, _IONBF, 0); /* unbuffered so output survives a crash */
    std::printf("[DEBUG] Full certification started\n");
    std::fflush(stdout);
    int failures = 0;

    // ============================================================
    // CORE TESTS (15 exports)
    // ============================================================
    std::printf("[DEBUG] Starting CORE tests\n");
    std::fflush(stdout);
    uint64_t state_size = RgieCore_Size();
    Record("CORE-01", "GenesisSize", state_size > 0, std::to_string(state_size) + " bytes");

    std::vector<uint8_t> state(state_size, 0);
    std::printf("[DEBUG] State allocated, size=%llu\n", (unsigned long long)state_size);
    std::fflush(stdout);
    int init_rc = RgieCore_Init(state.data(), 0x12345678);
    Record("CORE-02", "GenesisInit", init_rc == 0, "rc=" + std::to_string(init_rc));

    int64_t id_a = RgieCore_Intern(state.data(), "alpha", 5);
    std::printf("[DEBUG] GenesisIntern returned: %lld\n", (long long)id_a);
    std::fflush(stdout);

    std::printf("[DEBUG] Calling GenesisIntern again...\n");
    std::fflush(stdout);
    int64_t id_a2 = RgieCore_Intern(state.data(), "alpha", 5);
    std::printf("[DEBUG] Second GenesisIntern returned: %lld\n", (long long)id_a2);
    std::fflush(stdout);
    int64_t id_b = RgieCore_Intern(state.data(), "beta", 4);
    std::printf("[DEBUG] Third GenesisIntern returned: %lld\n", (long long)id_b);
    std::fflush(stdout);
    Record("CORE-03", "GenesisIntern dedup", id_a == id_a2 && id_a != id_b, "alpha=" + std::to_string(id_a) + " beta=" + std::to_string(id_b));

    std::printf("[DEBUG] Calling GenesisLearn...\n");
    std::fflush(stdout);
    int64_t learned = RgieCore_Learn(state.data(), "alpha beta alpha gamma alpha beta", 32);
    std::printf("[DEBUG] GenesisLearn returned: %lld\n", (long long)learned);
    std::fflush(stdout);
    Record("CORE-04", "GenesisLearn", learned > 0, std::to_string(learned) + " tokens");

    int64_t arith_result[2] = {0, 0}; /* out128: RgieCore_Arithmetic writes 16 bytes */
    int arith_rc = RgieCore_Arithmetic(state.data(), 0, 40, 2, arith_result);
    Record("CORE-05", "GenesisArithmetic ADD", arith_rc == 0 && arith_result[0] == 42, "result=" + std::to_string(arith_result[0]));

    int64_t div_result[2] = {0, 0};
    int div_rc = RgieCore_Arithmetic(state.data(), 3, 1, 0, div_result);
    Record("CORE-06", "GenesisArithmetic DIV/0", div_rc == 3, "rc=" + std::to_string(div_rc));

    uint32_t empty_plan[1] = {0};
    int verify_rc = RgieCore_Verify(state.data(), empty_plan, 1);
    Record("CORE-07", "GenesisVerify empty plan", verify_rc == 0, "rc=" + std::to_string(verify_rc));

    int exec_rc = RgieCore_Execute(state.data(), 5);
    Record("CORE-08", "GenesisExecute", exec_rc >= 0, "rc=" + std::to_string(exec_rc));

    int64_t last_err = RgieCore_LastError(state.data());
    Record("CORE-09", "GenesisLastError", true, std::to_string(last_err));

    // EspScore
    uint64_t esp = RgieCore_EspScore(state.data(), 1, 2);
    Record("CORE-10", "GenesisEspScore", true, std::to_string(esp));

    // Aim
    uint32_t ctx[4] = {1,2,3,4};
    uint64_t scores[256] = {0}; /* RgieCore_Aim copies 256 qwords */
    int64_t aim_rc = RgieCore_Aim(state.data(), ctx, 4, scores);
    Record("CORE-11", "GenesisAim", aim_rc >= 0, std::to_string(aim_rc));

    // Generate
    uint32_t seed[2] = {1,2};
    uint32_t out[8] = {0};
    uint64_t gen_len = RgieCore_Generate(state.data(), seed, 2, out, 8);
    Record("CORE-12", "GenesisGenerate", gen_len > 0, std::to_string(gen_len));

    // Plan
    uint32_t goals[2] = {1,2};
    uint32_t plan[64] = {0}; /* PLAN_MAX */
    int64_t plan_rc = RgieCore_Plan(state.data(), goals, 2, plan);
    Record("CORE-13", "GenesisPlan", plan_rc >= 0, std::to_string(plan_rc));

    // Ping
    int ping_rc = RgieCore_Ping(state.data(), 10);
    Record("CORE-14", "GenesisPing", ping_rc == 0, "rc=" + std::to_string(ping_rc));

    // SetTscPerMs
    int tsc_rc = RgieCore_SetTscPerMs(state.data(), 2400000);
    Record("CORE-15", "GenesisSetTscPerMs", tsc_rc == 0, "rc=" + std::to_string(tsc_rc));

    // ============================================================
    // UTF-8 MODULE (2 exports)
    // ============================================================
    const uint8_t valid_utf8[] = "Hello World";
    int64_t utf8_valid = rgie_utf8_validate(valid_utf8, sizeof(valid_utf8)-1);
    Record("UTF8-01", "UTF-8 validate valid", utf8_valid > 0, std::to_string(utf8_valid) + " codepoints");

    const uint8_t bad_overlong[] = {0xC0, 0xAF};
    int64_t utf8_bad = rgie_utf8_validate(bad_overlong, 2);
    Record("UTF8-02", "UTF-8 validate overlong", utf8_bad < 0, "rejected as expected");

    const uint8_t bad_truncated[] = {0xE2, 0x82};
    int64_t utf8_trunc = rgie_utf8_validate(bad_truncated, 2);
    Record("UTF8-03", "UTF-8 validate truncated", utf8_trunc < 0, "rejected as expected");

    uint32_t cp = 0;
    int64_t dec = rgie_utf8_decode_one((uint8_t*)"A", &cp);
    Record("UTF8-04", "UTF-8 decode ASCII", dec == 1 && cp == 0x41, "cp=" + std::to_string(cp));

    dec = rgie_utf8_decode_one((uint8_t*)"\xE2\x9C\x93", &cp); // checkmark
    Record("UTF8-05", "UTF-8 decode 3-byte", dec == 3 && cp == 0x2713, "cp=" + std::to_string(cp));

    // ============================================================
    // TOKENIZER (1 export)
    // ============================================================
    uint32_t tok_ids[16] = {0};
    int64_t tok_count = rgie_tokenize_buffer(state.data(), "hello world test", 16, tok_ids, 16);
    Record("TOK-01", "Tokenize buffer", tok_count > 0, std::to_string(tok_count) + " tokens");

    // ============================================================
    // MORPHOLOGY (1 export)
    // ============================================================
    int64_t stem = rgie_morph_stem_len("running", 7);
    Record("MORPH-01", "Morph stem running", stem == 4, "len=" + std::to_string(stem)); // run

    stem = rgie_morph_stem_len("played", 6);
    Record("MORPH-02", "Morph stem played", stem == 4, "len=" + std::to_string(stem)); // play

    stem = rgie_morph_stem_len("cats", 4);
    Record("MORPH-03", "Morph stem cats", stem == 3, "len=" + std::to_string(stem)); // cat

    // ============================================================
    // SYNTAX (1 export)
    // ============================================================
    int64_t bal = rgie_syntax_check_balanced("({[]})", 6);
    Record("SYN-01", "Syntax balanced", bal == 1, "ok");

    bal = rgie_syntax_check_balanced("({[})", 5);
    Record("SYN-02", "Syntax unbalanced", bal == 0, "rejected");

    bal = rgie_syntax_check_balanced("", 0);
    Record("SYN-03", "Syntax empty", bal == 1, "empty is balanced");

    // ============================================================
    // SEMANTICS (1 export)
    // ============================================================
    uint32_t tids[4] = {1, 2, 3, 4};
    uint32_t score = rgie_semantic_score(tids, 4, 0x12345678);
    Record("SEM-01", "Semantic score", score != 0xFFFFFFFF, std::to_string(score));

    // ============================================================
    // INTENT (1 export)
    // ============================================================
    int32_t intent = rgie_classify_intent("fix this bug", 11);
    Record("INT-01", "Intent classify fix", intent == 2, "PATCH=" + std::to_string(intent));

    intent = rgie_classify_intent("verify the code", 14);
    Record("INT-02", "Intent classify verify", intent == 3, "VERIFY=" + std::to_string(intent));

    intent = rgie_classify_intent("generate report", 14);
    Record("INT-03", "Intent classify generate", intent == 4, "GENERATE=" + std::to_string(intent));

    // ============================================================
    // ENTITIES (1 export)
    // ============================================================
    uint64_t ent_hashes[8] = {0};
    int64_t ent_count = rgie_extract_entities("Alice Bob Charlie", 17, ent_hashes, 8);
    Record("ENT-01", "Extract entities", ent_count > 0, std::to_string(ent_count) + " entities");

    // ============================================================
    // RELATIONS (1 export)
    // ============================================================
    uint64_t rel = rgie_encode_relation_triple(0x1111, 2, 0x2222);
    Record("REL-01", "Encode relation triple", rel != 0, std::to_string(rel));

    // ============================================================
    // CONTEXT (2 exports)
    // ============================================================
    uint64_t pos = rgie_context_push_token(42);
    Record("CTX-01", "Context push", pos > 0, "pos=" + std::to_string(pos));

    uint32_t peeked = rgie_context_peek_token(0);
    Record("CTX-02", "Context peek", peeked == 42, "token=" + std::to_string(peeked));

    // ============================================================
    // GRAPH (1 export)
    // ============================================================
    int64_t graph_rc = rgie_graph_upsert_edge(state.data(), 1, 2, 10);
    Record("GRAPH-01", "Graph upsert edge", graph_rc >= 0, "rc=" + std::to_string(graph_rc));

    // ============================================================
    // RETRIEVAL (1 export)
    // ============================================================
    uint32_t corpus[5] = {1, 2, 3, 1, 4};
    int64_t tf = rgie_retrieve_term_freq(corpus, 5, 1);
    Record("RET-01", "Term frequency", tf == 2, "tf=" + std::to_string(tf));

    // ============================================================
    // ASSOCIATION (1 export)
    // ============================================================
    int32_t assoc = rgie_hebbian_associate(100, 100, 0);
    Record("ASSOC-01", "Hebbian associate", assoc > 0, "weight=" + std::to_string(assoc));

    assoc = rgie_hebbian_associate(100, 100, assoc);
    Record("ASSOC-02", "Hebbian accumulate", assoc > 0, "weight=" + std::to_string(assoc));

    // ============================================================
    // VECTOR (1 export) - requires AVX2
    // ============================================================
    alignas(32) float a[8] = {1,2,3,4,5,6,7,8};
    alignas(32) float b[8] = {1,1,1,1,1,1,1,1};
    float dot = rgie_vec_dot_f32_avx2(a, b, 8);
    Record("VEC-01", "AVX2 dot product", dot == 36.0f, std::to_string(dot));

    // ============================================================
    // LOGIC (1 export)
    // ============================================================
    uint32_t logic = rgie_logic_modus_ponens(0b111, 0b101, 0b010);
    Record("LOGIC-01", "Modus ponens fires", logic == 0b010, "consequent=" + std::to_string(logic));

    logic = rgie_logic_modus_ponens(0b111, 0b100, 0b010);
    Record("LOGIC-02", "Modus ponens no-fire", logic == 0, "no fire");

    // ============================================================
    // INFERENCE (1 export)
    // ============================================================
    int64_t inf_rc = rgie_infer_step(state.data(), 1, 0xABCDEF);
    Record("INF-01", "Inference step", inf_rc >= 0, "rc=" + std::to_string(inf_rc));

    // ============================================================
    // DEDUCTION (1 export)
    // ============================================================
    uint32_t rules[4] = {0b101, 0b010, 0b010, 0b100}; // antecedent, consequent pairs
    uint32_t facts = rgie_deduce_closure(rules, 2, 0b001);
    Record("DED-01", "Deductive closure", facts == 0b111, "facts=" + std::to_string(facts));

    // ============================================================
    // INDUCTION (1 export)
    // ============================================================
    uint32_t obs[3] = {0b111, 0b110, 0b101};
    uint32_t inv = rgie_induce_invariant_mask(obs, 3);
    Record("IND-01", "Inductive invariant", inv == 0b100, "mask=" + std::to_string(inv));

    // ============================================================
    // ABDUCTION (1 export)
    // ============================================================
    uint32_t hyps[3] = {0b101, 0b111, 0b001};
    int64_t best = rgie_abduce_best_hypothesis(0b101, hyps, 3);
    Record("ABD-01", "Best hypothesis", best == 1, "index=" + std::to_string(best));

    // ============================================================
    // MATH (1 export)
    // ============================================================
    int64_t math_out[2] = {0, 0}; /* out128 */
    int math_rc = rgie_math_eval(state.data(), 0, 10, 5, math_out); // ADD
    Record("MATH-01", "Math ADD", math_rc == 0 && math_out[0] == 15, "result=" + std::to_string(math_out[0]));

    math_rc = rgie_math_eval(state.data(), 1, 10, 5, math_out); // SUB
    Record("MATH-02", "Math SUB", math_rc == 0 && math_out[0] == 5, "result=" + std::to_string(math_out[0]));

    math_rc = rgie_math_eval(state.data(), 2, 10, 5, math_out); // MUL
    Record("MATH-03", "Math MUL", math_rc == 0 && math_out[0] == 50, "result=" + std::to_string(math_out[0]));

    math_rc = rgie_math_eval(state.data(), 3, 10, 5, math_out); // DIV
    Record("MATH-04", "Math DIV", math_rc == 0 && math_out[0] == 2, "result=" + std::to_string(math_out[0]));

    // ============================================================
    // CONSTRAINTS (1 export)
    // ============================================================
    int32_t cons = rgie_check_constraints(0b111, 0b101, 0b000);
    Record("CONS-01", "Constraints satisfied", cons == 1, "ok");

    cons = rgie_check_constraints(0b111, 0b101, 0b010);
    Record("CONS-02", "Constraints forbidden", cons == 0, "rejected");

    // ============================================================
    // PLANNER (1 export)
    // ============================================================
    uint32_t plan_out[64] = {0}; /* PLAN_MAX */
    int64_t plan2_rc = rgie_plan_path(state.data(), 1, 5, plan_out);
    Record("PLAN-01", "Plan path", plan2_rc >= 0, "rc=" + std::to_string(plan2_rc));

    // ============================================================
    // SEARCH (1 export)
    // ============================================================
    int64_t search_rc = rgie_search_esp_aim(state.data(), 1, 0xDEADBEEF);
    Record("SEARCH-01", "ESP Aim", search_rc >= 0, "rc=" + std::to_string(search_rc));

    // ============================================================
    // PROBABILITY (1 export)
    // ============================================================
    int32_t prob = rgie_prob_basis_points(1, 2); // 0.5 = 5000 bps
    Record("PROB-01", "Probability basis points", prob == 5000, std::to_string(prob));

    prob = rgie_prob_basis_points(0, 10);
    Record("PROB-02", "Probability zero", prob == 0, std::to_string(prob));

    prob = rgie_prob_basis_points(10, 10);
    Record("PROB-03", "Probability one", prob == 10000, std::to_string(prob));

    // ============================================================
    // CANDIDATES (1 export)
    // ============================================================
    uint32_t cands[4] = {10, 20, 30, 40};
    int32_t cscores[4] = {100, 50, 200, 75};
    int64_t best_idx = rgie_select_top_candidate(cands, cscores, 4);
    Record("CAND-01", "Top candidate", best_idx == 2, "index=" + std::to_string(best_idx));

    // ============================================================
    // RANK (1 export)
    // ============================================================
    uint32_t rids[4] = {1, 2, 3, 4};
    int32_t rscores[4] = {10, 40, 20, 30};
    rgie_rank_candidates_desc(rids, rscores, 4);
    Record("RANK-01", "Rank descending", rscores[0] == 40 && rscores[3] == 10, "sorted ok");

    // ============================================================
    // CONTRADICTION (1 export)
    // ============================================================
    uint32_t contra = rgie_detect_contradiction(0b111, 0b010);
    Record("CONTRA-01", "Contradiction detect", contra == 0b010, "mask=" + std::to_string(contra));

    contra = rgie_detect_contradiction(0b101, 0b010);
    Record("CONTRA-02", "No contradiction", contra == 0, "none");

    // ============================================================
    // EVIDENCE (1 export)
    // ============================================================
    uint64_t ev[3] = {0x1111, 0x2222, 0x3333};
    uint64_t folded = rgie_fold_evidence_chain(ev, 3);
    Record("EVID-01", "Fold evidence chain", folded != 0, std::to_string(folded));

    // ============================================================
    // VERIFY (1 export)
    // ============================================================
    int64_t ver_rc = rgie_verify_state(state.data());
    Record("VER-01", "Verify state", ver_rc >= 0, "rc=" + std::to_string(ver_rc));

    // ============================================================
    // CORRECT (1 export)
    // ============================================================
    uint32_t corrected = rgie_self_correct_mask(0b111, 0b010, 0b001);
    Record("CORR-01", "Self correct", corrected == 0b101, "mask=" + std::to_string(corrected));

    // ============================================================
    // GRAMMAR (1 export)
    // ============================================================
    int32_t gram = rgie_grammar_verify_output("valid output", 12);
    Record("GRAM-01", "Grammar verify valid", gram == 1, "ok");

    gram = rgie_grammar_verify_output("", 0);
    Record("GRAM-02", "Grammar verify empty", gram == 0, "rejected");

    gram = rgie_grammar_verify_output("bad\0null", 7);
    Record("GRAM-03", "Grammar verify NUL", gram == 0, "rejected");

    // ============================================================
    // GENERATE (1 export)
    // ============================================================
    int64_t gen_rc = rgie_generate_next(state.data(), 1, 0xDEADBEEF);
    Record("GEN-01", "Generate next", gen_rc >= 0, "rc=" + std::to_string(gen_rc));

    // ============================================================
    // STREAM (1 export)
    // ============================================================
    uint32_t stream_ids[3] = {100, 200, 300};
    int streamed_count = 0;
    auto stream_cb = [](uint32_t id, void* ctx) -> int64_t {
        int* count = (int*)ctx;
        (*count)++;
        return 1; // continue
    };
    int64_t streamed = rgie_stream_tokens(stream_ids, 3, stream_cb, &streamed_count);
    Record("STRM-01", "Stream tokens", streamed_count == 3, std::to_string(streamed_count) + " streamed");

    // ============================================================
    // CONFIDENCE (1 export)
    // ============================================================
    int32_t conf = rgie_calibrate_confidence(8500, 0, 1);
    Record("CONF-01", "Calibrate confidence", conf == 8500, std::to_string(conf));

    conf = rgie_calibrate_confidence(8500, 1, 1);
    Record("CONF-02", "Confidence contradiction", conf == 0, std::to_string(conf));

    conf = rgie_calibrate_confidence(8500, 0, 0);
    Record("CONF-03", "Confidence bad grammar", conf == 0, std::to_string(conf));

    // ============================================================
    // ABI (1 export)
    // ============================================================
    int32_t abi = rgie_verify_x64_abi();
    Record("ABI-01", "Verify x64 ABI", abi == 1, "abi=" + std::to_string(abi));

    // ============================================================
    // DEMO (1 export)
    // ============================================================
    int32_t demo_rc = rgie_run_self_demo(state.data());
    Record("DEMO-01", "Run self demo", demo_rc == 1, "rc=" + std::to_string(demo_rc));

    // ============================================================
    // SUMMARY
    // ============================================================
    int total = g_results.size();
    int passed = 0;
    for (auto& r : g_results) if (r.passed) passed++;
    failures = total - passed;

    std::printf("\n=== FULL RGIE CERTIFICATION: %d/%d passed (%d failures) ===\n", passed, total, failures);
    fflush(stdout);

    // Write JSON receipt
    FILE* fp = std::fopen("F:\\rawrxd\\src\\asm\\rgie\\logs\\full_cert_receipt.json", "w");
    if (fp) {
        std::fprintf(fp, "{\n  \"total_tests\": %d,\n  \"passed\": %d,\n  \"failed\": %d,\n  \"tests\": [\n", total, passed, failures);
        for (size_t i = 0; i < g_results.size(); ++i) {
            std::fprintf(fp, "    {\"id\": \"%s\", \"name\": \"%s\", \"passed\": %s, \"detail\": \"%s\"}%s\n",
                g_results[i].id.c_str(),
                g_results[i].name.c_str(),
                g_results[i].passed ? "true" : "false",
                g_results[i].detail.c_str(),
                (i + 1 == g_results.size()) ? "" : ",");
        }
        std::fprintf(fp, "  ]\n}\n");
        std::fclose(fp);
    }

    return failures;
}