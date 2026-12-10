// ============================================================================
// tokenizer_decode_harness.cpp  --  M41/M42 tokenizer validation
// ----------------------------------------------------------------------------
// Decodes token IDs through the REAL Deep2::BPETokenizer (src/deep2/Tokenizer.hpp)
// loaded with the REAL vocabulary/merges/special-tokens from a real GGUF.
//
//   M41  Decode generated token IDs through BPETokenizer::Decode
//   M42  Verify readable text and correct handling of special tokens
// ============================================================================
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <algorithm>

#include "gguf_min.hpp"
#include "Tokenizer.hpp"

static std::string trim(const std::string& s) {
    size_t a = 0, b = s.size();
    while (a < b && (unsigned char)s[a] <= ' ') ++a;
    while (b > a && (unsigned char)s[b-1] <= ' ') --b;
    return s.substr(a, b - a);
}

int main(int argc, char** argv) {
    std::string model = "F:\\rawrxd\\models\\tinyllama.gguf";
    if (argc > 1) model = argv[1];

    std::printf("==================================================================\n");
    std::printf(" M41/M42  Tokenizer decode validation (real Deep2::BPETokenizer)\n");
    std::printf(" model : %s\n", model.c_str());
    std::printf("==================================================================\n");

    cpuprof::GgufFile gg;
    if (!gg.open(model) || !gg.parse()) { std::printf("FATAL: cannot open/parse GGUF\n"); return 2; }
    if (gg.tok_tokens.empty()) { std::printf("FATAL: no tokenizer.ggml.tokens in model\n"); return 2; }
    std::printf(" GGUF vocab=%zu  merges=%zu  model=%s  bos=%d eos=%d unk=%d\n",
                gg.tok_tokens.size(), gg.tok_merges.size(), gg.tok_model.c_str(),
                gg.bos_id, gg.eos_id, gg.unk_id);

    Deep2::BPETokenizer tok;
    if (!tok.LoadVocab(gg.tok_tokens)) { std::printf("FATAL: LoadVocab failed\n"); return 2; }
    if (!gg.tok_scores.empty() && gg.tok_scores.size() == gg.tok_tokens.size()) tok.LoadScores(gg.tok_scores);
    if (!gg.tok_merges.empty()) tok.LoadMergesAsScores(gg.tok_merges);
    if (!gg.tok_model.empty()) tok.SetTokenizerModel(gg.tok_model);
    else tok.InferTokenizerFamily();
    Deep2::SpecialTokens sp;
    sp.bosId = gg.bos_id; sp.eosId = gg.eos_id; sp.unkId = gg.unk_id; sp.padId = -1; sp.maskId = -1;
    tok.SetSpecialTokens(sp);

    std::printf(" BPETokenizer vocab size = %zu\n", tok.VocabSize());

    // ---- M42: round-trip on a readable prompt ----
    const char* prompts[] = {
        "Hello, world! This is a tokenizer round-trip test.",
        "The quick brown fox jumps over the lazy dog.",
        "def add(a, b):\n    return a + b\n"
    };
    int roundtrip_pass = 0, roundtrip_total = 0;
    for (const char* p : prompts) {
        std::vector<int> ids = tok.Encode(p);
        std::string decoded = tok.Decode(ids);
        bool ok = (trim(decoded) == trim(p));
        roundtrip_total++; if (ok) roundtrip_pass++;
        std::printf("\n prompt : \"%s\"\n", p);
        std::printf("  tokens(%zu):", ids.size());
        for (size_t i = 0; i < ids.size() && i < 24; ++i) std::printf(" %d", ids[i]);
        if (ids.size() > 24) std::printf(" ...");
        std::printf("\n  decoded: \"%s\"\n", decoded.c_str());
        std::printf("  M42 round-trip = %s\n", ok ? "PASS" : "FAIL");
    }

    // ---- M41: decode a specific token-ID sequence ----
    std::printf("\n[M41] Decode explicit token IDs\n");
    {
        // take the token IDs of the first prompt and decode in chunks
        std::vector<int> ids = tok.Encode("Hello, world!");
        std::printf("  ids(%zu):", ids.size());
        for (int id : ids) std::printf(" %d", id);
        std::printf("\n");
        std::string full = tok.Decode(ids);
        std::printf("  decode(all)      = \"%s\"\n", full.c_str());
        // per-token decode
        std::printf("  decode(per-token):");
        for (int id : ids) { std::string t = tok.Decode(id); std::printf(" [%s]", t.c_str()); }
        std::printf("\n");
        // single-token decode API
        if (!ids.empty()) std::printf("  decode(single id=%d) = \"%s\"\n", ids[0], tok.Decode(ids[0]).c_str());
    }

    // ---- M42: special tokens ----
    std::printf("\n[M42] Special-token handling\n");
    {
        struct { const char* name; int id; } specials[] = {
            {"bos", tok.GetSpecialTokens().bosId}, {"eos", tok.GetSpecialTokens().eosId},
            {"unk", tok.GetSpecialTokens().unkId}
        };
        for (auto& s : specials) {
            std::string piece = tok.Decode(s.id);
            // show raw piece with non-printables escaped
            std::string esc;
            for (unsigned char c : piece) { if (c >= 32 && c < 127) esc += (char)c; else { char b[8]; std::snprintf(b,sizeof(b),"\\x%02X",c); esc += b; } }
            std::printf("  %-4s id=%d  decode -> \"%s\"  (len=%zu)\n", s.name, s.id, esc.c_str(), piece.size());
        }
        // decode a sequence that includes bos/eos around text
        std::vector<int> with_special;
        with_special.push_back(tok.GetSpecialTokens().bosId);
        std::vector<int> body = tok.Encode("Hello");
        with_special.insert(with_special.end(), body.begin(), body.end());
        with_special.push_back(tok.GetSpecialTokens().eosId);
        std::string dec = tok.Decode(with_special);
        std::printf("  decode([bos, \"Hello\" ids, eos]) -> \"%s\"\n", dec.c_str());
    }

    // ---- determinism: encode twice identical ----
    {
        std::vector<int> a = tok.Encode("Deterministic tokenizer test 12345.");
        std::vector<int> b = tok.Encode("Deterministic tokenizer test 12345.");
        std::printf("\n[M41] encode determinism = %s (n=%zu)\n", (a==b)?"PASS":"FAIL", a.size());
    }

    std::printf("\nSUMMARY M42 round-trip: %d/%d PASS\n", roundtrip_pass, roundtrip_total);
    gg.close();
    std::printf("DONE tokenizer_decode_harness\n");
    return 0;
}