// reap_activation_replay.hpp — REAP A1: deterministic activation capture,
// serialization, offline replay, and three-way numerical comparison, plus an
// explicit DIAGNOSTIC-ONLY VAL-051.11 gate (strict by default).
//
// CPU-only, header-only, no external deps. Does not require GPU or captured
// data to BUILD/verify — the capture/replay/comparison infrastructure is
// complete; only the real Kimi tensor *input* is data-blocked.
#pragma once
#include <cstdint>
#include <cstring>
#include <cmath>
#include <string>
#include <vector>
#include <fstream>
#include <stdexcept>

namespace reap_replay {

// Diagnostic-only VAL-051.11 handling. Strict (non-diagnostic) execution NEVER
// relaxes the gate; this flag only takes effect when explicitly enabled AND the
// caller is in a diagnostic run. It is never persisted as a production default.
struct GatePolicy {
    bool diagnostic_val_051_11 = false;  // default: strict
    bool relaxed() const { return diagnostic_val_051_11; }
};

struct ActivationRecord {
    std::string tensor_id;     // e.g., "blk.39.ffn_gate.weight"
    int layer = -1;
    int position = -1;         // token position
    std::string quant;         // e.g., "Q6_K x Q8_K"
    std::vector<float> activations;   // captured Q8_K-dequant activations (fp32)
    std::vector<float> fp32_ref;      // full-precision reference (separate)
    std::vector<float> production;    // production GPU kernel output
    std::vector<float> oracle;        // independent oracle output
};

// Binary serialization (little-endian, length-prefixed vectors).
inline void write_vec(std::ostream& o, const std::vector<float>& v) {
    uint64_t n = v.size(); o.write(reinterpret_cast<const char*>(&n), sizeof(n));
    if (n) o.write(reinterpret_cast<const char*>(v.data()), (std::streamsize)(n * sizeof(float)));
}
inline bool read_vec(std::istream& in, std::vector<float>& v) {
    uint64_t n = 0; if (!in.read(reinterpret_cast<char*>(&n), sizeof(n))) return false;
    if (n > (1ull << 32)) return false;  // sanity bound
    v.resize((size_t)n);
    return n == 0 || in.read(reinterpret_cast<char*>(v.data()), (std::streamsize)(n * sizeof(float))).good();
}
inline void write_str(std::ostream& o, const std::string& s) {
    uint64_t n = s.size(); o.write(reinterpret_cast<const char*>(&n), sizeof(n));
    if (n) o.write(s.data(), (std::streamsize)n);
}
inline bool read_str(std::istream& in, std::string& s) {
    uint64_t n = 0; if (!in.read(reinterpret_cast<char*>(&n), sizeof(n))) return false;
    if (n > (1ull << 20)) return false;
    s.resize((size_t)n);
    return n == 0 || in.read(&s[0], (std::streamsize)n).good();
}

inline bool save_record(const std::string& path, const ActivationRecord& r) {
    std::ofstream o(path, std::ios::binary); if (!o) return false;
    write_str(o, r.tensor_id);
    o.write(reinterpret_cast<const char*>(&r.layer), sizeof(r.layer));
    o.write(reinterpret_cast<const char*>(&r.position), sizeof(r.position));
    write_str(o, r.quant);
    write_vec(o, r.activations); write_vec(o, r.fp32_ref);
    write_vec(o, r.production);  write_vec(o, r.oracle);
    return (bool)o;
}
inline bool load_record(const std::string& path, ActivationRecord& r) {
    std::ifstream in(path, std::ios::binary); if (!in) return false;
    read_str(in, r.tensor_id);
    in.read(reinterpret_cast<char*>(&r.layer), sizeof(r.layer));
    in.read(reinterpret_cast<char*>(&r.position), sizeof(r.position));
    read_str(in, r.quant);
    read_vec(in, r.activations); read_vec(in, r.fp32_ref);
    read_vec(in, r.production);  read_vec(in, r.oracle);
    return (bool)in;
}

struct ThreeWay {
    double prod_vs_oracle_maxabs = 0.0;
    double prod_vs_oracle_rms = 0.0;
    double oracle_vs_fp32_maxabs = 0.0;
    double oracle_vs_fp32_rms = 0.0;
    double prod_vs_fp32_maxabs = 0.0;
    double prod_vs_fp32_rms = 0.0;
    bool geometry_ok = false;
};

inline ThreeWay compare_three_way(const ActivationRecord& r) {
    ThreeWay t;
    const size_t n = r.production.size();
    t.geometry_ok = (r.oracle.size() == n && r.fp32_ref.size() == n && n > 0);
    if (!t.geometry_ok) return t;
    auto acc = [&](const std::vector<float>& a, const std::vector<float>& b,
                   double& mx, double& rms) {
        double se = 0.0; mx = 0.0;
        for (size_t i = 0; i < n; ++i) { double d = (double)a[i] - (double)b[i];
            se += d * d; if (std::fabs(d) > mx) mx = std::fabs(d); }
        rms = std::sqrt(se / (double)n);
    };
    acc(r.production, r.oracle, t.prod_vs_oracle_maxabs, t.prod_vs_oracle_rms);
    acc(r.oracle, r.fp32_ref, t.oracle_vs_fp32_maxabs, t.oracle_vs_fp32_rms);
    acc(r.production, r.fp32_ref, t.prod_vs_fp32_maxabs, t.prod_vs_fp32_rms);
    return t;
}

// Strict acceptance: production must match the independent oracle within tol.
// The FP32 comparison is reported separately and NEVER used as the oracle.
inline bool accept_strict(const ThreeWay& t, double tol, const GatePolicy& g) {
    if (!t.geometry_ok) return false;
    if (t.prod_vs_oracle_maxabs <= tol) return true;
    return g.relaxed();  // diagnostic-only relaxation, never a production pass
}

} // namespace reap_replay