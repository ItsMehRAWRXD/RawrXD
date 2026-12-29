// ============================================================================
// deep2_parity_trace.cpp -- RAWRXD_DEEP2_PROBE_PARITY
// ============================================================================
// Dumps every runtime-graph operator's output for a fixed teacher-forced token
// sequence (default: 1 185, i.e. positions 0 and 1), so each checkpoint can be
// compared against the llama.cpp reference probe dumps (probe_stepNN_*_lNN.bin).
//
// The run is CPU-pinned: the CPU path is the certification target, and the GPU
// path is afterwards required to reproduce it without fallback.
//
// Writes into <outdir>:
//   d2_logits_pos<N>.bin              full logits (raw f32) per position
//   d2_pos<N>_blk<B>_<name>.bin       every op output (raw f32) per position
//   d2_trace_pos<N>.txt               op order, sizes, first values
//
// Usage: deep2_parity_trace.exe --model <gguf> [--tokens "1 185"] [--outdir D]
// ============================================================================
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <filesystem>

#include "runtime_graph_executor.hpp"
#include "universal_gguf.hpp"
#include "deep2/vulkan_compute.h"   // V01-D: complete ::Deep2::VulkanCompute::DeviceBuf

using namespace RawrXD::Deep2;

namespace
{

std::string Sanitize(const std::string& s)
{
    std::string out;
    for (char c : s)
    {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' ||
            c == '.')
            out.push_back(c);
        else
            out.push_back('_');
    }
    return out;
}

bool WriteFloats(const std::string& path, const std::vector<float>& v)
{
    FILE* f = std::fopen(path.c_str(), "wb");
    if (!f)
    {
        std::fprintf(stderr, "WARN: dump open failed %s: %s\n", path.c_str(), std::strerror(errno));
        return false;
    }
    const size_t n = std::fwrite(v.data(), sizeof(float), v.size(), f);
    const bool closed = std::fclose(f) == 0;
    if (n != v.size() || !closed)
    {
        std::fprintf(stderr, "WARN: dump write incomplete %s (wrote %zu/%zu)\n", path.c_str(), n, v.size());
        return false;
    }
    return true;
}

}  // namespace

int main(int argc, char* argv[])
{
    setvbuf(stdout, nullptr, _IONBF, 0);
    setvbuf(stderr, nullptr, _IONBF, 0);

    std::string model, outdir = "parity_out", tokensArg = "1 185", gate4;
    bool gpu_native = false;
    bool v01_test = false;
    bool v02_test = false;
    bool v03_test = false;
    bool v04_test = false;
    int generate = 0;
    for (int i = 1; i < argc; ++i)
    {
        std::string a = argv[i];
        if (a == "--model" && i + 1 < argc)
            model = argv[++i];
        else if (a == "--outdir" && i + 1 < argc)
            outdir = argv[++i];
        else if (a == "--tokens" && i + 1 < argc)
            tokensArg = argv[++i];
        else if (a == "--generate" && i + 1 < argc)
            generate = std::atoi(argv[++i]);
        else if (a == "--gate4" && i + 1 < argc)
            gate4 = argv[++i];
        else if (a == "--gpu")
            gpu_native = true;
        else if (a == "--v01-test")
            v01_test = true;
        else if (a == "--v02-test")
            v02_test = true;
        else if (a == "--v03-test")
            v03_test = true;
        else if (a == "--v04-test")
            v04_test = true;
        else
        {
            std::printf("unknown arg %s\n", a.c_str());
            return 1;
        }
    }
    if (model.empty())
    {
        std::printf("usage: deep2_parity_trace.exe --model <gguf> [--tokens \"1 185\"] [--outdir D] [--gate4 cpu|gpu] "
                    "[--gpu] [--generate N]\n");
        return 1;
    }

    // RAWRXD_GATE4_DUMP_001: create the dump directory up front. The default
    // outdir "parity_out" usually does not exist in a fresh tree, so the first
    // fopen failed with a WARN and the full-logit parity inputs were never
    // written - a fresh clone could therefore not reproduce the Gate 4/5
    // comparison at all. A dump failure is now a hard error (exit 1) instead
    // of a warning the run carries past.
    std::error_code mkdir_ec;
    std::filesystem::create_directories(outdir, mkdir_ec);
    if (!std::filesystem::is_directory(outdir))
    {
        std::printf("OUTDIR_FAIL: %s (%s)\n", outdir.c_str(), mkdir_ec.message().c_str());
        return 1;
    }

    std::vector<uint32_t> tokens;
    {
        const char* p = tokensArg.c_str();
        char* end = nullptr;
        for (long v = std::strtol(p, &end, 10); end != p; v = std::strtol(p, &end, 10))
        {
            if (v < 0)
                break;
            tokens.push_back((uint32_t)v);
            p = end;
            while (*p == ' ' || *p == ',')
                ++p;
            if (!*p)
                break;
        }
    }
    if (tokens.empty())
    {
        std::printf("no tokens parsed from \"%s\"\n", tokensArg.c_str());
        return 1;
    }
    std::printf("tokens: %zu:", tokens.size());
    for (uint32_t t : tokens)
        std::printf(" %u", t);
    std::printf("\n");

    std::printf("ingesting %s ...\n", model.c_str());
    const Universal::IngestReport& rep = Universal::Ingest(model, false);
    if (!rep.ok)
    {
        std::printf("INGEST_FAIL: %s\n", rep.error.c_str());
        return 1;
    }
    std::printf("arch=%s blocks=%llu embd=%llu heads=%llu kv=%llu lora=%llu kl=%llu vl=%llu "
                "experts=%llu used=%llu shared=%llu dense_lead=%llu rope_dim=%llu eps=%g\n",
                rep.spec.architecture.c_str(), (unsigned long long)rep.spec.block_count,
                (unsigned long long)rep.spec.embd, (unsigned long long)rep.spec.heads,
                (unsigned long long)rep.spec.heads_kv, (unsigned long long)rep.spec.kv_lora_rank,
                (unsigned long long)rep.spec.key_length, (unsigned long long)rep.spec.value_length,
                (unsigned long long)rep.spec.expert_count, (unsigned long long)rep.spec.expert_used,
                (unsigned long long)rep.spec.expert_shared, (unsigned long long)rep.spec.leading_dense,
                (unsigned long long)rep.spec.rope_dim, rep.spec.rms_eps);

    RuntimeGraph::Executor ex;
    ex.SetForceCpu(!gpu_native);  // CPU-pinned unless --gpu asks for GPU-native dispatch
    if (!ex.Bind(rep))
    {
        std::printf("BIND_FAIL: %s\n", ex.Stats().error.c_str());
        return 1;
    }
    std::printf("bound ops=%zu\n", ex.Stats().ops_total);

    if (v01_test)
    {
        auto& vc = ::Deep2::GetDeep2VulkanCompute();
        const size_t stateElems = 524288, convElems = 18432;  // Nemotron geometry
        int fails = 0;
        // T02: non-fused alloc/free (public backend API)
        {
            auto a = vc.AllocDeviceBuffer(stateElems * sizeof(float));
            auto b = vc.AllocDeviceBuffer(convElems * sizeof(float));
            if (!a || !b) { std::printf("T02_ALLOC_FAIL\n"); ++fails; }
            else { vc.FreeDeviceBuffer(a); vc.FreeDeviceBuffer(b); }
        }
        // T09: 100 alloc/release cycles
        for (int it = 0; it < 100; ++it) {
            auto t = vc.AllocDeviceBuffer(stateElems * sizeof(float));
            if (!t) { std::printf("T09_ALLOC_FAIL it=%d\n", it); ++fails; break; }
            vc.FreeDeviceBuffer(t);
        }
        std::printf("V01_TEST: fails=%d (T02/T09) stateElems=%zu convElems=%zu bytes/layer=%zu\n",
                    fails, stateElems, convElems, (stateElems + convElems) * sizeof(float));
        return fails == 0 ? 0 : 2;
    }

    if (v02_test)
    {
        auto& vc = ::Deep2::GetDeep2VulkanCompute();
        const uint32_t D = 4096, G = 8;
        const uint32_t W = D / G;   // 512
        const float scales[G] = {0.125f, 0.25f, 0.5f, 1.0f, 2.0f, 4.0f, 8.0f, 16.0f};
        std::vector<float> x(D), z(D), w(D), ref(D), out(D, 0.0f);
        for (uint32_t g = 0; g < G; ++g)
            for (uint32_t j = 0; j < W; ++j) {
                const uint32_t i = g * W + j;
                x[i] = scales[g] * ((j % 2) ? -1.0f : 1.0f) * (1.0f + 0.01f * (float)j);
                z[i] = ((j % 3) - 1) * 0.5f;   // mixed sign gate
                w[i] = 0.5f + 0.1f * (float)(i % 7);
            }
        // CPU reference (group-local, gate-before-norm).
        for (uint32_t g = 0; g < G; ++g) {
            const uint32_t base = g * W;
            double ss = 0.0;
            for (uint32_t j = 0; j < W; ++j) {
                const uint32_t i = base + j;
                const float u = x[i] * (z[i] / (1.0f + std::exp(-z[i])));
                ss += (double)u * u;
            }
            const float inv = 1.0f / std::sqrt((float)(ss / W) + 1e-5f);
            for (uint32_t j = 0; j < W; ++j) {
                const uint32_t i = base + j;
                const float u = x[i] * (z[i] / (1.0f + std::exp(-z[i])));
                ref[i] = u * inv * w[i];
            }
        }
        const bool ok = vc.DispatchGroupedGatedRmsNormHost(x.data(), z.data(), w.data(), out.data(), D, G, 1e-5f);
        double mx = 0.0, ss = 0.0, dot = 0.0, na = 0.0, nb = 0.0;
        size_t nonfinite = 0;
        for (uint32_t i = 0; i < D; ++i) {
            if (!std::isfinite(out[i])) { ++nonfinite; continue; }
            const double e = std::fabs((double)out[i] - ref[i]);
            if (e > mx) mx = e;
            ss += e * e; dot += (double)out[i] * ref[i]; na += (double)out[i]*out[i]; nb += (double)ref[i]*ref[i];
        }
        const double rmse = std::sqrt(ss / D);
        const double cos = dot / (std::sqrt(na) * std::sqrt(nb));
        std::printf("V02_TEST: ok=%d max_abs=%.6f rmse=%.6f cos=%.6f nonfinite=%zu D=%u G=%u W=%u\n",
                    ok ? 1 : 0, mx, rmse, cos, nonfinite, D, G, W);
        const bool pass = ok && nonfinite == 0 && mx < 1e-3 && cos > 0.9999;
        return pass ? 0 : 3;
    }

    if (v03_test)
    {
        auto& vc = ::Deep2::GetDeep2VulkanCompute();
        int fails = 0;
        // C01: asymmetric impulse, convCh=1, K=4, weights [1,2,3,4], bias 0.
        {
            const uint32_t convCh = 1, K = 4;
            const float w[K] = {1.0f, 2.0f, 3.0f, 4.0f};
            const float bias[1] = {0.0f};
            const float inSeq[5] = {10.0f, 0.0f, 0.0f, 0.0f, 0.0f};
            const float preact[5] = {40.0f, 30.0f, 20.0f, 10.0f, 0.0f};
            std::vector<float> hist((K - 1) * convCh, 0.0f);
            double mx = 0.0;
            for (int t = 0; t < 5; ++t) {
                float out[1] = {0.0f};
                if (!vc.DispatchSsmCausalConvHost(hist, &inSeq[t], w, bias, out, convCh, K)) { ++fails; break; }
                const float expect = preact[t] / (1.0f + std::exp(-preact[t]));  // SiLU
                const double e = std::fabs((double)out[0] - expect);
                if (e > mx) mx = e;
            }
            std::printf("V03_C01: max_abs=%.6f (expect SiLU[40,30,20,10,0])\n", mx);
            if (!(mx < 1e-3)) ++fails;
        }
        // C05: multi-token persistent history, 8 channels, K=4, 32 tokens.
        {
            const uint32_t convCh = 8, K = 4;
            std::vector<float> w(convCh * K), bias(convCh), in(convCh);
            for (uint32_t c = 0; c < convCh; ++c) {
                for (uint32_t j = 0; j < K; ++j) w[c * K + j] = 0.5f + 0.1f * (float)(c + j);
                bias[c] = 0.01f * (float)c;
            }
            std::vector<float> hist((K - 1) * convCh, 0.0f);
            double mx = 0.0; size_t mism = 0;
            for (int t = 0; t < 32; ++t) {
                for (uint32_t c = 0; c < convCh; ++c) in[c] = ((t + (int)c) % 2) ? 1.0f : -1.0f;
                // CPU reference from the PRE-call history.
                std::vector<float> expect(convCh);
                for (uint32_t c = 0; c < convCh; ++c) {
                    float acc = bias[c];
                    for (uint32_t j = 0; j < K; ++j) {
                        const float v = (j < K - 1) ? hist[c * (K - 1) + j] : in[c];
                        acc += w[c * K + j] * v;
                    }
                    expect[c] = acc / (1.0f + std::exp(-acc));
                }
                std::vector<float> out(convCh, 0.0f);
                if (!vc.DispatchSsmCausalConvHost(hist, in.data(), w.data(), bias.data(), out.data(), convCh, K)) { ++fails; break; }
                for (uint32_t c = 0; c < convCh; ++c) {
                    const double e = std::fabs((double)out[c] - expect[c]);
                    if (e > mx) mx = e;
                    if (e > 1e-3) ++mism;
                }
            }
            std::printf("V03_C05: max_abs=%.6f history_mismatch=%zu (32 tokens, 8 channels)\n", mx, mism);
            if (!(mx < 1e-3) || mism) ++fails;
        }
        std::printf("V03_TEST: fails=%d\n", fails);
        return fails == 0 ? 0 : 4;
    }

    if (v04_test)
    {
        auto& vc = ::Deep2::GetDeep2VulkanCompute();
        // Full Nemotron-H geometry with INDEPENDENT CPU/GPU state histories.
        const uint32_t D = 4096, N = 128, heads = 64, headDim = 64, groups = 8;
        std::vector<float> cpuState((size_t)D * N, 0.0f), gpuState((size_t)D * N, 0.0f);
        std::vector<float> x(D), b(groups * N), c(groups * N), dt(heads), dtb(heads), A(heads), Dp(heads);
        for (uint32_t h = 0; h < heads; ++h) { dt[h] = 0.1f*(float)(h%5); dtb[h] = 0.01f*(float)h; A[h] = -0.5f-0.1f*(float)h; Dp[h] = 0.2f*(float)h; }
        for (uint32_t g = 0; g < groups; ++g) for (uint32_t n = 0; n < N; ++n) { b[g*N+n] = 0.5f+0.01f*(float)n; c[g*N+n] = 0.3f+0.02f*(float)(g+n); }
        auto softplus = [](float v)->float{ return v>20.0f?v:(v<-20.0f?std::exp(v):std::log1p(std::exp(v))); };
        int fails = 0;
        for (int t = 0; t < 32; ++t) {
            for (uint32_t i = 0; i < D; ++i) x[i] = ((t+(int)i)%2) ? 1.0f : -1.0f;
            // CPU reference from cpuState (independent).
            std::vector<float> cpuY(D, 0.0f);
            for (uint32_t h = 0; h < heads; ++h) {
                const uint32_t g = h/(heads/groups);
                const float dth = softplus(dt[h]+dtb[h]);
                const float dA = std::exp(dth*A[h]);
                for (uint32_t p = 0; p < headDim; ++p) {
                    const uint32_t idx = h*headDim+p;
                    float acc = 0.0f;
                    for (uint32_t n = 0; n < N; ++n) {
                        float& s = cpuState[(size_t)idx*N+n];
                        s = s*dA + (dth*b[g*N+n])*x[idx];
                        acc += s*c[g*N+n];
                    }
                    cpuY[idx] = acc + x[idx]*Dp[h];
                }
            }
            std::vector<float> gpuY(D, 0.0f);
            if (!vc.DispatchSsmSelectiveScanHost(gpuState, x.data(), b.data(), c.data(), dt.data(), dtb.data(), A.data(), Dp.data(), gpuY.data(), D, N, heads, headDim, groups)) { ++fails; break; }
            double mo=0.0, ms=0.0;
            for (uint32_t i=0;i<D;++i){ double e=std::fabs((double)gpuY[i]-cpuY[i]); if(e>mo)mo=e; }
            for (size_t i=0;i<gpuState.size();++i){ double e=std::fabs((double)gpuState[i]-cpuState[i]); if(e>ms)ms=e; }
            if (t==0||t==7||t==31) std::printf("V04_tok%d: out_err=%.6f state_err=%.6f\n", t+1, mo, ms);
            if (mo>1e-2 || ms>1e-2) ++fails;
        }
        std::printf("V04_TEST: fails=%d (D=%u N=%u heads=%u groups=%u, 32 independent-state tokens)\n", fails, D,N,heads,groups);
        return fails==0 ? 0 : 5;
    }

    for (size_t pos = 0; pos < tokens.size(); ++pos)
    {
        ex.SetOpTrace(true, true);
        const auto t0 = std::chrono::steady_clock::now();
        const bool ok = ex.ExecuteToken(tokens[pos], pos);
        const auto t1 = std::chrono::steady_clock::now();
        if (!ok)
        {
            std::printf("EXEC_FAIL pos=%zu err=%s\n", pos, ex.LastError().c_str());
            return 1;
        }
        const double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();

        const std::vector<float>& logits = ex.Logits();
        // The full-logit dumps are the Gate 5 parity inputs: a failed write is
        // a hard error now (the directory is pre-created), never a WARN the
        // certification carries past.
        if (!WriteFloats(outdir + "/d2_logits_pos" + std::to_string(pos) + ".bin", logits))
        {
            std::printf("DUMP_FAIL: logits pos=%zu path=%s\n", pos, outdir.c_str());
            return 1;
        }
        uint32_t argmax = 0;
        for (size_t i = 1; i < logits.size(); ++i)
            if (logits[i] > logits[argmax])
                argmax = (uint32_t)i;
        std::printf("pos=%zu token=%u argmax=%u max_logit=%.6f (%.1f ms)\n", pos, tokens[pos], argmax,
                    logits.empty() ? 0.0 : logits[argmax], ms);

        FILE* lst = std::fopen((outdir + "/d2_trace_pos" + std::to_string(pos) + ".txt").c_str(), "w");
        if (lst)
            std::fprintf(lst, "pos=%zu token=%u\n", pos, tokens[pos]);
        const std::vector<RuntimeGraph::Executor::OpTrace>& tr = ex.OpTraces();
        std::printf("  op traces: %zu\n", tr.size());
        for (const auto& t : tr)
        {
            const std::string base = outdir + "/d2_pos" + std::to_string(pos) + "_blk" +
                                     std::to_string(t.block < 0 ? 999 : t.block) + "_pc" + std::to_string(t.pc) + "_" +
                                     Sanitize(t.name.empty() ? std::string("hidden") : t.name);
            if (!t.values.empty())
                WriteFloats(base + ".bin", t.values);
            if (lst)
            {
                std::fprintf(lst, "blk=%d pc=%d op=%d name=%s size=%zu vals=", t.block, t.pc, t.op, t.name.c_str(),
                             t.size);
                for (int i = 0; i < 8; ++i)
                    std::fprintf(lst, "%.7g ", (double)t.first_vals[i]);
                std::fprintf(lst, "\n");
            }
        }
        if (lst)
            std::fclose(lst);
        // Gate 4 needs the traces after the pass; SetOpTrace clears them,
        // so only stop tracing when the dispatch auditor is not running.
        if (gate4.empty())
            ex.SetOpTrace(false);
    }

    // ---- greedy generation (multi-token agreement with KV reuse) -----------
    // Mirrors llama_gen_ref: the argmax of the LAST seed position is gen[0],
    // then each generated token is decoded through the persistent KV cache for
    // a total of `generate` entries. Printed in the same GENSTREAM format so
    // the two engines can be compared token-for-token.
    if (generate > 0)
    {
        std::vector<uint32_t> gen;
        std::vector<double> genMax;
        size_t gpos = tokens.size() - 1;
        const std::vector<float>* last = &ex.Logits();
        auto argmaxOf = [](const std::vector<float>& lg)
        {
            uint32_t a = 0;
            for (size_t i = 1; i < lg.size(); ++i)
                if (lg[i] > lg[a])
                    a = (uint32_t)i;
            return a;
        };
        gen.push_back(argmaxOf(*last));
        genMax.push_back((*last)[gen.back()]);
        for (int i = 1; i < generate; ++i)
        {
            ++gpos;
            if (!ex.ExecuteToken((uint32_t)gen.back(), gpos))
            {
                std::printf("GEN_FAIL pos=%zu err=%s\n", gpos, ex.LastError().c_str());
                return 1;
            }
            last = &ex.Logits();
            gen.push_back(argmaxOf(*last));
            genMax.push_back((*last)[gen.back()]);
        }
        std::printf("GENSTREAM:");
        for (size_t i = 0; i < gen.size(); ++i)
            std::printf(" %u %.6f", gen[i], genMax[i]);
        std::printf("\n");
    }

    // ---- Gate 4: dispatch contract audit (RAWRXD_GATE4_DISPATCH_001) -------
    // Two configurations are certified with the same code path:
    //   --gate4 cpu  : CPU-native (SetForceCpu is the host policy pin), every
    //                  execution authorized; any OTHER device change fails.
    //   --gate4 gpu  : GPU-native (no pin); every quantized dot must run on the
    //                  GPU (selected backend == vulkan), any CPU substitute
    //                  without authorization is a policy violation.
    const RuntimeGraph::BindStats& b = ex.Stats();
    if (!gate4.empty())
    {
        const bool wantVulkan = (gate4 == "gpu");
        const std::vector<RuntimeGraph::Executor::OpTrace>& trs = ex.OpTraces();
        int g4_failures = 0;
        auto G4 = [&](bool ok, const std::string& what)
        {
            std::printf("  [%s] %s\n", ok ? "PASS" : "FAIL", what.c_str());
            if (!ok)
                ++g4_failures;
        };
        size_t dotOps = 0, executed = 0, unauthorized = 0, missing = 0;
        size_t vulkanOps = 0, cpuOps = 0;
        bool finite = true;
        for (const auto& t : trs)
        {
            if (!t.values.empty())
                for (float v : t.values)
                    if (!std::isfinite(v))
                        finite = false;
            // Quantized projections identified by their graph output name: the
            // attention q/k/v projections, the wo output projection, and the
            // three FFN projections (all are weight x activation dots).
            static const char* kDotOuts[] = {"q", "k", "v", "attn_proj", "gate", "up", "ffn_out"};
            bool isDot = false;
            for (const char* dname : kDotOuts)
                if (t.name == dname)
                {
                    isDot = true;
                    break;
                }
            if (!isDot)
                continue;
            ++dotOps;
            if (t.dispatch_backend == "vulkan")
                ++vulkanOps;
            else if (t.dispatch_backend == "cpu")
                ++cpuOps;
            if (t.dispatch_backend.empty())
            {
                ++missing;
                continue;
            }
            ++executed;
            if (wantVulkan)
            {
                if (t.dispatch_backend != "vulkan")
                    ++unauthorized;
            }
            else
            {
                if (t.dispatch_fallback.size() && !t.dispatch_forced)
                    ++unauthorized;
            }
        }
        G4(dotOps > 0, "forward executed quantized projections");
        G4(executed == dotOps, "every dot has a recorded dispatch decision");
        G4(missing == 0, "no missing kernel silently became a success");
        G4(unauthorized == 0, "no unauthorized fallback");
        G4(finite, "forward produced finite outputs");
        G4(ex.Stats().ops_total > 0, "all expected layers bound");
        if (std::getenv("G4_DEBUG"))
            for (size_t i = 0; i < trs.size() && i < 8; ++i)
                std::fprintf(stderr, "G4 trace[%zu] name=[%s] weight=[%s] backend=[%s] forced=%d\n", i,
                             trs[i].name.c_str(), trs[i].weight.c_str(), trs[i].dispatch_backend.c_str(),
                             (int)trs[i].dispatch_forced);
        std::printf("GATE4_%s config=%s dots=%zu vulkan=%zu cpu=%zu gpu_calls=%llu "
                    "cpu_calls=%llu fallback=%s\n",
                    g4_failures == 0 ? "PASS" : "FAIL", gate4.c_str(), dotOps, vulkanOps, cpuOps,
                    (unsigned long long)b.gpu_calls, (unsigned long long)b.cpu_calls, b.fallback_reason.c_str());
        return g4_failures == 0 ? 0 : 4;
    }

    std::printf("gpu_calls=%llu cpu_calls=%llu fallback=%s\n", (unsigned long long)b.gpu_calls,
                (unsigned long long)b.cpu_calls, b.fallback_reason.empty() ? "<none>" : b.fallback_reason.c_str());
    return 0;
}
