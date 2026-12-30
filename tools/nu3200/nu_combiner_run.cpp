// Runs the NU combiner over GGUF shards and writes a trace for
// nu_combiner_semantics_oracle.py.
// Usage: nu_combiner_run --out trace.json [--window bytes] shard.gguf...
#include <windows.h>

#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

#include "fabric_space.h"
#include "nu_combiner.h"

namespace {

constexpr uint64_t kCapacity = 3200ull << 30;
constexpr uint64_t kBudget = 64ull << 20;
constexpr uint64_t kBufferedLimit = 1ull << 20;

std::string hex(const uint8_t* d) {
    static const char* digits = "0123456789abcdef";
    std::string s;
    for (int i = 0; i < 32; ++i) {
        s += digits[d[i] >> 4];
        s += digits[d[i] & 15];
    }
    return s;
}

std::string quote(const std::string& v) {
    std::string s = "\"";
    for (unsigned char c : v) {
        if (c == '"' || c == '\\') {
            s += '\\';
            s += char(c);
        } else if (c < 0x20) {
            char b[8];
            std::snprintf(b, sizeof b, "\\u%04x", c);
            s += b;
        } else {
            s += char(c);
        }
    }
    return s + "\"";
}

std::string utf8(const std::wstring& w) {
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), int(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(size_t(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), int(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}

std::string u(uint64_t v) { return std::to_string(v); }

std::string route(const NuRouteDecision& r) {
    return "{\"backend\":" + u(r.backend) + ",\"reason\":" + u(r.reason) + ",\"max_chunk\":" + u(r.max_chunk) +
           ",\"shard\":" + u(r.shard_slot) + ",\"logical\":" + u(r.logical_start) + ",\"length\":" + u(r.length) +
           ",\"chunks\":" + u(r.est_chunks) + ",\"status\":" + u(r.status) + ",\"flags\":" + u(r.flags) + "}";
}

std::string completion(const NuDispatchCompletion& c) {
    return "{\"id\":" + u(c.req_id) + ",\"status\":" + u(c.status) + ",\"backend\":" + u(c.backend) +
           ",\"bytes\":" + u(c.bytes_read) + ",\"chunks\":" + u(c.chunks_done) + ",\"sha256\":\"" + hex(c.digest) +
           "\"}";
}

std::string receipt(const NuAggregateReceipt& r) {
    return "{\"version\":" + u(r.version) + ",\"status\":" + u(r.status) + ",\"total\":" + u(r.total_reqs) +
           ",\"ok\":" + u(r.ok_reqs) + ",\"fail\":" + u(r.fail_reqs) + ",\"bytes\":" + u(r.total_bytes) +
           ",\"sha256\":\"" + hex(r.digest) + "\"}";
}

std::string join(const std::vector<std::string>& v) {
    std::string s = "[";
    for (size_t i = 0; i < v.size(); ++i) {
        if (i) s += ",\n";
        s += v[i];
    }
    return s + "]";
}

NuRouteDecision doRoute(uint64_t at, uint64_t len, uint32_t backend, uint32_t flags) {
    NuRouteDecision r{};
    NuCombinerRoute(at, len, backend, flags, &r);
    return r;
}

NuDispatchReq request(uint64_t id, uint64_t at, uint64_t len, void* dst, const NuRouteDecision* r) {
    NuDispatchReq q{};
    q.req_id = id;
    q.logical_start = at;
    q.length = len;
    q.dst_buf = dst;
    q.route = r;
    return q;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    std::wstring outPath;
    uint64_t window = 0;
    std::vector<std::wstring> paths;
    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a == L"--out" && i + 1 < argc) outPath = argv[++i];
        else if (a == L"--window" && i + 1 < argc) window = _wcstoui64(argv[++i], nullptr, 10);
        else paths.push_back(a);
    }
    if (outPath.empty() || paths.empty()) {
        std::fwprintf(stderr, L"usage: nu_combiner_run --out trace.json [--window bytes] shard.gguf...\n");
        return 2;
    }
    if (int st = NuCombinerInit(kBudget, 65536)) {
        std::fwprintf(stderr, L"NuCombinerInit failed: %d\n", st);
        return 1;
    }

    std::vector<std::string> shards, tensors, cases;
    std::vector<uint64_t> bases, sizes;
    for (const auto& p : paths) {
        uint32_t slot = 0;
        uint64_t base = 0, info = 0, size = 0;
        int st = NuCombinerRegisterShardW(p.c_str(), &slot, &base);
        if (st) {
            std::fwprintf(stderr, L"register %ls failed: %d\n", p.c_str(), st);
            NuCombinerShutdown();
            return 1;
        }
        FabricSpaceShardInfo(slot, &info, &size);
        bases.push_back(base);
        sizes.push_back(size);
        shards.push_back("{\"path\":" + quote(utf8(p)) + ",\"slot\":" + u(slot) + ",\"base\":" + u(base) +
                         ",\"size\":" + u(size) + "}");
    }

    NuAggregateCtx agg{};
    NuCombinerAggregateBegin(&agg);
    std::vector<uint8_t> buf(kBufferedLimit);
    const uint32_t count = NuCombinerTensorCount();
    for (uint32_t i = 0; i < count; ++i) {
        NuResolveResult t{}, named{}, global{};
        int st = NuCombinerResolveTensorAt(i, &t);
        int namedSt = NuCombinerResolveTensorInShard(t.shard_slot, t.name, &named);
        int globalSt = NuCombinerResolveTensorByName(t.name, &global);
        bool namedSame = namedSt == 0 && named.tensor_index == t.tensor_index && named.logical_start == t.logical_start;
        NuRouteDecision r = doRoute(t.logical_start, t.nbytes, NU_BACKEND_CPU_FABRIC, NU_ROUTE_FLAG_DEFAULT);

        uint64_t len = (window && t.nbytes > window) ? window : t.nbytes;
        NuRouteDecision w = doRoute(t.logical_start, len, NU_BACKEND_CPU_FABRIC, NU_ROUTE_FLAG_DEFAULT);
        NuDispatchCompletion c{};
        bool buffered = (i % 2 == 0) && len <= kBufferedLimit;
        if (buffered) {
            NuDispatchReq q = request(i, t.logical_start, len, buf.data(), &w);
            NuCombinerDispatch(&q, &c);
            NuCombinerAggregateAdd(&agg, &c, buf.data());
        } else {
            NuDispatchReq q = request(i, t.logical_start, len, nullptr, &w);
            NuCombinerAggregateDispatch(&agg, &q, &c);
        }

        std::string dims = "[";
        for (uint32_t d = 0; d < t.ndims && d < 4; ++d) dims += (d ? "," : "") + u(t.dims[d]);
        dims += "]";
        tensors.push_back("{\"status\":" + u(st) + ",\"index\":" + u(t.tensor_index) + ",\"shard\":" +
                          u(t.shard_slot) + ",\"name\":" + quote(t.name) + ",\"qtype\":" + u(t.ggml_type) +
                          ",\"dims\":" + dims + ",\"offset\":" + u(t.file_offset) + ",\"nbytes\":" + u(t.nbytes) +
                          ",\"logical\":" + u(t.logical_start) + ",\"named_status\":" + u(namedSt) +
                          ",\"named_same\":" + (namedSame ? "true" : "false") + ",\"global_status\":" + u(globalSt) +
                          ",\"route\":" + route(r) + ",\"dispatch\":" + completion(c) + "}");
    }
    NuAggregateReceipt total{};
    NuCombinerAggregateFinish(&agg, &total);

    auto addCase = [&](const char* name, const std::string& body) {
        cases.push_back("{\"case\":\"" + std::string(name) + "\",\"result\":" + body + "}");
    };
    const uint64_t end0 = bases[0] + sizes[0];
    const uint64_t endAll = bases.back() + sizes.back();
    NuResolveResult miss{};
    addCase("missing_tensor", u(NuCombinerResolveTensorByName("no.such.tensor", &miss)));
    addCase("index_out_of_range", u(NuCombinerResolveTensorAt(count, &miss)));
    addCase("unmapped", route(doRoute(endAll, 16, NU_BACKEND_CPU_FABRIC, 0)));
    addCase("cross_shard_end", route(doRoute(end0 - 1, 2, NU_BACKEND_CPU_FABRIC, 0)));
    addCase("out_of_bounds", route(doRoute(kCapacity - 8, 16, NU_BACKEND_CPU_FABRIC, 0)));
    addCase("overflow", route(doRoute(~0ull - 4, 16, NU_BACKEND_CPU_FABRIC, 0)));
    addCase("zero_length", route(doRoute(bases[0], 0, NU_BACKEND_CPU_FABRIC, 0)));
    addCase("gpu_fallback", route(doRoute(bases[0], 16, NU_BACKEND_GPU_VULKAN, 0)));
    NuRouteDecision strict = doRoute(bases[0], 16, NU_BACKEND_GPU_VULKAN, NU_ROUTE_FLAG_STRICT_GPU);
    addCase("gpu_strict", route(strict));
    addCase("unknown_backend", route(doRoute(bases[0], 16, 7, 0)));

    NuAggregateCtx mix{};
    NuCombinerAggregateBegin(&mix);
    NuDispatchCompletion c{};
    NuRouteDecision ok = doRoute(bases[0], 16, NU_BACKEND_CPU_FABRIC, 0);
    NuDispatchReq q = request(1, bases[0], 16, buf.data(), &ok);
    NuCombinerDispatch(&q, &c);
    NuCombinerAggregateAdd(&mix, &c, buf.data());
    addCase("mix_ok", completion(c));
    buf[0] ^= 0xFF;
    NuCombinerAggregateAdd(&mix, &c, buf.data());
    q = request(2, bases[0], 16, nullptr, &strict);
    NuCombinerAggregateDispatch(&mix, &q, &c);
    addCase("mix_strict", completion(c));
    q = request(3, bases[0], 8, nullptr, &ok);
    NuCombinerAggregateDispatch(&mix, &q, &c);
    addCase("mix_mismatch", completion(c));
    q = request(4, endAll, 16, nullptr, nullptr);
    NuCombinerAggregateDispatch(&mix, &q, &c);
    addCase("mix_unmapped", completion(c));
    q = request(5, bases[0] + 16, 70000 < sizes[0] - 16 ? 70000 : sizes[0] - 16, nullptr, nullptr);
    NuCombinerAggregateDispatch(&mix, &q, &c);
    addCase("mix_unrouted", completion(c));
    NuAggregateReceipt mixed{};
    NuCombinerAggregateFinish(&mix, &mixed);
    addCase("mix_receipt", receipt(mixed));
    addCase("add_after_finish", u(NuCombinerAggregateAdd(&mix, &c, buf.data())));

    NuAggregateCtx empty{};
    NuCombinerAggregateBegin(&empty);
    NuAggregateReceipt none{};
    NuCombinerAggregateFinish(&empty, &none);
    addCase("empty_receipt", receipt(none));

    FabricSpaceStatsBlock stats{};
    FabricSpaceStats(&stats);
    const uint64_t whole = FabricSpaceWholeShardViews();
    const int down = NuCombinerShutdown();

    std::string doc = "{\"schema\":\"nu_combiner_trace.v1\",\"window\":" + u(window) + ",\"shards\":" + join(shards) +
                      ",\"tensors\":" + join(tensors) + ",\"aggregate\":" + receipt(total) + ",\"cases\":" +
                      join(cases) + ",\"fabric\":{\"mapped_bytes\":" + u(stats.mapped_bytes) + ",\"peak_view_bytes\":" +
                      u(stats.peak_view_bytes) + ",\"whole_shard_views\":" + u(whole) + ",\"shutdown\":" + u(down) +
                      "}}\n";
    FILE* f = nullptr;
    if (_wfopen_s(&f, outPath.c_str(), L"wb") || !f) return 1;
    std::fwrite(doc.data(), 1, doc.size(), f);
    std::fclose(f);
    return 0;
}
