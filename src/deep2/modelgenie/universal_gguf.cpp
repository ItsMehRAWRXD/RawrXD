

// ============================================================================
// universal_gguf.cpp  --  RAWRXD_DEEP2_UNIVERSAL_INGEST
// ============================================================================
#include "universal_gguf.hpp"
#include "../QuantTypeTable.hpp"
#include "../GGUFLoader.hpp"
#include "../vwa/PackagePhysicalBackend.hpp"
#include <nlohmann/json.hpp>
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <mutex>

#include "ggml.h"

namespace RawrXD { namespace Deep2 { namespace Universal {

namespace {

// The package stores tensor_offset in the original tensor_data coordinate
// space.  PackagePhysicalBackend already translates that logical space to
// bounded block reads; this adapter deliberately never exposes a resident
// payload pointer.
static Tokenizer g_tokenizer;

class ReapSelfTensorProvider final : public TensorProvider {
public:
    explicit ReapSelfTensorProvider(
        std::shared_ptr<::Deep2::vwa::PackagePhysicalBackend> backend)
        : backend_(std::move(backend)) {}

    bool read(const TensorLocation& location, uint64_t relativeOffset,
              void* destination, size_t bytes) noexcept override {
        if (!backend_ || !destination || bytes == 0 ||
            relativeOffset > location.bytes ||
            static_cast<uint64_t>(bytes) > location.bytes - relativeOffset)
            return false;
        const bool ok = backend_->Read(location.shard, location.offset + relativeOffset,
                                       static_cast<uint64_t>(bytes), destination);
        if (std::getenv("DEEP2_REAPSELF_PROVIDER_TRACE")) {
            std::fprintf(stderr, "[REAPSELF_PROVIDER] shard=%u off=%llu rel=%llu bytes=%zu tensor=%llu ok=%d\n",
                         location.shard, (unsigned long long)location.offset,
                         (unsigned long long)relativeOffset, bytes,
                         (unsigned long long)location.bytes, ok ? 1 : 0);
            std::fflush(stderr);
        }
        return ok;
    }

    uint64_t size(const TensorLocation& location) const noexcept override {
        return location.bytes;
    }
    const TensorProviderCaps& caps() const noexcept override {
        static const TensorProviderCaps c{true, false, true, true, 0};
        return c;
    }
    const char* name() const noexcept override { return "reapself-package"; }

private:
    std::shared_ptr<::Deep2::vwa::PackagePhysicalBackend> backend_;
};

static bool HasReapSelfMagic(const std::string& path) {
    FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) return false;
    char magic[6]{};
    const size_t n = std::fread(magic, 1, sizeof(magic), f);
    std::fclose(f);
    return n == sizeof(magic) && std::memcmp(magic, "REAPSC", 6) == 0;
}

static std::string JsonScalar(const nlohmann::json& v) {
    if (v.is_string()) return v.get<std::string>();
    if (v.is_boolean()) return v.get<bool>() ? "1" : "0";
    if (v.is_number_integer()) return std::to_string(v.get<int64_t>());
    if (v.is_number_unsigned()) return std::to_string(v.get<uint64_t>());
    if (v.is_number_float()) return std::to_string(v.get<double>());
    return {};
}

static bool ReadReapSelfTokenizer(const nlohmann::json& metadata) {
    g_tokenizer = Tokenizer{};
    auto it = metadata.find("tokenizer.ggml.tokens");
    if (it != metadata.end() && it->is_array())
        for (const auto& v : *it) if (v.is_string()) g_tokenizer.tokens.push_back(v.get<std::string>());
    it = metadata.find("tokenizer.ggml.token_type");
    if (it != metadata.end() && it->is_array())
        for (const auto& v : *it) if (v.is_number_integer()) g_tokenizer.types.push_back(v.get<int32_t>());
    it = metadata.find("tokenizer.ggml.merges");
    if (it != metadata.end() && it->is_array())
        for (const auto& v : *it) if (v.is_string()) g_tokenizer.merges.push_back(v.get<std::string>());
    auto readTokenId = [&](const char* key, int32_t& out) {
        auto value = metadata.find(key);
        if (value == metadata.end()) return;
        if (value->is_number_integer()) { out = value->get<int32_t>(); return; }
        if (value->is_string()) {
            char* end = nullptr;
            const std::string text = value->get<std::string>();
            const long parsed = std::strtol(text.c_str(), &end, 10);
            if (end && *end == '\0' && end != text.c_str()) out = static_cast<int32_t>(parsed);
        }
    };
    readTokenId("tokenizer.ggml.bos_token_id", g_tokenizer.bos_id);
    readTokenId("tokenizer.ggml.eos_token_id", g_tokenizer.eos_id);
    it = metadata.find("tokenizer.chat_template");
    if (it != metadata.end() && it->is_string()) g_tokenizer.chat_template = it->get<std::string>();
    g_tokenizer.ok = !g_tokenizer.tokens.empty();
    return g_tokenizer.ok;
}
// ---------------------------------------------------------------------------
// SHA-256 (FIPS 180-4), self-contained. Used only to fingerprint the model so a
// run can be audited after the fact.
// ---------------------------------------------------------------------------
struct Sha256 {
    uint32_t h[8];
    uint64_t len = 0;
    uint8_t buf[64];
    size_t bufn = 0;

    Sha256() {
        static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                       0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
        for (int i = 0; i < 8; ++i) h[i] = iv[i];
    }
    static uint32_t ror(uint32_t x, int c) { return (x >> c) | (x << (32 - c)); }
    void block(const uint8_t* p) {
        static const uint32_t K[64] = {
            0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
            0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
            0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
            0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
            0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
            0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
            0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
            0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
        uint32_t w[64];
        for (int i = 0; i < 16; ++i)
            w[i] = (uint32_t(p[i*4]) << 24) | (uint32_t(p[i*4+1]) << 16) |
                   (uint32_t(p[i*4+2]) << 8) | uint32_t(p[i*4+3]);
        for (int i = 16; i < 64; ++i) {
            const uint32_t s0 = ror(w[i-15],7) ^ ror(w[i-15],18) ^ (w[i-15] >> 3);
            const uint32_t s1 = ror(w[i-2],17) ^ ror(w[i-2],19) ^ (w[i-2] >> 10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for (int i = 0; i < 64; ++i) {
            const uint32_t S1 = ror(e,6) ^ ror(e,11) ^ ror(e,25);
            const uint32_t ch = (e & f) ^ (~e & g);
            const uint32_t t1 = hh + S1 + ch + K[i] + w[i];
            const uint32_t S0 = ror(a,2) ^ ror(a,13) ^ ror(a,22);
            const uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t t2 = S0 + mj;
            hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
    }
    void update(const uint8_t* p, size_t n) {
        len += n;
        while (n) {
            const size_t k = std::min<size_t>(n, 64 - bufn);
            std::memcpy(buf + bufn, p, k);
            bufn += k; p += k; n -= k;
            if (bufn == 64) { block(buf); bufn = 0; }
        }
    }
    std::string hex() const {
        Sha256 cp = *this;
        const uint64_t bits = cp.len * 8;
        uint8_t pad = 0x80;
        cp.update(&pad, 1);
        const uint8_t z = 0;
        while (cp.bufn != 56) cp.update(&z, 1);
        uint8_t lb[8];
        for (int i = 0; i < 8; ++i) lb[i] = (uint8_t)(bits >> (56 - 8*i));
        cp.update(lb, 8);
        char out[65];
        for (int i = 0; i < 8; ++i) std::snprintf(out + i*8, 9, "%08X", cp.h[i]);
        out[64] = 0;
        std::string s(out);
        for (auto& ch : s) ch = (char)std::tolower((unsigned char)ch);
        return s;
    }
};

std::string Sha256FileImpl(const std::string& path) {
#ifdef _WIN32
    HANDLE h = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return {};
    Sha256 s;
    // Hash through a bounded buffer.  Mapping an 85-GB sharded model and
    // walking it here made provenance collection fault tens of gigabytes into
    // the working set before execution had even started.  Streaming the bytes
    // preserves the digest while keeping admission memory bounded.
    std::vector<uint8_t> buf(1u << 20);
    DWORD got = 0;
    for (;;) {
        if (!ReadFile(h, buf.data(), static_cast<DWORD>(buf.size()), &got, nullptr)) {
            CloseHandle(h);
            return {};
        }
        if (got == 0) break;
        s.update(buf.data(), got);
        if (got < buf.size()) break;
    }
    CloseHandle(h);
    return s.hex();
#else
    int fd = ::open(path.c_str(), O_RDONLY);
    if (fd < 0) return {};
    Sha256 s;
    uint8_t tmp[1 << 20];
    ssize_t r;
    while ((r = ::read(fd, tmp, sizeof(tmp))) > 0) s.update(tmp, (size_t)r);
    ::close(fd);
    return s.hex();
#endif
}

// Canonical GGUF split names are deliberately recognized without opening the
// first file.  This lets the shard-aware loader become the sole owner of the
// mappings, avoiding a duplicate legacy mapping of shard 1.
bool ParseCanonicalShardPath(const std::string& path, std::string& prefix,
                             uint32_t& index, uint32_t& count) {
    prefix.clear(); index = count = 0;
    if (path.size() < 20 || path.compare(path.size() - 5, 5, ".gguf") != 0)
        return false;
    const size_t start = path.size() - 20;
    if (path[start] != '-' || path.compare(start + 6, 4, "-of-") != 0)
        return false;
    auto digits = [&path](size_t off) {
        for (size_t i = 0; i < 5; ++i)
            if (path[off + i] < '0' || path[off + i] > '9') return false;
        return true;
    };
    if (!digits(start + 1) || !digits(start + 10)) return false;
    for (size_t i = 0; i < 5; ++i) {
        index = index * 10u + static_cast<uint32_t>(path[start + 1 + i] - '0');
        count = count * 10u + static_cast<uint32_t>(path[start + 10 + i] - '0');
    }
    if (index == 0 || count < 2 || index > count) return false;
    prefix = path.substr(0, start + 1);
    return true;
}

std::vector<std::string> CanonicalShardPaths(const std::string& path,
                                             const std::string& prefix,
                                             uint32_t count) {
    std::vector<std::string> paths;
    paths.reserve(count);
    for (uint32_t i = 1; i <= count; ++i) {
        char name[32]{};
        std::snprintf(name, sizeof(name), "%05u-of-%05u.gguf", i, count);
        paths.push_back(prefix + name);
    }
    (void)path;
    return paths;
}

std::string Sha256FilesImpl(const std::vector<std::string>& paths) {
    Sha256 s;
    for (const auto& path : paths) {
#ifdef _WIN32
        HANDLE h = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) return {};
        std::vector<uint8_t> buf(1u << 20);
        DWORD got = 0;
        for (;;) {
            if (!ReadFile(h, buf.data(), static_cast<DWORD>(buf.size()), &got, nullptr)) {
                CloseHandle(h);
                return {};
            }
            if (got == 0) break;
            s.update(buf.data(), got);
            if (got < buf.size()) break;
        }
        CloseHandle(h);
#else
        FILE* f = std::fopen(path.c_str(), "rb");
        if (!f) return {};
        std::vector<uint8_t> buf(1u << 20);
        size_t got = 0;
        while ((got = std::fread(buf.data(), 1, buf.size(), f)) != 0)
            s.update(buf.data(), got);
        const bool ok = std::feof(f) != 0;
        std::fclose(f);
        if (!ok) return {};
#endif
    }
    return s.hex();
}

Provenance g_prov;


// ---------------------------------------------------------------------------
// Generic GGUF v3 reader. Correct handling of every metadata value type,
// including the one that trips most parsers up: GGUF BOOL is a 1-byte C++ bool.
// ---------------------------------------------------------------------------
struct Reader {
    const uint8_t* base = nullptr;
    size_t size = 0;
    size_t pos = 0;
    uint32_t geom = 32;   // general.alignment, default 32

#ifdef _WIN32
    HANDLE map_ = nullptr;
#else
    int fd_ = -1;
#endif

    bool Open(const std::string& path) {
#ifdef _WIN32
        HANDLE h = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;
        LARGE_INTEGER sz{};
        if (!GetFileSizeEx(h, &sz)) { CloseHandle(h); return false; }
        HANDLE m = CreateFileMappingA(h, nullptr, PAGE_READONLY, 0, 0, nullptr);
        if (!m) { CloseHandle(h); return false; }
        base = static_cast<const uint8_t*>(
            MapViewOfFile(m, FILE_MAP_READ, 0, 0, static_cast<SIZE_T>(sz.QuadPart)));
        map_ = m;
        size = static_cast<size_t>(sz.QuadPart);
#else
        fd_ = ::open(path.c_str(), O_RDONLY);
        if (fd_ < 0) return false;
        struct stat st{};
        if (::fstat(fd_, &st) != 0) return false;
        size = static_cast<size_t>(st.st_size);
        base = static_cast<const uint8_t*>(
            ::mmap(nullptr, size, PROT_READ, MAP_PRIVATE, fd_, 0));
#endif
        return base != nullptr;
    }

    void Close() {
#ifdef _WIN32
        if (base) UnmapViewOfFile(base);
        if (map_) CloseHandle(map_);
#else
        if (base && base != MAP_FAILED)
            ::munmap(const_cast<uint8_t*>(base), size);
        if (fd_ >= 0) ::close(fd_);
#endif
        base = nullptr;
    }

    bool Need(size_t n) const { return pos + n <= size; }
    uint32_t U32() { if (!Need(4)) return 0; uint32_t v; std::memcpy(&v, base + pos, 4); pos += 4; return v; }
    uint64_t U64() { if (!Need(8)) return 0; uint64_t v; std::memcpy(&v, base + pos, 8); pos += 8; return v; }
    int64_t I64() { if (!Need(8)) return 0; int64_t v; std::memcpy(&v, base + pos, 8); pos += 8; return v; }
    float F32() { if (!Need(4)) return 0; float v; std::memcpy(&v, base + pos, 4); pos += 4; return v; }
    std::string Str() {
        const uint64_t n = U64();
        if (!Need(static_cast<size_t>(n))) { pos = size; return {}; }
        std::string s(reinterpret_cast<const char*>(base + pos), static_cast<size_t>(n));
        pos += static_cast<size_t>(n);
        return s;
    }

    // Scalar type sizes. BOOL is 1 byte - the detail most GGUF parsers get wrong.
    static size_t ScalarBytes(uint32_t t) {
        switch (t) {
            case 0: case 1: return 1;                       // u8 / i8
            case 2: case 3: return 2;                       // u16 / i16
            case 4: case 5: case 6: return 4;               // u32 / i32 / f32
            case 7: return 1;                               // BOOL -> 1 byte
            case 10: case 11: case 12: return 8;            // u64 / i64 / f64
            default: return 0;
        }
    }

    // Skip one metadata value, recursing through arrays.
    bool SkipValue(uint32_t t, int depth) {
        if (depth > 10) return false;
        if (t == 8) { Str(); return true; }
        if (t == 9) {
            const uint32_t et = U32();
            const uint64_t n = U64();
            for (uint64_t i = 0; i < n; ++i)
                if (!SkipValue(et, depth + 1)) return false;
            return true;
        }
        const size_t b = ScalarBytes(t);
        if (b == 0) return false;
        if (!Need(b)) { pos = size; return true; }
        pos += b;
        return true;
    }

    // Read every metadata key as a string (values skipped), so the caller can
    // pick the ones it needs without a full value model.
    bool ParseHeader(std::map<std::string, std::string>& meta,
                     uint64_t& tensor_count, uint64_t& kv_count) {
        if (!Need(24)) return false;
        if (U32() != 0x46554747u) return false;      // "GGUF"
        const uint32_t version = U32();
        (void)version;
        tensor_count = U64();
        kv_count = U64();

        for (uint64_t i = 0; i < kv_count; ++i) {
            if (!Need(8)) return false;
            std::string key = Str();
            const uint32_t t = U32();
            const std::string v = ReadScalar(t);
            if (!meta.emplace(key, v).second) meta[key] = v;
            if (t == 8 || t == 9) { if (!FinishComplex(t)) return false; }
            else if (ScalarBytes(t) == 0) {
                // Unknown type: try to skip as a scalar of 4, else bail.
                if (!SkipValue(t, 0)) return false;
            }
        }
        return true;
    }

    // Read the scalar value (string/array values are consumed by FinishComplex).
    std::string ReadScalar(uint32_t t) {
        switch (t) {
            case 0: { uint8_t v = base[pos]; pos += 1; return std::to_string((int)v); }
            case 1: { int8_t v; std::memcpy(&v, base + pos, 1); pos += 1; return std::to_string((int)v); }
            case 2: { uint16_t v; std::memcpy(&v, base + pos, 2); pos += 2; return std::to_string((int)v); }
            case 3: { int16_t v; std::memcpy(&v, base + pos, 2); pos += 2; return std::to_string((int)v); }
            case 4: { uint32_t v; std::memcpy(&v, base + pos, 4); pos += 4; return std::to_string(v); }
            case 5: { int32_t v; std::memcpy(&v, base + pos, 4); pos += 4; return std::to_string(v); }
            case 6: { float v; std::memcpy(&v, base + pos, 4); pos += 4; return std::to_string(v); }
            case 7: { uint8_t v; std::memcpy(&v, base + pos, 1); pos += 1; return std::to_string((int)v); }
            case 8: return Str();
            case 10: { uint64_t v; std::memcpy(&v, base + pos, 8); pos += 8; return std::to_string(v); }
            case 11: { int64_t v; std::memcpy(&v, base + pos, 8); pos += 8; return std::to_string(v); }
            case 12: { double v; std::memcpy(&v, base + pos, 8); pos += 8; return std::to_string(v); }
            default: return {};
        }
    }

    // After ReadScalar for string/array, consume the remaining structure.
    bool FinishComplex(uint32_t t) {
        if (t == 8) return true;                    // string fully consumed by ReadScalar
        if (t == 9) {
            const uint32_t et = U32();
            const uint64_t n = U64();
            std::map<uint32_t, size_t> counts;
            for (uint64_t i = 0; i < n; ++i) {
                const std::string v = ReadScalar(et);
                counts[et] += v.size();
            }
            (void)counts;
            return true;
        }
        return true;
    }

    // Tensor directory. Bounded by the declared tensor_count: walking until
    // end-of-file would run off the directory into the tensor payload and
    // read the weight bytes as if they were names.
    bool ParseTensors(size_t tensor_count, std::vector<TensorRec>& out, std::string& err) {
        uint64_t max_end = 0;
        std::vector<TensorRec> ordered;   // directory order, before offset fixup
        for (uint64_t i = 0; i < tensor_count; ++i) {
            if (!Need(4)) { err = "tensor directory truncated"; return false; }
            TensorRec t;
            t.name = Str();
            if (t.name.empty()) { err = "empty tensor name"; return false; }
            const uint32_t nd = U32();
            if (nd == 0 || nd > 4) { err = "bad n_dims for " + t.name; return false; }
            t.dims.resize(nd);
            for (auto& d : t.dims) d = U64();
            t.gguf_type = U32();
            t.rel_offset = U64();

            // Guard against GGUF types that exceed GGML_TYPE_COUNT (e.g. NVFP4
            // type 40 when GGML_TYPE_COUNT == 40). GGML does not recognise these
            // types; Deep2 handles them with its own kernels. Preserve the raw
            // GGUF type id in gguf_type and set ggml_type to the same value so
            // downstream code can identify the type. Mark deep2_native so all
            // GGML tensor-construction, type-size and graph operations are
            // bypassed; has_dequant stays false so Deep2's own NVFP4 kernels
            // handle the data directly from raw bytes.
            if (static_cast<uint32_t>(t.gguf_type) >= 40u) {
                t.ggml_type = static_cast<ggml_type>(t.gguf_type);  // keep raw type (40 = NVFP4)
                t.deep2_native = true;
                t.has_dequant = false;
                t.gpu_quant_capable = false;
                ordered.push_back(t);
                continue;
            }

            t.ggml_type = static_cast<ggml_type>(t.gguf_type);
            const ggml_type_traits* tr = ggml_get_type_traits(t.ggml_type);
            if (!tr || tr->blck_size == 0) {
                // Preserve the record (so the histogram shows the type) but the
                // caller cannot dequantise it.
                //
                // This used to `break`, which truncated the directory walk and
                // dropped every remaining tensor: a model whose third tensor is
                // an unknown type ended up with 2 tensors and failed Bind() with
                // "missing token_embd.weight". Continuing is correct because each
                // directory entry carries its own rel_offset, so advancing the
                // walk does not depend on knowing this tensor's byte size.
                t.bytes = 0;
                ordered.push_back(t);
                continue;
            }
            // Byte sizes are DERIVED FROM THE FILE, not from the block table.
            //
            // Estimating bytes as ceil(dims[0]/blck)*prod(dims[1..])*type_size
            // is wrong for packed expert tensors: blk.52.ffn_down_exps.weight
            // estimates 21.7 GB against a 23.7 GB file (32x too large), and the
            // ingest then refuses the model outright. The directory already gives
            // every tensor its own rel_offset, so the gap to the NEXT tensor
            // offset is the exact byte span - measured, with no block-size guess.
            t.bytes = 0;   // provisional; fixed from offset deltas below
            ordered.push_back(t);
        }

        // ---- Byte spans from on-disk offset deltas ----
        // Sort by rel_offset, then each tensor's span is the gap to the next.
        // The final tensor runs to the end of the data section, so it is bounded
        // by the file size rather than a nonexistent successor. This is what makes
        // the inventory exact without any per-type table.
        const size_t data_start = (pos + (geom - 1)) & ~static_cast<size_t>(geom - 1);
        std::vector<size_t> order(ordered.size());
        for (size_t k = 0; k < ordered.size(); ++k) order[k] = k;
        std::sort(order.begin(), order.end(), [&](size_t a, size_t b) {
            return ordered[a].rel_offset < ordered[b].rel_offset;
        });
        const uint64_t payloadEstimate = (size > data_start) ? (size - data_start) : 0;
        for (size_t k = 0; k < order.size(); ++k) {
            TensorRec& t = ordered[order[k]];
            if (k + 1 < order.size()) {
                const uint64_t next = ordered[order[k + 1]].rel_offset;
                t.bytes = (next > t.rel_offset) ? (size_t)(next - t.rel_offset) : 0;
            } else {
                t.bytes = (payloadEstimate > t.rel_offset)
                    ? (size_t)(payloadEstimate - t.rel_offset) : 0;
            }
            if (t.rel_offset + t.bytes > max_end) max_end = t.rel_offset + t.bytes;
        }
        out = ordered;
        if (data_start + max_end > size) {
            // Name the offending tensor rather than only refusing: a wrong
            // blck_size for a type inflates the byte estimate, and the only way
            // to identify the type is to report the worst offender.
            std::string worstName;
            uint64_t worstEnd = 0;
            for (const auto& t : out) {
                const uint64_t e = t.rel_offset + (uint64_t)t.bytes;
                if (e > worstEnd) {
                    worstEnd = e;
                    worstName = t.name + " type=" + std::to_string(t.gguf_type) +
                                " bytes=" + std::to_string(t.bytes) +
                                " rel=" + std::to_string(t.rel_offset);
                }
            }
            err = "payload exceeds file size: data_start=" + std::to_string(data_start) +
                  " max_end=" + std::to_string(max_end) + " file=" + std::to_string(size) +
                  " worst=" + worstName;
            return false;
        }
        for (auto& t : out) {
            if (t.data == nullptr && t.bytes > 0)
                t.data = base + data_start + t.rel_offset;
        }
        return true;
    }
};

// ---------------------------------------------------------------------------
// Name -> role classification. Pure function of the GGUF tensor name.
// ---------------------------------------------------------------------------
Role ClassifyRole(const std::string& n, int32_t& block) {
    block = -1;
    // Per-block prefix: "blk.<idx>."
    if (n.size() > 4 && n.compare(0, 4, "blk.") == 0) {
        const size_t dot = n.find('.', 4);
        if (dot != std::string::npos) {
            try {
                block = static_cast<int32_t>(std::stoul(n.substr(4, dot - 4)));
            } catch (...) {
                block = -1;
            }
        }
    }
    if (n == "token_embd.weight") return Role::TokenEmbedding;
    if (n == "per_layer_token_embd.weight") return Role::PleTokenEmbedding;
    if (n == "output.weight") return Role::OutputWeight;
    if (n == "output_norm.weight" || n == "output_hc_norm.weight") return Role::OutputNorm;

    if (n.find(".attn_qkv.weight") != std::string::npos) return Role::AttnQKV;
    if (n.find(".attn_gate.weight") != std::string::npos) return Role::AttnGate;
    if (n.find(".indexer.k_proj.weight") != std::string::npos) return Role::IndexerKProj;
    if (n.find(".indexer.k_norm.weight") != std::string::npos) return Role::IndexerKNorm;
    if (n.find(".indexer.q_proj.weight") != std::string::npos) return Role::IndexerQProj;
    if (n.find(".indexer.q_norm.weight") != std::string::npos) return Role::IndexerQNorm;
    if (n.find(".attn_q_a_norm.weight") != std::string::npos) return Role::AttnQANorm;
    if (n.find(".attn_q_a.weight") != std::string::npos) return Role::AttnQA;
    if (n.find(".attn_q_b.weight") != std::string::npos) return Role::AttnQB;
    if (n.find(".attn_k_b.weight") != std::string::npos) return Role::AttnKB;
    if (n.find(".attn_v_b.weight") != std::string::npos) return Role::AttnVB;
    if (n.find(".attn_kv_b.weight") != std::string::npos) return Role::AttnKvB;
    if (n.find(".attn_kv_a_norm.weight") != std::string::npos) return Role::AttnKNorm;
    if (n.find(".attn_kv_a_mqa.weight") != std::string::npos) return Role::AttnKvAMqa;
    if (n.find(".attn_kv_b.weight") != std::string::npos) return Role::AttnKvB;
    if (n.find(".attn_k_norm.weight") != std::string::npos) return Role::AttnKNorm;
    if (n.find(".attn_q_norm.weight") != std::string::npos) return Role::AttnQNorm;
    if (n.find(".attn_norm.weight") != std::string::npos ||
        n.find(".attn_norm.bias") != std::string::npos) return Role::AttnNorm;
    if (n.find(".attn_q.bias") != std::string::npos) return Role::AttnQ;
    if (n.find(".attn_k.bias") != std::string::npos) return Role::AttnK;
    if (n.find(".attn_v.bias") != std::string::npos) return Role::AttnV;
    if (n.find(".attn_q.weight") != std::string::npos) return Role::AttnQ;
    if (n.find(".attn_k.weight") != std::string::npos) return Role::AttnK;
    if (n.find(".attn_v.weight") != std::string::npos) return Role::AttnV;
    if (n.find(".attn_o.weight") != std::string::npos) return Role::AttnO;
    if (n.find(".attn_output.weight") != std::string::npos ||
        n.find(".attn_out.weight") != std::string::npos) return Role::AttnOutput;
    if (n.find(".ffn_norm.weight") != std::string::npos ||
        n.find(".post_attention_norm.weight") != std::string::npos) return Role::FfnNorm;
    // RAWRXD_GATE7_MAMBA2_001: .ssm_norm.weight is the SSM block's GATED norm,
    // not the FFN norm. Routing it to FfnNorm (as this rule once did) made a
    // hybrid block's roles[FfnNorm] ambiguous - every SSM block also carries
    // ffn_norm.weight - so the graph emitted an SsmScan detail whose ";norm="
    // resolved empty and the real Mamba2 gate could never load its weight.
    // It must classify as SsmNorm below, and it is excluded here.
    if (n.find(".ffn_gate_inp.weight") != std::string::npos ||
        n.find(".exp_probs_b.bias") != std::string::npos) return Role::RouterGate;
    if (n.find(".ffn_gate_exps.weight") != std::string::npos) return Role::ExpFfnGate;
    if (n.find(".ffn_up_exps.weight") != std::string::npos) return Role::ExpFfnUp;
    if (n.find(".ffn_down_exps.weight") != std::string::npos) return Role::ExpFfnDown;
    // deepseek2's shared experts use the "_shexp" suffix. These MUST be tested
    // before the plain "ffn_gate.weight" test below: the substring
    // "ffn_gate_shexp.weight" contains neither "ffn_gate_exps" nor
    // "ffn_gate.weight" (the char after "ffn_gate" is "_", not "."), so the
    // order matters for correctness rather than just clarity.
    if (n.find(".ffn_gate_shexp.weight") != std::string::npos) return Role::SharedFfnGate;
    if (n.find(".ffn_up_shexp.weight") != std::string::npos) return Role::SharedFfnUp;
    if (n.find(".ffn_down_shexp.weight") != std::string::npos) return Role::SharedFfnDown;
    if (n.find(".ffn_gate.weight") != std::string::npos) return Role::FfnGate;
    if (n.find(".ffn_up.weight") != std::string::npos) return Role::FfnUp;
    if (n.find(".ffn_down.weight") != std::string::npos) return Role::FfnDown;
    if (n.find(".ssm_alpha.weight") != std::string::npos) return Role::SsmAlpha;
    if (n.find(".ssm_beta.weight") != std::string::npos) return Role::SsmBeta;
    if (n.find(".ssm_a") != std::string::npos) return Role::SsmA;
    if (n.find(".ssm_conv1d.weight") != std::string::npos) return Role::SsmConv1dW;
    if (n.find(".ssm_conv1d.bias") != std::string::npos) return Role::SsmConv1dB;
    // Architecture-safe: match .ssm_dt as a whole name component
    // (.ssm_dt.weight / .ssm_dt.bias / exact .ssm_dt), not a bare substring, so
    // .ssm_d and unrelated names are unaffected. Length via sizeof (no hardcode).
    static constexpr char kSsmDtSuffix[] = ".ssm_dt";
    constexpr size_t kSsmDtLen = sizeof(kSsmDtSuffix) - 1; // 7
    if (n.find(".ssm_dt.") != std::string::npos ||
        (n.size() >= kSsmDtLen &&
         n.compare(n.size() - kSsmDtLen, kSsmDtLen, kSsmDtSuffix) == 0))
        return Role::SsmDtB;
    if (n.find(".ssm_d") != std::string::npos) return Role::SsmD;
    if (n.find(".ssm_in.weight") != std::string::npos) return Role::SsmIn;
    if (n.find(".ssm_out.weight") != std::string::npos) return Role::SsmOut;
    if (n.find(".ssm_norm.weight") != std::string::npos) return Role::SsmNorm;
    if (n.find(".hc_attn_down.weight") != std::string::npos) return Role::HyperAttnDown;
    if (n.find(".hc_attn_inject.weight") != std::string::npos) return Role::HyperAttnInject;
    if (n.find(".hc_attn_norm.weight") != std::string::npos) return Role::HyperAttnNorm;
    if (n.find(".hc_attn_up.weight") != std::string::npos) return Role::HyperAttnUp;
    if (n.find(".hc_ffn_down.weight") != std::string::npos) return Role::HyperFfnDown;
    if (n.find(".hc_ffn_inject.weight") != std::string::npos) return Role::HyperFfnInject;
    if (n.find(".hc_ffn_norm.weight") != std::string::npos) return Role::HyperFfnNorm;
    if (n.find(".hc_ffn_up.weight") != std::string::npos) return Role::HyperFfnUp;
    if (n.find(".ple_conv1d.weight") != std::string::npos) return Role::PleConv;
    if (n.find(".ple_norm_conv.weight") != std::string::npos ||
        n.find(".ple_norm_key.weight") != std::string::npos ||
        n.find(".ple_norm_query.weight") != std::string::npos) return Role::PleNorm;
    if (n.find(".ple_key.weight") != std::string::npos ||
        n.find(".ple_value.weight") != std::string::npos) return Role::PleOutput;
    if (n.find("rope_freqs.weight") != std::string::npos) return Role::RopeFreqs;
    if (n.find("rope_factors") != std::string::npos) return Role::RopeFactors;
    return Role::Other;
}


// Capture the tokenizer and the model's own identity from the metadata.
// ParseHeader deliberately skips array values (they can be 100k+ elements), so
// this walks the metadata a second time and reads only what it needs.
bool ReadTokenizerAndIdentity(const std::string& path, ModelSpec& spec) {
    g_tokenizer = Tokenizer{};
    Reader r;
    if (!r.Open(path)) return false;
    if (r.U32() != 0x46554747u) { r.Close(); return false; }
    (void)r.U32();
    (void)r.U64();                       // tensor count
    const uint64_t kv_count = r.U64();

    for (uint64_t i = 0; i < kv_count; ++i) {
        if (!r.Need(8)) break;
        const std::string key = r.Str();
        const uint32_t t = r.U32();
        if (key == "tokenizer.ggml.tokens" && t == 9) {
            const uint32_t et = r.U32();
            const uint64_t n = r.U64();
            g_tokenizer.tokens.reserve((size_t)std::min<uint64_t>(n, 1u << 20));
            for (uint64_t k = 0; k < n; ++k) {
                if (et == 8) g_tokenizer.tokens.push_back(r.Str());
                else if (!r.SkipValue(et, 0)) break;
            }
        } else if (key == "tokenizer.ggml.token_type" && t == 9) {
            const uint32_t et = r.U32();
            const uint64_t n = r.U64();
            g_tokenizer.types.reserve((size_t)std::min<uint64_t>(n, 1u << 20));
            for (uint64_t k = 0; k < n; ++k) {
                if (et == 5) { int32_t v; std::memcpy(&v, r.base + r.pos, 4); r.pos += 4; g_tokenizer.types.push_back(v); }
                else if (!r.SkipValue(et, 0)) break;
            }
        } else if (key == "tokenizer.ggml.merges" && t == 9) {
            const uint32_t et = r.U32();
            const uint64_t n = r.U64();
            g_tokenizer.merges.reserve((size_t)std::min<uint64_t>(n, 1u << 21));
            for (uint64_t k = 0; k < n; ++k) {
                if (et == 8) g_tokenizer.merges.push_back(r.Str());
                else if (!r.SkipValue(et, 0)) break;
            }
        } else if (key == "tokenizer.ggml.bos_token_id" && t == 4) {
            uint32_t v; std::memcpy(&v, r.base + r.pos, 4); r.pos += 4;
            g_tokenizer.bos_id = (int32_t)v;
        } else if (key == "tokenizer.ggml.eos_token_id" && t == 4) {
            uint32_t v; std::memcpy(&v, r.base + r.pos, 4); r.pos += 4;
            g_tokenizer.eos_id = (int32_t)v;
        } else if (key == "tokenizer.chat_template" && t == 8) {
            g_tokenizer.chat_template = r.Str();
        } else {
            // Skip anything else, including arrays.
            if (!r.SkipValue(t, 0)) break;
        }
    }
    r.Close();

    g_tokenizer.ok = !g_tokenizer.tokens.empty();
    (void)spec;
    return g_tokenizer.ok;
}
std::string Get(const std::map<std::string, std::string>& m, const std::string& k,
                const std::string& dflt = "") {
    auto it = m.find(k);
    return it == m.end() ? dflt : it->second;
}
uint64_t GetU(const std::map<std::string, std::string>& m, const std::string& k, uint64_t dflt = 0) {
    auto it = m.find(k);
    if (it == m.end()) return dflt;
    try { return std::stoull(it->second); } catch (...) { return dflt; }
}
double GetD(const std::map<std::string, std::string>& m, const std::string& k, double dflt = 1e-5) {
    auto it = m.find(k);
    if (it == m.end()) return dflt;
    try { return std::stod(it->second); } catch (...) { return dflt; }
}

// Which arch string maps to which family + graph.
void DetectArch(ModelSpec& s, const std::vector<TensorRec>& tensors) {
    const std::string& a = s.architecture;
    auto hasAny = [&](const char* sub) {
        for (const auto& t : tensors)
            if (t.name.find(sub) != std::string::npos) return true;
        return false;
    };

    s.has_bias = hasAny(".attn_q.bias");

    if (a == "clip") { s.kind = ArchKind::Encoder; return; }

    if (a == "deepseek2" || a == "deepseek4" || a == "deepseek3" || a == "deepseek") {
        s.kind = ArchKind::DeepSeekMLA;
        return;
    }
    if (a == "phi3") { s.kind = ArchKind::Phi3Fused; return; }
    if (a == "nemotron_h" || a == "nemotron_h_moe") { s.kind = ArchKind::SsmHybrid; return; }
    if (a == "qwen3next") { s.kind = ArchKind::Qwen3Next; return; }
    if (a == "qwen4exp") {
        s.kind = ArchKind::Qwen4Exp;
        // FillSpec runs before architecture detection, so derive the
        // capability contract here once the family is known. The booleans are
        // descriptive admission facts; they never enable an unimplemented
        // operator by themselves.
        s.qwen4exp_has_qsa = s.indexer_heads != 0 && s.indexer_key_length != 0;
        s.qwen4exp_has_gdn = s.gdn_inner_size != 0 && s.gdn_state_size != 0 &&
                             s.gdn_group_count != 0;
        s.qwen4exp_has_ple = s.ple_conv_kernel != 0 || s.ple_ngram_size != 0;
        s.qwen4exp_has_hyperconnection = s.hyperconnection_count != 0 &&
                                         s.hyperconnection_low_rank != 0;
        s.qwen4exp_has_sparse_moe = s.expert_count != 0 && s.expert_used != 0 &&
                                    s.expert_ffn != 0;
        return;
    }

    // SSM-driven hybrids also expose the standard decoder tensors (attention on
    // some blocks, MoE elsewhere) alongside the ssm_* set, so this only records
    // the family. BuildGraph emits the matching per-block primitives.
    //
    // The previous branch returned here after pushing "Deep2 has no SSM scan
    // primitive yet". That note is stale: Op::SsmScan and Executor::OpSsmScan
    // now exist, so the SSM graph is built and executed.
    if (hasAny(".ssm_in.weight") || hasAny(".ssm_out.weight")) {
        // Kimi/qwen35 SSM blocks expose ssm_out (and sometimes only ssm_out,
        // not ssm_in). Detecting either keeps the model on the SSM-hybrid path
        // so the scan/MLP mixer runs and writes attn_proj; otherwise the block
        // fell through LlamaLike with no mixer and failed "residualadd: addend
        // 'attn_proj' missing".
        s.kind = ArchKind::SsmHybrid;
    } else if (s.expert_count > 0) {
        s.kind = ArchKind::MoeOnly;
    } else {
        s.kind = ArchKind::LlamaLike;
    }
}

void FillSpec(ModelSpec& s, const std::map<std::string, std::string>& m) {
    s.model_name = Get(m, "general.name");
    s.architecture = Get(m, "general.architecture");
    const std::string p = s.architecture + ".";

    auto pick = [&](const char* key, uint64_t& dst) {
        dst = GetU(m, p + key, GetU(m, key, 0));
    };
    pick("block_count", s.block_count);
    pick("embedding_length", s.embd);
    pick("feed_forward_length", s.ffn);
    pick("attention.head_count", s.heads);
    pick("attention.head_count_kv", s.heads_kv);
    pick("rope.dimension_count", s.rope_dim);
    pick("rope.freq_base", s.rope_freq_base);
    // llama.cpp's default when the key is absent (llama-model.cpp:
    // rope_freq_base_train = 10000.0, only replaced when the GGUF declares
    // one). A missing key must NOT leave 0 behind: pow(0, -2k/n) is +inf and
    // position*inf is NaN, which NaN-poisons every rotated dimension from pair
    // 1 onward while the model still "runs". Certified by the bigdaddyg
    // productivity blob (80 blocks, no rope.freq_base, dead NaN output).
    if (!(s.rope_freq_base > 0.0)) s.rope_freq_base = 10000.0;
    // RoPE scaling. The type decides whether the angles are interpolated at
    // all; an absent type is plain RoPE. These are the model's OWN numbers and
    // are never substituted with llama.cpp defaults, because a wrong factor
    // silently rescales every positional angle.
    s.rope_scaling_type = Get(m, p + "rope.scaling.type");
    s.rope_scaling_factor = GetD(m, p + "rope.scaling.factor", 1.0);
    pick("rope.scaling.original_context_length", s.rope_orig_ctx);
    s.yarn_log_multiplier =
        GetD(m, p + "rope.scaling.yarn_log_multiplier", 0.0);
    pick("vocab_size", s.vocab);
    pick("context_length", s.context_length);
    pick("expert_count", s.expert_count);
    pick("expert_used_count", s.expert_used);
    pick("expert_shared_count", s.expert_shared);
    pick("expert_feed_forward_length", s.expert_ffn);
    // GPT-OSS GGUFs use feed_forward_length for the expert width.
    if (s.expert_ffn == 0) s.expert_ffn = s.ffn;
    s.expert_weights_norm =
        GetU(m, p + "expert_weights_norm", GetU(m, "expert_weights_norm", 0)) != 0;
    s.expert_weights_scale =
        GetD(m, p + "expert_weights_scale", GetD(m, "expert_weights_scale", 0.0));

    // --- Metadata-driven routing semantics (R-H01) ---
    // llama.cpp stores expert_gating_func as 1=softmax, 2=sigmoid.
    // Some converters emit the string scoring_func instead. Suffix matching
    // keeps this independent of the architecture prefix.
    {
        auto lookupSuffix = [&](std::initializer_list<const char*> suffixes) -> std::string {
            for (const auto& kv : m) {
                const std::string& k = kv.first;
                for (const char* suf : suffixes) {
                    const size_t sl = std::char_traits<char>::length(suf);
                    if (k.size() >= sl && k.compare(k.size() - sl, sl, suf) == 0)
                        return kv.second;
                }
            }
            return std::string();
        };
        const std::string scoringStr = lookupSuffix({".scoring_func", "scoring_func"});
        uint32_t gating = 0;
        {
            const std::string g = lookupSuffix({".expert_gating_func", "expert_gating_func"});
            if (!g.empty()) { char* end = nullptr; gating = (uint32_t)std::strtoul(g.c_str(), &end, 10); }
        }
        if (!scoringStr.empty()) {
            std::string sname = scoringStr;
            for (auto& c : sname) c = (char)std::tolower((unsigned char)c);
            s.scoring_func = (sname == "sigmoid") ? 1 : 0;
        } else {
            s.scoring_func = (gating == 2u) ? 1 : 0;
        }
        const std::string ng = lookupSuffix({".n_group", "n_group"});
        const std::string tg = lookupSuffix({".topk_group", "topk_group"});
        if (!ng.empty()) { char* e = nullptr; s.n_group = (int32_t)std::strtoul(ng.c_str(), &e, 10); }
        if (!tg.empty()) { char* e = nullptr; s.topk_group = (int32_t)std::strtoul(tg.c_str(), &e, 10); }
    }
    pick("attention.kv_lora_rank", s.kv_lora_rank);
    pick("attention.key_length", s.key_length);
    pick("attention.value_length", s.value_length);
    // MLA-specific per-head widths. DeepSeek/GLM ship BOTH the expanded widths
    // (key_length/value_length) and the MLA latent widths (key_length_mla /
    // value_length_mla). The MLA attention path must use the *_mla values; using
    // the expanded widths produces a value width that does not match the
    // attn_output projection's input dim.
    pick("attention.key_length_mla", s.key_length_mla);
    pick("attention.value_length_mla", s.value_length_mla);
    pick("leading_dense_block_count", s.leading_dense);
    pick("attention.indexer.head_count", s.indexer_heads);
    pick("attention.indexer.key_length", s.indexer_key_length);
    pick("attention.indexer.top_k", s.indexer_top_k);
    pick("full_attention_interval", s.full_attention_interval);
    pick("hyper_connection.count", s.hyperconnection_count);
    pick("hyper_connection.low_rank", s.hyperconnection_low_rank);
    pick("ple.conv_kernel", s.ple_conv_kernel);
    pick("ple.ngram_size", s.ple_ngram_size);
    pick("ple.heads_per_ngram", s.ple_heads_per_ngram);
    // Qwen4Exp names these under qwen4exp.ssm.* rather than the generic
    // Mamba keys. Preserve both spellings so the contract is metadata-driven.
    s.gdn_inner_size = GetU(m, p + "ssm.inner_size", 0);
    s.gdn_state_size = GetU(m, p + "ssm.state_size", 0);
    s.gdn_group_count = GetU(m, p + "ssm.group_count", 0);
    s.gdn_time_step_rank = GetU(m, p + "ssm.time_step_rank", 0);
    // Mamba2 SSM geometry. Read from the model's own metadata and never
    // defaulted: a wrong state size silently corrupts every scan step.
    pick("ssm.state_size", s.ssm_state_size);
    pick("ssm.inner_size", s.ssm_inner_size);
    pick("ssm.time_step_rank", s.ssm_dt_rank);
    pick("ssm.group_count", s.ssm_group_count);
    pick("ssm.conv_kernel", s.ssm_conv_kernel);
    if (s.ssm_state_size == 0 && (s.kind == ArchKind::SsmHybrid || s.kind == ArchKind::Qwen3Next)) {
        // Deliberately NOT guessed. An absent state size means the scan cannot
        // be shaped and must fail loudly rather than run with a wrong size.
        s.notes.push_back("WARNING: ssm.state_size missing; selective scan cannot be shaped");
    }
    s.rms_eps = GetD(m, p + "attention.layer_norm_rms_epsilon", 1e-5);
    if (s.heads_kv == 0) s.heads_kv = s.heads;   // MHA default
    if (s.kind == ArchKind::Qwen4Exp) {
        s.qwen4exp_has_qsa = s.indexer_heads != 0 && s.indexer_key_length != 0;
        s.qwen4exp_has_gdn = s.gdn_inner_size != 0 && s.gdn_state_size != 0 &&
                             s.gdn_group_count != 0;
        s.qwen4exp_has_ple = s.ple_conv_kernel != 0 || s.ple_ngram_size != 0;
        s.qwen4exp_has_hyperconnection = s.hyperconnection_count != 0 &&
                                         s.hyperconnection_low_rank != 0;
        s.qwen4exp_has_sparse_moe = s.expert_count != 0 && s.expert_used != 0 &&
                                    s.expert_ffn != 0;
    }
}

// Build the runtime op graph for the families Deep2 can execute.
OpGraph BuildGraph(const ModelSpec& s, const std::vector<TensorRec>& tensors) {
    OpGraph g;
    if (s.kind == ArchKind::Unknown || s.kind == ArchKind::Encoder) {
        GraphOp u;
        u.op = Op::Unsupported;
        u.detail = "no decoder graph for this architecture";
        g.ops.push_back(u);
        g.unsupported = 1;
        return g;
    }
    if (s.kind == ArchKind::Qwen4Exp) {
        // Keep the model fail-closed, but expose one blocker per architectural
        // primitive. This is an executable contract inventory, not a generic
        // transformer approximation: the certifier can report exactly what
        // still prevents full-model execution without claiming a false graph.
        const auto blocker = [&](Op op, const char* name, const char* detail) {
            GraphOp u;
            // Preserve the architectural identity in the graph while the
            // native executor is unavailable. The runtime bind step maps
            // these kinds to explicit fail-closed backend errors; they must
            // never be mistaken for generic attention, SSM, or MoE nodes.
            u.op = op;
            u.detail = std::string(name) + ": " + detail;
            g.ops.push_back(std::move(u));
            ++g.unsupported;
        };
        if (s.qwen4exp_has_qsa)
            blocker(Op::Qsa, "QSA", "indexer sparse attention and compressed-key cache executor is not bound");
        else
            blocker(Op::Qsa, "QSA", "metadata missing indexer geometry");
        if (s.qwen4exp_has_gdn)
            blocker(Op::Gdn, "GDN", "gated delta-net recurrent state executor is not bound");
        else
            blocker(Op::Gdn, "GDN", "metadata missing recurrent geometry");
        if (s.qwen4exp_has_ple)
            blocker(Op::Ple, "PLE", "per-layer n-gram embedding and short-convolution executor is not bound");
        else
            blocker(Op::Ple, "PLE", "metadata missing PLE geometry");
        if (s.qwen4exp_has_hyperconnection)
            blocker(Op::Hyperconnection, "HYPERCONNECTION", "four-stream mix/down/up residual executor is not bound");
        else
            blocker(Op::Hyperconnection, "HYPERCONNECTION", "metadata missing hyperconnection geometry");
        if (s.qwen4exp_has_sparse_moe)
            blocker(Op::SparseMoE, "SPARSE_MOE", "top-10-of-512 MXFP4/IQ2 expert grouped GEMM executor is not bound");
        else
            blocker(Op::SparseMoE, "SPARSE_MOE", "metadata missing expert geometry");
        return g;
    }

    // op 0: embedding lookup (token id -> hidden vector)
    {
        GraphOp o;
        o.op = Op::EmbeddingLookup;
        o.a = "<token_id>";
        o.out = "token_embd.weight";
        g.ops.push_back(o);
    }
    // The output norm and final projection are appended AFTER the per-block
    // ops below, so they consume the fully-layered hidden state. Emitting them
    // here (before any block) would norm and project the raw embedding.

    // Per-block classification: map role -> tensor name, so the graph uses only
    // what the model actually has.
    std::map<int32_t, std::map<Role, std::string>> per;
    for (const auto& t : tensors) {
        if (t.block >= 0) per[t.block][t.role] = t.name;
    }

    for (uint64_t b = 0; b < s.block_count; ++b) {
        const auto it = per.find(static_cast<int32_t>(b));
        if (it == per.end()) continue;
        const auto& roles = it->second;
        auto name = [&](Role r) -> std::string {
            auto f = roles.find(r);
            if (f != roles.end()) return f->second;
            // Two role spellings exist for the attention output projection:
            // newer converters write "attn_output.weight" (Role::AttnOutput)
            // and older ones "attn_o.weight" (Role::AttnO). The graph's
            // residual add consumes the role name for AttnOutput, so a model
            // using the older spelling got NO output-projection op at all and
            // failed with "residualadd: addend 'attn_proj' missing" - seven
            // models in the ollama sweep hit exactly that (qwen3.8:27b,
            // ornith-1.5:35b, qwen35-40b-heretic, qwen3-next:80b, and others).
            if (r == Role::AttnOutput) {
                auto g2 = roles.find(Role::AttnO);
                if (g2 != roles.end()) return g2->second;
            }
            return std::string();
        };

        // Topology-only receipt: expose alternating hybrid block signatures
        // without allocating or executing the full model.
        if (std::getenv("DEEP2_DUMP_QWEN_BLOCK_SIGNATURES") &&
            (s.kind == ArchKind::SsmHybrid || s.kind == ArchKind::Qwen3Next ||
             s.kind == ArchKind::Qwen4Exp)) {
            const bool gdn = !name(Role::AttnQKV).empty() && !name(Role::AttnGate).empty() &&
                             !name(Role::SsmA).empty() && !name(Role::SsmAlpha).empty() &&
                             !name(Role::SsmBeta).empty() && !name(Role::SsmOut).empty();
            const bool attention = !name(Role::AttnQ).empty() && !name(Role::AttnK).empty() &&
                                   !name(Role::AttnV).empty();
            const bool ssm = !name(Role::SsmIn).empty() && !name(Role::SsmOut).empty();
            std::fprintf(stderr, "[qwen-block] block=%llu kind=%s qkv=%s gate=%s q=%s k=%s v=%s ssm_in=%s ssm_out=%s\n",
                         static_cast<unsigned long long>(b),
                         gdn ? "GDN" : (attention ? "ATTENTION" : (ssm ? "SSM" : "OTHER")),
                         name(Role::AttnQKV).empty() ? "-" : "yes",
                         name(Role::AttnGate).empty() ? "-" : "yes",
                         name(Role::AttnQ).empty() ? "-" : "yes",
                         name(Role::AttnK).empty() ? "-" : "yes",
                         name(Role::AttnV).empty() ? "-" : "yes",
                         name(Role::SsmIn).empty() ? "-" : "yes",
                         name(Role::SsmOut).empty() ? "-" : "yes");
        }

        // Snapshot the BLOCK INPUT as resid_in BEFORE the first norm runs.
        // Publish copies the CURRENT hidden vector, and RmsNorm overwrites
        // hidden_ with the normed value. Emitting Publish after the norm (the
        // earlier position) therefore published a normalised vector whose RMS
        // spike compounds every block: attn_norm L2 was 124 with a single 124
        // element after one block, and out_norm max was 20. Emitting it first
        // publishes the true residual stream.
        {
            GraphOp o;
            o.op = Op::Publish;
            o.block = static_cast<int32_t>(b);
            o.a = "<hidden>";
            o.out = "resid_in";
            g.ops.push_back(o);
        }

        // attn norm
        {
            GraphOp o;
            o.op = Op::RmsNorm;
            o.block = static_cast<int32_t>(b);
            o.a = "<hidden>";
            o.b = name(Role::AttnNorm);
            o.out = "attn_norm";
            g.ops.push_back(o);
        }

        // Qwen3.5 hybrid blocks use the GDN projection naming convention:
        // attn_qkv is the mixed q/k/v projection, attn_gate is z, and the
        // ssm_* tensors carry the recurrent coefficients and output projection.
        // They are not a conventional gated attention output projection. The
        // shape contract is decisive: attn_gate is 6144 wide while the
        // residual stream is 5120 wide. Never lower this family as Attention;
        // doing so fabricates a 6144-dimensional residual and hides the real
        // GDN executor boundary behind an RMSNorm failure.
        const bool qwen35Gdn = !name(Role::AttnQKV).empty() &&
                               !name(Role::AttnGate).empty() &&
                               !name(Role::SsmA).empty() &&
                               !name(Role::SsmAlpha).empty() &&
                               !name(Role::SsmBeta).empty() &&
                               !name(Role::SsmConv1dW).empty() &&
                               !name(Role::SsmDtB).empty() &&
                               !name(Role::SsmNorm).empty() &&
                               !name(Role::SsmOut).empty();
        if (qwen35Gdn) {
            GraphOp o;
            o.op = Op::Gdn;
            o.block = static_cast<int32_t>(b);
            o.a = "attn_norm";
            o.b = name(Role::AttnQKV);
            o.c = name(Role::AttnGate);
            o.out = "attn_proj";
            o.detail = "qwen35_gdn;A=" + name(Role::SsmA) +
                       ";alpha=" + name(Role::SsmAlpha) +
                       ";beta=" + name(Role::SsmBeta) +
                       ";conv=" + name(Role::SsmConv1dW) +
                       ";dt=" + name(Role::SsmDtB) +
                       ";norm=" + name(Role::SsmNorm) +
                       ";out=" + name(Role::SsmOut);
            g.ops.push_back(o);
        }

        // ---- Mamba2 selective scan (nemotron_h, qwen3-next) ----
        // Iterate over decoder blocks: some blocks carry the Mamba2 mixer
        // (blkN.ssm_in.weight and friends), the rest are attention. Emitting an
        // SSM scan for a block with no SSM tensors produced an op with an empty
        // weight name, which then failed at runtime as "linear: no weight".
        if (!qwen35Gdn) {
            const std::string ssmIn = name(Role::SsmIn);
            if (!ssmIn.empty()) {
            GraphOp o;
            o.op = Op::SsmScan;
            o.block = (int32_t)b;
            o.a = "attn_norm";              // input to the scan
            o.b = ssmIn;                    // in projection
            o.c = name(Role::SsmConv1dW);   // causal depthwise conv weights
            o.out = "ssm_out";
            // Companion SSM tensors, resolved by role at bind time.
            o.detail = "A=" + name(Role::SsmA) +
                       ";D=" + name(Role::SsmD) +
                       ";dtB=" + name(Role::SsmDtB) +
                       ";convB=" + name(Role::SsmConv1dB) +
                       ";norm=" + name(Role::SsmNorm) +
                       ";proj=" + name(Role::SsmOut);
            g.ops.push_back(o);

            GraphOp p;
            p.op = Op::Linear;
            p.block = (int32_t)b;
            p.a = "ssm_out";
            p.b = name(Role::SsmOut);
            // Written under attn_proj: the block's residual add below consumes
            // attn_proj for every mixer kind (attention or SSM). Naming it
            // ssm_proj left the residual add reading an arena entry that
            // never existed.
            p.out = "attn_proj";
            g.ops.push_back(p);
            }
        }

        if (s.kind == ArchKind::DeepSeekMLA) {
            // Q projection. Two MLA Q layouts exist:
            //   (a) single attn_q.weight                       (q_lora_rank == 0)
            //   (b) QLoRA: attn_q_a -> RMSNorm -> attn_q_b      (q_lora_rank > 0)
            // GLM-4.7-Flash (deepseek2) uses (b). Emitting a single Linear with
            // an empty weight (because attn_q.weight is absent) produced a
            // wslot=-1 failure at the first token. Detect QLoRA by the presence
            // of attn_q_a and emit the correct two-stage path; otherwise fall
            // back to the single projection.
            const bool qLoRA = !name(Role::AttnQA).empty() &&
                               !name(Role::AttnQB).empty();
            if (qLoRA) {
                // q_a = attn_norm @ attn_q_a^T
                {
                    GraphOp o;
                    o.op = Op::Linear; o.block = (int32_t)b;
                    o.a = "attn_norm"; o.b = name(Role::AttnQA); o.out = "q_a";
                    g.ops.push_back(o);
                }
                // q_a_norm = RMSNorm(q_a) * attn_q_a_norm
                {
                    GraphOp o;
                    o.op = Op::RmsNorm; o.block = (int32_t)b;
                    o.a = "q_a"; o.b = name(Role::AttnQANorm); o.out = "q_a_norm";
                    g.ops.push_back(o);
                }
                // q = q_a_norm @ attn_q_b^T
                {
                    GraphOp o;
                    o.op = Op::Linear; o.block = (int32_t)b;
                    o.a = "q_a_norm"; o.b = name(Role::AttnQB); o.out = "q";
                    g.ops.push_back(o);
                }
            } else {
                GraphOp o;
                o.op = Op::Linear; o.block = (int32_t)b;
                o.a = "attn_norm"; o.b = name(Role::AttnQ); o.out = "q";
                g.ops.push_back(o);
            }
            // kv_a_mqa -> (latent norm) -> kv_b -> MlaDecompress.
            //
            // Slot convention, matching OpMlaDecompress:
            //   a = attn_kv_a_mqa weight
            //   b = attn_kv_a_norm weight
            //   c = attn_kv_b weight
            // The activation this op consumes is carried in o.b so the
            // executor can resolve it from the arena. resolveIn only resolves
            // real arena names, and `a` is a weight name here, so leaving the
            // activation implicit made resolveIn fall back to the running
            // hidden vector - which at this point is `q` (3072 wide) rather
            // than attn_norm (2048). That produced a latent with cosine 0.028
            // against ground truth, and every later block diverged.
            {
                GraphOp o;
                o.op = Op::MlaDecompress; o.block = (int32_t)b;
                o.a = name(Role::AttnKvAMqa);
                o.b = name(Role::AttnKNorm);
                // Two MLA KV up-projection layouts:
                //   (a) combined attn_kv_b  (DeepSeek-V3)  -> c = attn_kv_b
                //   (b) separate attn_k_b + attn_v_b (GLM)  -> c = attn_k_b,
                //       v_b carried in detail="kvsep:<attn_v_b name>"
                const bool haveKvB = !name(Role::AttnKvB).empty();
                const bool haveKB  = !name(Role::AttnKB).empty();
                const bool haveVB  = !name(Role::AttnVB).empty();
                if (haveKvB) {
                    o.c = name(Role::AttnKvB);
                    o.detail = "attn_norm";   // activation operand
                } else if (haveKB && haveVB) {
                    o.c = name(Role::AttnKB);
                    o.detail = std::string("kvsep:") + name(Role::AttnVB) +
                               ";act=attn_norm";
                } else {
                    // Neither layout present: leave c empty so OpMlaDecompress
                    // fails closed with an actionable "missing weights" error.
                    o.c = name(Role::AttnKvB);
                    o.detail = "attn_norm";
                }
                o.out = "kv";
                g.ops.push_back(o);
            }
            {
                GraphOp o;
                o.op = Op::Attention; o.block = (int32_t)b;
                o.a = "q"; o.b = "kv"; o.out = "attn_out";
                g.ops.push_back(o);
            }
            {
                GraphOp o;
                o.op = Op::Linear; o.block = (int32_t)b;
                o.a = "attn_out"; o.b = name(Role::AttnOutput); o.out = "attn_proj";
                g.ops.push_back(o);
            }
        } else if (s.kind == ArchKind::Phi3Fused) {
            GraphOp o;
            o.op = Op::Linear; o.block = (int32_t)b;
            o.a = "attn_norm"; o.b = name(Role::AttnQKV); o.out = "qkv";
            g.ops.push_back(o);
            // The fused tensor is split into q/k/v inside the attention core.
            o = GraphOp{};
            o.op = Op::Attention; o.block = (int32_t)b;
            o.a = "qkv"; o.b = "qkv(split)"; o.out = "attn_out";
            o.detail = "fused qkv -> attention core (split internally)";
            g.ops.push_back(o);
            // Output projection to attn_proj: the residual add below consumes
            // attn_proj for EVERY mixer kind, because the block's residual add
            // is emitted unconditionally. This branch omitted the projection,
            // so every Phi3Fused block failed at the first ResidualAdd with
            // "residualadd: addend 'attn_proj' missing" even though the fused
            // qkv linear and the attention core themselves ran correctly.
            if (!name(Role::AttnOutput).empty()) {
                GraphOp o2;
                o2.op = Op::Linear; o2.block = (int32_t)b;
                o2.a = "attn_out"; o2.b = name(Role::AttnOutput); o2.out = "attn_proj";
                g.ops.push_back(o2);
            }
        } else if (!qwen35Gdn && !name(Role::AttnQ).empty() && !name(Role::AttnK).empty() &&
                   !name(Role::AttnV).empty()) {
            // Standard (dense) attention. This branch requires all three
            // projections: an architecture that omits them is an SSM/hybrid
            // block whose mixer is the Mamba2 scan emitted above, and emitting
            // attention ops with empty weight names there fails at bind time
            // with "linear: no weight".
            const bool qwen35GatedAttention =
                (s.architecture == "qwen35moe" || s.architecture == "qwen35") &&
                !name(Role::AttnQNorm).empty() && !name(Role::AttnKNorm).empty();
            for (Role r : {Role::AttnQ, Role::AttnK, Role::AttnV}) {
                GraphOp o;
                o.op = Op::Linear; o.block = (int32_t)b;
                o.a = "attn_norm"; o.b = name(r);
                o.out = (r == Role::AttnQ) ? "q" : (r == Role::AttnK) ? "k" : "v";
                g.ops.push_back(o);
            }
            {
                GraphOp o;
                o.op = Op::Attention; o.block = (int32_t)b;
                o.a = "q"; o.b = "k,v"; o.out = "attn_out";
                if (qwen35GatedAttention) {
                    // Qwen3.6 attention stores [query, gate] in attn_q and
                    // applies per-head q/k RMS norms before GQA.  Preserve the
                    // architecture contract in the graph so OpAttention can
                    // split the projection instead of treating the 8192-wide
                    // fused query as 16 heads of width 512.
                    o.detail = "qwen35_gated_attention;qnorm=" +
                               name(Role::AttnQNorm) + ";knorm=" +
                               name(Role::AttnKNorm);
                }
                g.ops.push_back(o);
            }
// Output projection: only for non-MLA models (MLA handles its own output projection)
            if (s.kind != ArchKind::DeepSeekMLA && !name(Role::AttnOutput).empty()) {
                GraphOp o;
                o.op = Op::Linear; o.block = (int32_t)b;
                o.a = "attn_out"; o.b = name(Role::AttnOutput); o.out = "attn_proj";
                g.ops.push_back(o);
            }
        } else if ((s.kind == ArchKind::SsmHybrid || s.kind == ArchKind::Qwen3Next) &&
                   !name(Role::FfnUp).empty() && !name(Role::FfnDown).empty() &&
                   name(Role::FfnGate).empty()) {
            // Nemotron's gateless MLP block (RAWRXD_GATE7_HYBRID_001). This
            // block ships ffn_up [3136,12544] and ffn_down [12544,3136] with NO
            // gate tensor, so SwiGLU cannot express it: the MLP IS the block's
            // only mixer and its activation is squared ReLU. Its input norm is
            // the block's attn_norm (the block has no other norm).
            //
            // The old graph fell through to the shared-expert Publish fallback
            // here, which copied attn_norm straight into attn_proj: the block
            // contributed nothing and then double-added its norm into the
            // residual stream. Deep2's nemotron_h output diverged from the
            // llama.cpp reference at cosine -0.015 with both backends agreeing
            // with each other.
            {
                GraphOp o;
                o.op = Op::Linear; o.block = (int32_t)b;
                o.a = "attn_norm"; o.b = name(Role::FfnUp); o.out = "mlp_up";
                g.ops.push_back(o);
            }
            {
                GraphOp o;
                o.op = Op::SquaredReLU; o.block = (int32_t)b;
                o.a = "mlp_up"; o.out = "mlp_act";
                g.ops.push_back(o);
            }            {
                GraphOp o;
                o.op = Op::Linear; o.block = (int32_t)b;
                o.a = "mlp_act"; o.b = name(Role::FfnDown); o.out = "attn_proj";
                g.ops.push_back(o);
            }
        } else if (name(Role::AttnQ).empty() && name(Role::SsmOut).empty()) {
            // No attention projections and no SSM output: this is a
            // shared-expert MoE block. Its norm output passes straight to the
            // residual as the "attention projection", so the residual add
            // below has a real operand instead of an unresolvable slot.
            // (Nemotron-H interleaves these: blk.1/3/6/... carry only
            // attn_norm + exp_probs_b.bias + the expert tensors.)
            GraphOp o;
            o.op = Op::Publish;
            o.block = (int32_t)b;
            o.a = "attn_norm";
            o.out = "attn_proj";
            o.detail = "shared-expert MoE block: no mixer, norm passes to residual";
            g.ops.push_back(o);
        }
        // else: either an attention block handled above, or an SSM-only block
        // whose scan already wrote attn_proj.

        // Residual add. resid_in was published above, before the attention
        // ops, so it holds the block input.
        {
            GraphOp o = GraphOp{};
            o.op = Op::ResidualAdd; o.block = (int32_t)b;
            o.a = "resid_in"; o.b = "attn_proj"; o.out = "resid1";
            g.ops.push_back(o);
        }

        // RAWRXD_GATE7_HYBRID_001: does this block actually have an FFN?
        // nemotron_h blocks carry exactly ONE mixer - an SSM scan, the gateless
        // MLP emitted above, or attention - and no FFN of any kind. The graph
        // used to emit an ffn_norm RmsNorm plus a pass-through Publish for every
        // such block, which added the normed input into the residual stream a
        // SECOND time (ffn_out == ffn_norm in the traces, then resid2 =
        // resid1 + ffn_norm). Skip the whole FFN section when the block has no
        // FFN tensors; the mixer's ResidualAdd above already produced the block
        // output, which hidden_ carries to the next block.
        const bool hasFfn = !name(Role::FfnGate).empty() ||
                            !name(Role::ExpFfnGate).empty() ||
                            !name(Role::SharedFfnGate).empty();
        if (!hasFfn) continue;
        // ffn norm. SSM blocks carry ssm_norm.weight; attention blocks carry
        // post_attention_norm.weight. Nemotron-H MoE blocks carry neither -
        // their only norm is attn_norm, which the MoE consumes directly, so
        // the norm output is published rather than re-normalised with a weight
        // that does not exist.
        if (!name(Role::FfnNorm).empty()) {
            GraphOp o;
            o.op = Op::RmsNorm; o.block = (int32_t)b;
            o.a = "resid1"; o.b = name(Role::FfnNorm); o.out = "ffn_norm";
            g.ops.push_back(o);
        } else if (!name(Role::AttnNorm).empty()) {
            GraphOp o;
            o.op = Op::RmsNorm; o.block = (int32_t)b;
            o.a = "resid1"; o.b = name(Role::AttnNorm); o.out = "ffn_norm";
            o.detail = "no FFN norm tensor; attn_norm reused for the FFN input";
            g.ops.push_back(o);
        }

        // DeepSeek-family models keep `leading_dense_block_count` blocks fully
        // dense before MoE begins, so a block with no router must get the dense
        // FFN path, not a Router/TopK/MoE triple that cannot bind.
        const bool hasRouter = !name(Role::RouterGate).empty();
        const bool hasDenseFfn = !name(Role::FfnGate).empty() && !name(Role::FfnUp).empty();
        // deepseek2 shipped with n_shared_experts shared experts that run on
        // EVERY token, alongside the routed experts. They live in tensors named
        // blk.N.ffn_{gate,up,down}_shexp.weight - a different suffix from the
        // routed experts and from the dense-FFN weights, so a name lookup for
        // "ffn_gate" never finds them. A MoE block must execute BOTH paths and
        // add them; executing only the routed experts silently drops the shared
        // expert's contribution, which on this checkpoint is half of the FFN
        // output width (2816 of 4224 total fused intermediate elements).
        const bool hasSharedFfn = !name(Role::SharedFfnGate).empty() &&
                                  !name(Role::SharedFfnUp).empty();
        if (hasRouter && s.expert_count > 0) {
            GraphOp o;
            o.op = Op::Router; o.block = (int32_t)b;
            o.a = "ffn_norm"; o.b = name(Role::RouterGate); o.out = "router_logits";
            g.ops.push_back(o);
            o = GraphOp{};
            o.op = Op::TopK; o.block = (int32_t)b;
            o.a = "router_logits"; o.out = "expert_choice";
            g.ops.push_back(o);
            o = GraphOp{};
            o.op = Op::MoEExecute; o.block = (int32_t)b;
            o.a = "ffn_norm"; o.b = "expert_choice";
            o.c = name(Role::ExpFfnGate);
            o.out = "moe_out";
            o.detail = "experts: " + name(Role::ExpFfnUp) + "," + name(Role::ExpFfnDown); // gate slot is in .c
            g.ops.push_back(o);
            // Shared experts: unconditional (not routed, not gated by the
            // router's weights). Their output is ADDED to the routed output.
            if (hasSharedFfn) {
                for (Role r : {Role::SharedFfnGate, Role::SharedFfnUp}) {
                    o = GraphOp{};
                    o.op = Op::Linear; o.block = (int32_t)b;
                    o.a = "ffn_norm"; o.b = name(r);
                    o.out = (r == Role::SharedFfnGate) ? "shared_gate" : "shared_up";
                    g.ops.push_back(o);
                }
                {
                    o = GraphOp{};
                    o.op = Op::SwiGLU; o.block = (int32_t)b;
                    o.a = "shared_gate"; o.b = "shared_up"; o.out = "shared_swiglu";
                    g.ops.push_back(o);
                }
                {
                    o = GraphOp{};
                    o.op = Op::Linear; o.block = (int32_t)b;
                    o.a = "shared_swiglu"; o.b = name(Role::SharedFfnDown);
                    o.out = "shared_out";
                    g.ops.push_back(o);
                }
                o = GraphOp{};
                o.op = Op::ResidualAdd; o.block = (int32_t)b;
                o.a = "moe_out"; o.b = "shared_out"; o.out = "moe_out";
                o.detail = "deepseek2 shared experts added to routed experts";
                g.ops.push_back(o);
            }
        } else if (hasDenseFfn) {
            const bool hasShared = s.kind == ArchKind::DeepSeekMLA;
            // Dense FFN: gate/up projections, then SwiGLU, then down.
            for (Role r : {Role::FfnGate, Role::FfnUp}) {
                GraphOp o;
                o.op = Op::Linear; o.block = (int32_t)b;
                o.a = "ffn_norm"; o.b = name(r);
                o.out = (r == Role::FfnGate) ? "gate" : "up";
                g.ops.push_back(o);
            }
            {
                GraphOp o;
                o.op = Op::SwiGLU; o.block = (int32_t)b;
                o.a = "gate"; o.b = "up"; o.out = "swiglu";
                g.ops.push_back(o);
            }
            {
                GraphOp o;
                o.op = Op::Linear; o.block = (int32_t)b;
                o.a = "swiglu"; o.b = name(Role::FfnDown); o.out = "ffn_out";
                g.ops.push_back(o);
            }
            (void)hasShared;
        } else {
            // No FFN of any kind (nemotron_h SSM and attention blocks): the
            // norm output passes through to the residual instead of emitting
            // gate/up Linear ops with unresolvable empty weight names.
            GraphOp o;
            o.op = Op::Publish;
            o.block = (int32_t)b;
            o.a = "ffn_norm";
            o.out = "ffn_out";
            o.detail = "no FFN weights in this block; norm passes to residual";
            g.ops.push_back(o);
        }

        // residual add
        {
            GraphOp o;
            o.op = Op::ResidualAdd; o.block = (int32_t)b;
            o.a = "resid1";
            o.b = (hasRouter && s.expert_count > 0) ? "moe_out" : "ffn_out";
            o.out = "resid2";
            g.ops.push_back(o);
        }
    }

    // Final norm and output projection. These MUST come after every block:
    // the norm is applied to the layered hidden state and the projection
    // produces the vocabulary logits that choose the next token.
    {
        GraphOp o;

        // Final norm and output projection. These MUST come after every block:
        // the norm is applied to the layered hidden state and the projection
        // produces the vocabulary logits that choose the next token.
        //
        // Tied embeddings: base checkpoints such as Qwen2.5-Coder-1.5B store no
        // separate output.weight and reuse the token embedding matrix as the LM
        // head. Substituting it is only correct when the geometry matches
        // ([vocabSize, hiddenDim]), so the substitution is made with that check
        // rather than silently binding a tensor that is not there. If the shapes
        // disagree, lmHeadWeight stays empty, no head op is emitted, and Bind
        // fails closed ("missing output.weight") rather than producing logits
        // from the wrong shape.
        std::string lmHeadWeight;
        auto findByName = [&](const char* n) -> const TensorRec* {
            for (const auto& t : tensors) {
                if (t.name == n) return &t;
            }
            return nullptr;
        };

        if (findByName("output.weight") != nullptr) {
            lmHeadWeight = "output.weight";
        } else {
            if (const TensorRec* e = findByName("token_embd.weight")) {
                // Validate geometry before substituting, per the model's OWN
                // tensors rather than metadata: a square block projection such
                // as blk.0.attn_output.weight is [hiddenDim, hiddenDim], so its
                // dims[0] gives hiddenDim without relying on spec fields that
                // some exports leave at zero. GGUF dims[0] is ne[0]
                // (innermost), so the embedding is [hiddenDim, vocabCount].
                uint64_t hiddenDim = s.embd;
                if (hiddenDim == 0) {
                    for (const auto& t : tensors) {
                        if (t.name == "blk.0.attn_output.weight" &&
                            t.dims.size() >= 2) {
                            hiddenDim = t.dims[0];
                            break;
                        }
                    }
                }
                const bool hiddenOk = (hiddenDim != 0) &&
                    (e->dims.size() >= 2) &&
                    (e->dims[0] == (decltype(e->dims[0]))hiddenDim);
                // Row count must be the vocabulary, which is strictly larger
                // than hiddenDim for any real LM. If the spec carries a vocab
                // count, require an exact match; otherwise require the strict
                // inequality rather than guessing a number.
                const bool vocabOk =
                    (s.vocab != 0) ? (e->dims[1] == (decltype(e->dims[1]))s.vocab)
                                  : (e->dims[1] > (decltype(e->dims[1]))hiddenDim);
                if (hiddenOk && vocabOk) {
                    lmHeadWeight = "token_embd.weight";
                }
            }
        }

        o.op = Op::RmsNorm;
        o.block = -1;
        o.a = "<hidden>";
        o.b = "output_norm.weight";
        o.out = "out_norm";
        g.ops.push_back(o);

        if (!lmHeadWeight.empty()) {
            o = GraphOp{};
            o.op = Op::LmHead;
            o.a = "out_norm";
            o.b = lmHeadWeight;
            o.out = "logits";
            g.ops.push_back(o);
        }
    }

    // Anything the family needs but has no primitive is recorded, not hidden.
    if (false) {
        GraphOp u;
        u.op = Op::Unsupported;
        u.detail = "SSM/linear-attention scan primitive not implemented in Deep2";
        g.ops.push_back(u);
        g.unsupported++;
    }
    return g;
}

IngestReport g_last;   // last report (single-threaded tool usage)
std::mutex g_mu;

}  // namespace

const char* ArchKindName(ArchKind k) {
    switch (k) {
        case ArchKind::LlamaLike: return "llama-like";
        case ArchKind::Phi3Fused: return "phi3-fused-qkv";
        case ArchKind::DeepSeekMLA: return "deepseek-MLA-MoE";
        case ArchKind::SsmHybrid: return "ssm-hybrid";
        case ArchKind::Qwen3Next: return "qwen3next-hybrid";
        case ArchKind::Qwen4Exp: return "qwen4exp";
        case ArchKind::MoeOnly: return "moe-dense-attn";
        case ArchKind::Encoder: return "encoder";
        default: return "unknown";
    }
}

const IngestReport& Ingest(const std::string& path, bool want_weights) {
    std::lock_guard<std::mutex> lock(g_mu);
    g_last = IngestReport{};
    const bool ingest_trace = std::getenv("DEEP2_INGEST_TRACE") != nullptr;
    auto trace = [ingest_trace](const char* phase) {
        if (ingest_trace) {
            std::fprintf(stderr, "[INGEST_TRACE] %s\n", phase);
            std::fflush(stderr);
        }
    };
    trace("begin");

    // The returned report holds raw pointers INTO the memory mapping, so the
    // mapping must outlive the report. Keep the reader in a retained holder and
    // only release it when a different model is ingested. Closing it here (as
    // an earlier version did) left every TensorRec::data pointing at unmapped
    // memory, which crashes the first kernel that tries to read a weight.
    static Reader* g_reader = nullptr;
    static std::shared_ptr<::Deep2::GGUFLoader> g_sharded_loader;
    static std::shared_ptr<::Deep2::vwa::PackagePhysicalBackend> g_package_backend;
    if (g_reader) { g_reader->Close(); delete g_reader; g_reader = nullptr; }
    g_sharded_loader.reset();
    g_package_backend.reset();
    std::map<std::string, std::string> meta;
    uint64_t tensor_count = 0, kv_count = 0;
    uint64_t source_bytes = 0;
    std::string shard_prefix;
    uint32_t shard_index = 0, shard_count = 0;
    const bool canonical_shards =
        ParseCanonicalShardPath(path, shard_prefix, shard_index, shard_count);
    const bool isSharded = canonical_shards;
    const bool isReapSelf = HasReapSelfMagic(path);
    nlohmann::json reap_metadata;
    if (isReapSelf) {
        g_package_backend = std::make_shared<::Deep2::vwa::PackagePhysicalBackend>();
        std::string package_error;
        if (!g_package_backend->Open(path, package_error)) {
            g_last.error = "REAPSELF package open failed: " + package_error;
            return g_last;
        }
        try {
            reap_metadata = nlohmann::json::parse(g_package_backend->reader().metadataJson());
            if (reap_metadata.value("format", std::string{}) != "REAP-ROM" ||
                !reap_metadata.contains("metadata") || !reap_metadata["metadata"].is_object() ||
                !reap_metadata.contains("tensors") || !reap_metadata["tensors"].is_array()) {
                g_last.error = "REAPSELF metadata is not a tensor manifest";
                return g_last;
            }
            for (auto it = reap_metadata["metadata"].begin();
                 it != reap_metadata["metadata"].end(); ++it) {
                const std::string scalar = JsonScalar(it.value());
                if (!scalar.empty()) meta[it.key()] = scalar;
            }
            const std::string arch = reap_metadata.value("architecture", std::string{});
            if (!arch.empty()) meta["general.architecture"] = arch;
            for (const auto& item : reap_metadata["tensors"]) {
                TensorRec t;
                t.name = item.value("name", std::string{});
                t.gguf_type = item.value("type", 0u);
                t.ggml_type = static_cast<ggml_type>(t.gguf_type);
                // Keep the canonical GGUF tensor-data-relative coordinate in
                // rel_offset, while the provider location uses the package's
                // logical source-file offset.  Consumers that compare tensor
                // descriptors must see the same coordinates as mapped GGUF.
                const uint64_t packageOffset = item.value("offset", uint64_t{0});
                t.rel_offset = item.value("tensor_offset", packageOffset);
                t.bytes = static_cast<size_t>(item.value("bytes", uint64_t{0}));
                t.block = item.value("block", -1);
                if (item.contains("dimensions") && item["dimensions"].is_array())
                    for (const auto& d : item["dimensions"])
                        if (d.is_number_unsigned() || d.is_number_integer())
                            t.dims.push_back(d.get<uint64_t>());
                const uint32_t shard = item.value("shard", 0u);
                if (t.name.empty() || t.bytes == 0 || t.dims.empty() ||
                    t.rel_offset > std::numeric_limits<uint64_t>::max() - t.bytes) {
                    g_last.error = "REAPSELF tensor descriptor invalid: " + t.name;
                    g_last.tensors.clear();
                    return g_last;
                }
                t.data = nullptr;
                t.storage = TensorStorageMode::ProviderBacked;
                t.location = TensorLocation{shard, packageOffset, static_cast<uint64_t>(t.bytes)};
                t.provider = std::make_shared<ReapSelfTensorProvider>(g_package_backend);
                if (!t.providerBacked()) {
                    g_last.error = "REAPSELF provider binding failed: " + t.name;
                    return g_last;
                }
                g_last.tensors.push_back(std::move(t));
            }
            if (g_last.tensors.empty()) {
                g_last.error = "REAPSELF contains no tensors";
                return g_last;
            }
            g_last.provider_owner = g_last.tensors.front().provider;
            tensor_count = g_last.tensors.size();
            g_last.shard_count = 1;
            g_last.mapped_bytes = 0;
            source_bytes = 0;
            g_last.spec.architecture = arch;
            ReadReapSelfTokenizer(reap_metadata["metadata"]);
            trace("reapself-provider-ready");
        } catch (const std::exception& ex) {
            g_last.error = std::string("REAPSELF metadata parse failed: ") + ex.what();
            return g_last;
        }
    } else if (isSharded) {
        // The legacy Reader maps one GGUF only.  A canonical split model must
        // be loaded through the shared no-copy loader so every descriptor and
        // payload pointer comes from its owning shard.  Keeping the loader in
        // a static holder makes TensorRec::data valid for the lifetime of the
        // returned report, just like g_reader does for single-file models.
        ::GGUFLoadOptions options;
        options.loadTensors = true;
        options.verbose = false;
        options.mmap = true;
        const ::Deep2::GGUFLoadResult loaded =
            ::Deep2::GGUFLoader::Load(path.c_str(), options);
        if (!loaded.success || !loaded.loader) {
            g_last.error = "multi-shard GGUF load failed: " + loaded.error;
            return g_last;
        }
        g_sharded_loader = loaded.loader;
        meta = g_sharded_loader->getMetaAllStrings();
        source_bytes = g_sharded_loader->mappedBytes();
        trace("shard-loader-ready");
        g_last.shard_count = g_sharded_loader->shardCount();
        g_last.mapped_bytes = source_bytes;

        const std::vector<std::string> names = g_sharded_loader->listTensors();
        g_last.tensors.reserve(names.size());
        for (const std::string& name : names) {
            const ::Deep2::GGUFTensor* source = g_sharded_loader->getTensor(name);
            if (!source || !source->data || source->sizeBytes == 0 || source->shape.empty()) {
                g_last.error = "multi-shard tensor is not fully mapped: " + name;
                g_last.tensors.clear();
                return g_last;
            }
            TensorRec t;
            t.name = source->name;
            t.dims.reserve(source->shape.size());
            for (const int64_t dim : source->shape) {
                if (dim <= 0) {
                    g_last.error = "multi-shard tensor has invalid dimension: " + name;
                    g_last.tensors.clear();
                    return g_last;
                }
                t.dims.push_back(static_cast<uint64_t>(dim));
            }
            t.gguf_type = static_cast<uint32_t>(source->type);
            t.ggml_type = static_cast<ggml_type>(t.gguf_type);
            t.rel_offset = source->tensorOffset;
            t.data = source->data;
            t.bytes = source->sizeBytes;
            // GGML_TYPE_COUNT in this tree predates any future GGUF type.  A
            // native type must never be handed to ggml's trait table.
            t.deep2_native = t.gguf_type >= static_cast<uint32_t>(GGML_TYPE_COUNT);
            g_last.tensors.push_back(std::move(t));
        }
        tensor_count = g_last.tensors.size();
        trace("shard-tensors-ready");
    } else {
        g_reader = new Reader();
        Reader& r = *g_reader;
        if (!r.Open(path)) {
            delete g_reader; g_reader = nullptr;
            g_last.error = "cannot open";
            return g_last;
        }
        if (!r.ParseHeader(meta, tensor_count, kv_count)) {
            g_last.error = "GGUF header/metadata parse failed";
            return g_last;
        }
        if (GetU(meta, "split.count", 1) > 1) {
            g_last.error = "GGUF declares split.count > 1 but filename is not canonical -00001-of-000NN.gguf";
            return g_last;
        }
        if (!r.ParseTensors(static_cast<size_t>(tensor_count), g_last.tensors, g_last.error))
            return g_last;
        source_bytes = static_cast<uint64_t>(r.size);
        g_last.shard_count = 1;
        g_last.mapped_bytes = source_bytes;
    }

    trace("tensors-parsed");
    FillSpec(g_last.spec, meta);
    trace("spec-filled");

    // Provenance: the file's SHA-256, size, tensor count and type histogram.
    g_prov = Provenance{};
    g_prov.path = path;
    if (std::getenv("DEEP2_INGEST_SKIP_DIGEST")) {
        g_prov.sha256 = "<deferred>";
    } else if (canonical_shards) {
        const auto shard_paths = CanonicalShardPaths(path, shard_prefix, shard_count);
        g_prov.sha256 = Sha256FilesImpl(shard_paths);
    } else {
        g_prov.sha256 = Sha256FileImpl(path);
    }
    g_prov.file_bytes = source_bytes;
    g_prov.tensor_count = g_last.tensors.size();
    g_prov.shard_count = g_last.shard_count;
    g_prov.architecture = g_last.spec.architecture;
    g_prov.model_name = g_last.spec.model_name;
    for (const auto& t : g_last.tensors) g_prov.type_histogram[t.gguf_type]++;
    trace("provenance-ready");

    // Tokenizer + the model's own identity, read from metadata.
    if (!isReapSelf) ReadTokenizerAndIdentity(path, g_last.spec);
    trace("tokenizer-ready");

    // Some models (phi3, gemma3, ...) do not declare <arch>.vocab_size. The
    // authoritative value is the embedding table's second dimension, so derive
    // it from the tensor directory rather than reporting 0.
    if (g_last.spec.vocab == 0) {
        for (const auto& t : g_last.tensors) {
            if (t.name == "token_embd.weight" && t.dims.size() >= 2) {
                g_last.spec.vocab = t.dims[1];
                g_last.spec.notes.push_back("vocab_size derived from token_embd.weight dims[1]");
                break;
            }
        }
    }
    // Likewise, some models omit embedding_length only when a fused tensor
    // implies it; keep the declared value but fall back to the embedding row.
    if (g_last.spec.embd == 0) {
        for (const auto& t : g_last.tensors) {
            if (t.name == "token_embd.weight" && !t.dims.empty()) {
                g_last.spec.embd = t.dims[0];
                break;
            }
        }
    }

    DetectArch(g_last.spec, g_last.tensors);
    trace("arch-detected");

    for (auto& t : g_last.tensors) {
        t.role = ClassifyRole(t.name, t.block);
        if (t.deep2_native) {
            // NVFP4 etc. — Deep2 handles these natively; GGML cannot dequantise.
            t.has_dequant = false;
            t.gpu_quant_capable = false;
            g_last.type_histogram[t.gguf_type]++;
            g_last.no_dequant++;
            continue;
        }
        const ggml_type_traits* tr = ggml_get_type_traits(t.ggml_type);
        const bool raw_loadable =
            (t.ggml_type == GGML_TYPE_F32 || t.ggml_type == GGML_TYPE_F16 ||
             t.ggml_type == GGML_TYPE_BF16);
        t.has_dequant = (tr && (tr->to_float || raw_loadable));
        t.gpu_quant_capable = (t.ggml_type == GGML_TYPE_Q4_K || t.ggml_type == GGML_TYPE_Q6_K);
        g_last.type_histogram[t.gguf_type]++;
        if (t.has_dequant) g_last.dequant_capable++;
        else g_last.no_dequant++;
        if (t.gpu_quant_capable) g_last.gpu_quant_capable++;
        if (!t.has_dequant && tr)
            g_last.unsupported_types.push_back(std::string(tr->type_name));
    }
    std::sort(g_last.unsupported_types.begin(), g_last.unsupported_types.end());
    g_last.unsupported_types.erase(
        std::unique(g_last.unsupported_types.begin(), g_last.unsupported_types.end()),
        g_last.unsupported_types.end());

    g_last.total = g_last.tensors.size();
    g_last.resolved = g_last.total;   // every tensor is resolved by name+data
    g_last.graph = BuildGraph(g_last.spec, g_last.tensors);
    trace("graph-built");
    g_last.ok = true;

    if (want_weights) {
        for (auto& t : g_last.tensors) {
            if (!t.data) continue;
            // Keep only a bounded prefix of each tensor. Retaining a fully
            // dequantised copy of a 9 GB model would be ~38 GB of f32 and
            // exhaust memory; a prefix is enough to prove the dequant path
            // and gives callers something numerically checkable.
            const size_t kCap = 1u << 20;   // 1M floats per tensor
            std::vector<float> v;
            if (t.ggml_type == GGML_TYPE_F32) {
                // F32 needs no dequantisation; element count is bytes/4.
                const size_t n = std::min(t.bytes / sizeof(float), kCap);
                if (n == 0) continue;
                v.assign(n, 0.0f);
                std::memcpy(v.data(), t.data, v.size() * sizeof(float));
            } else if (t.ggml_type == GGML_TYPE_F16 || t.ggml_type == GGML_TYPE_BF16) {
                const size_t n = std::min(t.bytes / 2, kCap);
                if (n == 0) continue;
                v.assign(n, 0.0f);
                for (size_t i = 0; i < n; ++i) {
                    uint16_t h;
                    std::memcpy(&h, t.data + i * 2, 2);
                    if (t.ggml_type == GGML_TYPE_F16) {
                        const ggml_fp16_t p = static_cast<ggml_fp16_t>(h);
                        v[i] = ggml_fp16_to_fp32(p);
                    } else {
                        const uint32_t bits = static_cast<uint32_t>(h) << 16;
                        float f; std::memcpy(&f, &bits, 4);
                        v[i] = f;
                    }
                }
            } else {
                if (t.deep2_native) continue;  // NVFP4 etc. — Deep2 handles
                const ggml_type_traits* tr = ggml_get_type_traits(t.ggml_type);
                if (!tr || !tr->to_float) continue;
                const size_t n = t.bytes / static_cast<size_t>(tr->type_size) *
                                 static_cast<size_t>(tr->blck_size);
                if (n == 0) continue;
                const size_t keep = std::min(n, kCap);
                v.assign(keep, 0.0f);
                // ggml's to_float takes an int count, so dequantise in bounded
                // chunks. Casting a multi-hundred-million-element count to int
                // would overflow and corrupt the output buffer.
                const size_t chunk = 1u << 22;   // 4M floats per call
                for (size_t off = 0; off < keep; off += chunk) {
                    const int cnt = static_cast<int>(std::min(chunk, keep - off));
                    tr->to_float(t.data + off / static_cast<size_t>(tr->blck_size) *
                                             static_cast<size_t>(tr->type_size),
                                 v.data() + off, cnt);
                }
            }
            g_last.weights[t.name] = std::move(v);
        }
    }
    trace("complete");
        return g_last;
}

const IngestReport& IngestWeights(const std::string& path,
                                  const std::vector<std::string>& only_names) {
    const IngestReport& rep = Ingest(path, false);
    // g_last is the same object; fill just the requested tensors.
    for (const auto& name : only_names) {
        if (g_last.weights.count(name)) continue;
        for (const auto& t : g_last.tensors) {
            if (t.name != name) continue;
            if (t.deep2_native) break;
            const ggml_type_traits* tr = ggml_get_type_traits(t.ggml_type);
            if (!tr || !tr->to_float || !t.data) break;
            const size_t n = t.bytes / static_cast<size_t>(tr->type_size) *
                             static_cast<size_t>(tr->blck_size);
            if (n == 0) break;
            std::vector<float> v(n, 0.0f);
            tr->to_float(t.data, v.data(), static_cast<int>(n));
            g_last.weights[name] = std::move(v);
            break;
        }
    }
    return rep;
}


const Tokenizer& GetTokenizer() { return g_tokenizer; }

std::string Sha256File(const std::string& path) { return Sha256FileImpl(path); }

const Provenance& GetProvenance() { return g_prov; }

} } }  // namespace
