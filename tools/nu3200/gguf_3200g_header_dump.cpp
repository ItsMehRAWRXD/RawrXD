// gguf_3200g_header_dump: places GGUF shards in the 3,200 GiB FabricSpace and
// records where each shard lives, what backs it, and that the unused logical
// range is unmapped.
//
// Usage:
//   gguf_3200g_header_dump --format json [--align N] [--header-cap N]
//       [--target-gib N] [--synth-out PATH] [--manifest-out PATH] shard...
//
// The JSON report goes to stdout. --synth-out receives the Fabric manifest
// (RAWFAB01) unless --manifest-out names another file.
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#include <psapi.h>

#include "fabric_shard.h"
#include "fabric_space.h"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <filesystem>
#include <map>
#include <string>
#include <vector>

namespace {

constexpr uint64_t GRANULE = 65536;
constexpr uint64_t VIEW_BUDGET = 64ull << 20;
constexpr uint64_t PROBE_BYTES = 4096;

struct Block { uint32_t elems, bytes; };

bool blockFor(uint32_t type, Block& b) {
    static const std::map<uint32_t, Block> table = {
        {0, {1, 4}}, {1, {1, 2}}, {2, {32, 18}}, {3, {32, 20}}, {6, {32, 22}}, {7, {32, 24}},
        {8, {32, 34}}, {9, {32, 36}}, {10, {256, 84}}, {11, {256, 110}}, {12, {256, 144}},
        {13, {256, 176}}, {14, {256, 210}}, {15, {256, 292}}, {16, {256, 66}}, {17, {256, 74}},
        {18, {256, 98}}, {19, {256, 50}}, {20, {32, 18}}, {21, {256, 110}}, {22, {256, 82}},
        {23, {256, 136}}, {24, {1, 1}}, {25, {1, 2}}, {26, {1, 4}}, {27, {1, 8}}, {28, {1, 8}},
        {29, {256, 56}}, {30, {1, 2}}, {34, {256, 54}}, {35, {256, 66}}, {39, {32, 17}},
        {40, {64, 36}}, {41, {128, 18}}};
    auto it = table.find(type);
    if (it == table.end()) return false;
    b = it->second;
    return true;
}

std::string utf8(const std::wstring& w) {
    if (w.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), int(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(size_t(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), int(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}

std::string quote(const std::string& s) {
    std::string o = "\"";
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { o += '\\'; o += char(c); }
        else if (c < 0x20) { char b[8]; std::snprintf(b, sizeof b, "\\u%04x", c); o += b; }
        else o += char(c);
    }
    return o + "\"";
}

std::string hex(const uint8_t* p, size_t n) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; ++i) { s += d[p[i] >> 4]; s += d[p[i] & 15]; }
    return s;
}

bool sha256(const void* data, size_t n, uint8_t out[32]) {
    return BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, (PUCHAR)data, ULONG(n), out, 32) == 0;
}

std::string num(uint64_t v) { return std::to_string(v); }
std::string boolean(bool v) { return v ? "true" : "false"; }

struct Tensor {
    std::string name;
    uint32_t type = 0;
    std::vector<uint64_t> dims;
    uint64_t offset = 0;
    uint64_t bytes = 0;
    bool known = false;
};

struct Probe {
    const char* where;
    uint64_t offset;
    uint64_t length;
    bool tableRead, coreRead, spaceRead, match;
    std::string digest;
};

struct Shard {
    std::wstring path;
    bool present = false;
    std::string status = "missing";
    uint64_t id = 0, base = 0, size = 0;
    uint32_t version = 0;
    uint64_t alignment = 32, dataOffset = 0;
    uint64_t splitNo = 0, splitCount = 1, splitTensors = 0;
    bool hasSplit = false;
    std::string architecture;
    std::vector<Tensor> tensors;
    std::vector<Probe> probes;
    uint64_t allocated = 0;
    std::string fileId, volume, mappedName, headerDigest;
    bool viewBacked = false;
    uint64_t overlaps = 0, misaligned = 0, unknownBytes = 0, outOfRange = 0;
};

class Cursor {
public:
    Cursor(uint64_t base, uint64_t limit) : base_(base), limit_(limit) {}
    bool ok() const { return ok_; }
    uint64_t pos() const { return pos_; }
    void fail() { ok_ = false; }
    void read(void* dst, uint64_t n) {
        if (!ok_ || n > limit_ - pos_) { ok_ = false; if (dst) std::memset(dst, 0, size_t(n)); return; }
        uint8_t* out = static_cast<uint8_t*>(dst);
        while (n) {
            if (pos_ >= winStart_ + win_.size()) {
                winStart_ = pos_;
                const uint64_t len = (std::min<uint64_t>)(1u << 20, limit_ - pos_);
                win_.resize(size_t(len));
                if (!FabricSpaceRead(base_ + pos_, win_.data(), len)) {
                    ok_ = false; win_.clear();
                    if (out) std::memset(out, 0, size_t(n));
                    return;
                }
            }
            const uint64_t off = pos_ - winStart_;
            const uint64_t take = (std::min<uint64_t>)(n, win_.size() - off);
            if (out) { std::memcpy(out, win_.data() + off, size_t(take)); out += take; }
            pos_ += take;
            n -= take;
        }
    }
    template <typename T> T get() { T v{}; read(&v, sizeof(T)); return v; }
    std::string str() {
        const uint64_t n = get<uint64_t>();
        if (!ok_ || n > limit_ - pos_) { ok_ = false; return {}; }
        std::string s(size_t(n), '\0');
        read(s.data(), n);
        return s;
    }
private:
    uint64_t base_, limit_, pos_ = 0, winStart_ = 0;
    std::vector<uint8_t> win_;
    bool ok_ = true;
};

uint64_t scalarSize(uint32_t t) {
    switch (t) {
        case 0: case 1: case 7: return 1;
        case 2: case 3: return 2;
        case 4: case 5: case 6: return 4;
        case 10: case 11: case 12: return 8;
    }
    return 0;
}

uint64_t readInt(Cursor& c, uint32_t t) {
    switch (scalarSize(t)) {
        case 1: return c.get<uint8_t>();
        case 2: return c.get<uint16_t>();
        case 4: return c.get<uint32_t>();
        case 8: return c.get<uint64_t>();
    }
    c.fail();
    return 0;
}

void skipValue(Cursor& c, uint32_t t, int depth) {
    if (t == 8) { c.read(nullptr, c.get<uint64_t>()); return; }
    if (t == 9) {
        if (depth > 2) { c.fail(); return; }
        const uint32_t et = c.get<uint32_t>();
        const uint64_t n = c.get<uint64_t>();
        if (n > (1ull << 28)) { c.fail(); return; }
        if (const uint64_t s = scalarSize(et)) { c.read(nullptr, s * n); return; }
        for (uint64_t i = 0; i < n && c.ok(); ++i) skipValue(c, et, depth + 1);
        return;
    }
    const uint64_t s = scalarSize(t);
    if (!s) { c.fail(); return; }
    c.read(nullptr, s);
}

bool tensorBytes(const Tensor& t, uint64_t& out) {
    Block b{};
    if (!blockFor(t.type, b) || t.dims[0] % b.elems) return false;
    uint64_t n = t.dims[0] / b.elems * b.bytes;
    for (size_t i = 1; i < t.dims.size(); ++i) {
        if (t.dims[i] && n > UINT64_MAX / t.dims[i]) return false;
        n *= t.dims[i];
    }
    out = n;
    return true;
}

std::string parseHeader(Shard& s, uint64_t cap) {
    Cursor c(s.base, (std::min)(cap, s.size));
    if (c.get<uint32_t>() != 0x46554747u) return "bad_magic";
    s.version = c.get<uint32_t>();
    if (s.version < 2 || s.version > 3) return "unsupported_version";
    const uint64_t count = c.get<uint64_t>();
    const uint64_t kv = c.get<uint64_t>();
    if (count > 1000000 || kv > 1000000) return "implausible_counts";
    for (uint64_t i = 0; i < kv && c.ok(); ++i) {
        const std::string key = c.str();
        const uint32_t t = c.get<uint32_t>();
        if (key == "general.architecture" && t == 8) s.architecture = c.str();
        else if (key == "general.alignment" && scalarSize(t)) s.alignment = readInt(c, t);
        else if (key == "split.no" && scalarSize(t)) { s.splitNo = readInt(c, t); s.hasSplit = true; }
        else if (key == "split.count" && scalarSize(t)) { s.splitCount = readInt(c, t); s.hasSplit = true; }
        else if (key == "split.tensors.count" && scalarSize(t)) s.splitTensors = readInt(c, t);
        else skipValue(c, t, 0);
    }
    if (!c.ok()) return "truncated_metadata";
    if (!s.alignment || (s.alignment & (s.alignment - 1))) return "invalid_alignment";
    s.tensors.resize(size_t(count));
    for (Tensor& t : s.tensors) {
        t.name = c.str();
        const uint32_t nd = c.get<uint32_t>();
        if (nd == 0 || nd > 4) return "bad_tensor_rank";
        for (uint32_t d = 0; d < nd; ++d) t.dims.push_back(c.get<uint64_t>());
        t.type = c.get<uint32_t>();
        t.offset = c.get<uint64_t>();
        t.known = tensorBytes(t, t.bytes);
        if (!c.ok()) return "truncated_tensor_table";
    }
    s.dataOffset = (c.pos() + s.alignment - 1) & ~(s.alignment - 1);
    if (s.dataOffset > s.size && count) return "data_offset_out_of_range";

    std::vector<size_t> order;
    for (size_t i = 0; i < s.tensors.size(); ++i) {
        Tensor& t = s.tensors[i];
        if (t.offset % s.alignment) ++s.misaligned;
        if (t.offset > s.size) { ++s.outOfRange; continue; }
        t.offset += s.dataOffset;
        if (t.offset > s.size || t.bytes > s.size - t.offset) { ++s.outOfRange; continue; }
        order.push_back(i);
    }
    std::sort(order.begin(), order.end(), [&](size_t a, size_t b) { return s.tensors[a].offset < s.tensors[b].offset; });
    uint64_t end = 0;
    for (size_t k = 0; k < order.size(); ++k) {
        const Tensor& t = s.tensors[order[k]];
        if (k && t.offset < end) ++s.overlaps;
        if (!t.known) {
            const uint64_t next = k + 1 < order.size() ? s.tensors[order[k + 1]].offset : s.size;
            s.unknownBytes += next - t.offset;
        }
        end = (std::max)(end, t.offset + t.bytes);
    }
    if (s.outOfRange) return "tensor_out_of_range";
    if (s.unknownBytes) return "unknown_tensor_type";
    if (s.overlaps) return "overlapping_tensors";
    if (s.misaligned) return "misaligned_tensors";
    return "ok";
}

bool directRead(HANDLE h, uint64_t off, void* dst, uint64_t n) {
    OVERLAPPED ov{};
    ov.Offset = DWORD(off);
    ov.OffsetHigh = DWORD(off >> 32);
    DWORD got = 0;
    return ReadFile(h, dst, DWORD(n), &got, &ov) && got == n;
}

std::wstring devicePath(const std::wstring& path) {
    wchar_t full[MAX_PATH * 4];
    if (!GetFullPathNameW(path.c_str(), DWORD(std::size(full)), full, nullptr)) return {};
    std::wstring f(full);
    if (f.size() < 2 || f[1] != L':') return {};
    wchar_t drive[3] = {f[0], L':', 0};
    wchar_t dev[1024];
    if (!QueryDosDeviceW(drive, dev, DWORD(std::size(dev)))) return {};
    return std::wstring(dev) + f.substr(2);
}

bool inspectBacking(Shard& s) {
    HANDLE h = CreateFileW(s.path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    FILE_ID_INFO id{};
    FILE_STANDARD_INFO st{};
    bool ok = GetFileInformationByHandleEx(h, FileIdInfo, &id, sizeof id) &&
              GetFileInformationByHandleEx(h, FileStandardInfo, &st, sizeof st) &&
              uint64_t(st.EndOfFile.QuadPart) == s.size;
    s.allocated = uint64_t(st.AllocationSize.QuadPart);
    s.fileId = hex(id.FileId.Identifier, 16);
    char vol[24];
    std::snprintf(vol, sizeof vol, "%016llx", (unsigned long long)id.VolumeSerialNumber);
    s.volume = vol;

    FabricSpaceLease lease{};
    const void* view = FabricSpaceAcquire(s.base, (std::min<uint64_t>)(s.size, 4096), &lease);
    if (view) {
        wchar_t name[MAX_PATH * 4];
        if (GetMappedFileNameW(GetCurrentProcess(), const_cast<void*>(view), name, DWORD(std::size(name)))) {
            s.mappedName = utf8(name);
            s.viewBacked = _wcsicmp(name, devicePath(s.path).c_str()) == 0;
        }
        FabricSpaceRelease(lease.id, lease.generation);
    }
    ok = ok && s.viewBacked;

    const uint64_t headerLen = (std::min)(s.dataOffset, s.size);
    if (headerLen) {
        std::vector<uint8_t> header(static_cast<size_t>(headerLen));
        uint8_t d[32];
        if (FabricSpaceRead(s.base, header.data(), headerLen) && sha256(header.data(), header.size(), d))
            s.headerDigest = hex(d, 32);
        else ok = false;
    }

    const int64_t slot = FabricShardTableOpen(s.path.c_str());
    HANDLE core = INVALID_HANDLE_VALUE;
    uint64_t coreSize = 0;
    const bool coreOpen = FabricOpenShard(s.path.c_str(), &core, &coreSize) == 1 && coreSize == s.size;
    uint64_t tableSize = 0;
    ok = ok && slot >= 0 && coreOpen && FabricShardTableGetSize(slot, &tableSize) == 1 && tableSize == s.size;

    const uint64_t n = (std::min)(PROBE_BYTES, s.size);
    const struct { const char* where; uint64_t off; } spots[] = {
        {"start", 0}, {"middle", (s.size - n) / 2}, {"end", s.size - n}};
    std::vector<uint8_t> ref(static_cast<size_t>(n)), a(ref.size()), b(ref.size()), c(ref.size());
    for (const auto& sp : spots) {
        Probe p{sp.where, sp.off, n, false, false, false, false, {}};
        uint64_t got = 0;
        const bool direct = directRead(h, sp.off, ref.data(), n);
        p.tableRead = slot >= 0 && FabricShardTableReadAt(slot, sp.off, a.data(), n, &got) == 1 && got == n;
        got = 0;
        p.coreRead = coreOpen && FabricReadAt(sp.off, b.data(), n, &got) == 1 && got == n;
        p.spaceRead = FabricSpaceRead(s.base + sp.off, c.data(), n) == 1;
        p.match = direct && p.tableRead && p.coreRead && p.spaceRead && a == ref && b == ref && c == ref;
        uint8_t d[32];
        if (p.match && sha256(ref.data(), ref.size(), d)) p.digest = hex(d, 32);
        ok = ok && p.match;
        s.probes.push_back(std::move(p));
    }
    uint8_t one = 0;
    uint64_t got = 1;
    if (slot >= 0) {
        ok = ok && FabricShardTableReadAt(slot, s.size, &one, 1, &got) == 0 && got == 0;
        ok = ok && FabricShardTableReadAt(slot, 0, &one, (1ull << 32) | 1, &got) == 0 && got == 0;
        ok = FabricShardTableClose(slot) == 1 && ok;
    }
    if (coreOpen) {
        got = 1;
        ok = ok && FabricReadAt(s.size, &one, 1, &got) == 0 && got == 0;
        ok = FabricCloseShard() == 1 && ok;
    }
    CloseHandle(h);
    return ok;
}

#pragma pack(push, 1)
struct ManifestHeader {
    uint64_t magic;
    uint32_t version, headerSize, recordSize, tensorCount;
    uint64_t capacity, recordsOffset, manifestBytes, reserved[2];
};
struct ManifestTensor {
    uint64_t id, logicalOffset, length;
    uint32_t shardId, dtype;
    uint64_t shardOffset, flags, hashOffset, hashLength;
};
#pragma pack(pop)
static_assert(sizeof(ManifestHeader) == 64 && sizeof(ManifestTensor) == 64, "manifest layout");

// Returns true when every FabricSpace accessor refuses the range.
bool unmapped(uint64_t logical, uint64_t length) {
    uint8_t buf[16];
    FabricSpaceLease lease{};
    const uint64_t n = (std::min<uint64_t>)(length, sizeof buf);
    if (FabricSpaceRead(logical, buf, n) != 0) return false;
    if (FabricSpaceAcquire(logical, n, &lease) != nullptr) {
        FabricSpaceRelease(lease.id, lease.generation);
        return false;
    }
    return FabricSpaceResolve(logical, n) == nullptr;
}

bool straddles(uint64_t logical, uint64_t length) {
    std::vector<uint8_t> buf(static_cast<size_t>(length));
    FabricSpaceLease lease{};
    if (FabricSpaceRead(logical, buf.data(), length) != 0) return false;
    if (FabricSpaceAcquire(logical, length, &lease) != nullptr) {
        FabricSpaceRelease(lease.id, lease.generation);
        return false;
    }
    return FabricSpaceResolve(logical, length) == nullptr;
}

bool parseU64(const wchar_t* s, uint64_t& v) {
    wchar_t* end = nullptr;
    v = std::wcstoull(s, &end, 10);
    return end && *end == 0 && end != s;
}

std::wstring lineageKey(const std::wstring& path) {
    const size_t of = path.rfind(L"-of-");
    if (of != std::wstring::npos && of >= 6 && path[of - 6] == L'-') return path.substr(0, of - 6);
    return path;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    uint64_t align = 4096, headerCap = 32ull << 20, targetGib = 3200;
    std::wstring synthOut, manifestOut;
    std::vector<Shard> shards;
    for (int i = 1; i < argc; ++i) {
        const std::wstring a = argv[i];
        auto next = [&]() -> const wchar_t* { return i + 1 < argc ? argv[++i] : nullptr; };
        bool ok = true;
        if (a == L"--format") { const wchar_t* v = next(); ok = v && std::wstring(v) == L"json"; }
        else if (a == L"--align") { const wchar_t* v = next(); ok = v && parseU64(v, align) && align && !(align & (align - 1)); }
        else if (a == L"--header-cap") { const wchar_t* v = next(); ok = v && parseU64(v, headerCap) && headerCap; }
        else if (a == L"--target-gib") { const wchar_t* v = next(); ok = v && parseU64(v, targetGib); }
        else if (a == L"--synth-out") { const wchar_t* v = next(); ok = v != nullptr; if (v) synthOut = v; }
        else if (a == L"--manifest-out") { const wchar_t* v = next(); ok = v != nullptr; if (v) manifestOut = v; }
        else if (a.rfind(L"--", 0) == 0) ok = false;
        else { Shard s; s.path = std::filesystem::absolute(a).wstring(); shards.push_back(std::move(s)); }
        if (!ok) { std::fwprintf(stderr, L"invalid argument: %ls\n", a.c_str()); return 2; }
    }
    if (shards.empty()) { std::fwprintf(stderr, L"no shards given\n"); return 2; }
    if (manifestOut.empty()) manifestOut = synthOut;

    const uint64_t capacity = FabricGetCapacity();
    if (FabricSpaceInit(VIEW_BUDGET) != 1 || FabricShardTableInit() != 1) {
        std::fwprintf(stderr, L"Fabric initialization failed\n");
        return 2;
    }

    uint64_t occupied = 0, overlaps = 0, misaligned = 0, unknown = 0, tensorCount = 0, tensorTotal = 0;
    uint64_t failed = 0, missing = 0;
    std::map<std::string, int> seenIds;
    for (Shard& s : shards) {
        const int64_t id = FabricSpaceMapShard(s.path.c_str());
        if (id < 0) { s.status = "unmappable"; ++failed; ++missing; continue; }
        s.id = uint64_t(id);
        if (FabricSpaceShardInfo(s.id, &s.base, &s.size) != 1) { s.status = "no_shard_info"; ++failed; continue; }
        s.present = true;
        occupied += s.size;
        s.status = parseHeader(s, headerCap);
        if (s.base % align) ++misaligned;
        overlaps += s.overlaps;
        misaligned += s.misaligned;
        unknown += s.unknownBytes;
        if (!inspectBacking(s) && s.status == "ok") s.status = "backing_check_failed";
        if (!s.fileId.empty() && ++seenIds[s.volume + s.fileId] > 1) s.status = "duplicate_backing_file";
        if (s.status != "ok") ++failed;
        tensorCount += s.tensors.size();
        for (const Tensor& t : s.tensors) tensorTotal += t.bytes;
    }

    // Split lineages must be complete and agree on their tensor totals.
    struct Lineage { uint64_t count = 0, tensors = 0, declared = 0; std::vector<uint64_t> slots; };
    std::map<std::wstring, Lineage> lineages;
    for (const Shard& s : shards) {
        if (!s.present) continue;
        Lineage& l = lineages[lineageKey(s.path)];
        l.count = (std::max)(l.count, s.splitCount);
        l.declared = (std::max)(l.declared, s.splitTensors);
        l.tensors += s.tensors.size();
        l.slots.push_back(s.splitNo);
    }
    uint64_t lineageFaults = 0;
    for (auto& [key, l] : lineages) {
        std::sort(l.slots.begin(), l.slots.end());
        bool ok = l.slots.size() == l.count && (!l.declared || l.declared == l.tensors);
        for (size_t i = 0; ok && i < l.slots.size(); ++i) ok = l.slots[i] == i;
        if (!ok) ++lineageFaults;
    }

    // Fabric manifest over every known tensor.
    std::vector<uint8_t> manifest(sizeof(ManifestHeader));
    uint64_t nextId = 1;
    for (const Shard& s : shards) {
        if (s.status != "ok") continue;
        for (const Tensor& t : s.tensors) {
            if (!t.bytes) continue;
            ManifestTensor m{nextId++, s.base + t.offset, t.bytes, uint32_t(s.id), t.type, t.offset, 0, 0, 0};
            const size_t at = manifest.size();
            manifest.resize(at + sizeof m);
            std::memcpy(manifest.data() + at, &m, sizeof m);
        }
    }
    ManifestHeader mh{};
    std::memcpy(&mh.magic, "RAWFAB01", 8);
    mh.version = 1;
    mh.headerSize = sizeof(ManifestHeader);
    mh.recordSize = sizeof(ManifestTensor);
    mh.tensorCount = uint32_t(nextId - 1);
    mh.capacity = capacity;
    mh.recordsOffset = sizeof(ManifestHeader);
    mh.manifestBytes = manifest.size();
    std::memcpy(manifest.data(), &mh, sizeof mh);
    bool manifestOk = FabricManifestValidate(manifest.data(), manifest.size()) == 1;
    for (uint64_t i = 0; manifestOk && i < mh.tensorCount; ++i) {
        ManifestTensor m{};
        uint64_t base = 0, size = 0;
        manifestOk = FabricManifestGetTensor(manifest.data(), i, &m) == 1 &&
                     FabricSpaceShardInfo(m.shardId, &base, &size) == 1 &&
                     m.logicalOffset == base + m.shardOffset && m.shardOffset <= size &&
                     m.length <= size - m.shardOffset;
    }
    if (manifestOk && !manifestOut.empty()) {
        FILE* f = nullptr;
        manifestOk = _wfopen_s(&f, manifestOut.c_str(), L"wb") == 0 && f &&
                     std::fwrite(manifest.data(), 1, manifest.size(), f) == manifest.size();
        if (f) std::fclose(f);
    }

    // Unused logical ranges: alignment gaps between shards and the tail.
    struct Gap { uint64_t start, length, probes; bool ok; };
    std::vector<Gap> gaps;
    uint64_t cursor = 0, layoutFaults = 0;
    std::vector<const Shard*> placed;
    for (const Shard& s : shards) if (s.present) placed.push_back(&s);
    for (const Shard* s : placed) {
        if (s->base < cursor || s->base % GRANULE) ++layoutFaults;
        if (s->base > cursor) gaps.push_back({cursor, s->base - cursor, 0, true});
        cursor = s->base + s->size;
    }
    if (cursor < capacity) gaps.push_back({cursor, capacity - cursor, 0, true});
    uint64_t gapBytes = 0, gapProbes = 0;
    bool gapsOk = true;
    for (Gap& g : gaps) {
        gapBytes += g.length;
        const uint64_t steps = (std::min<uint64_t>)(g.length, 4096);
        for (uint64_t k = 0; k < steps; ++k) {
            const uint64_t off = steps == 1 ? 0 : (g.length - 1) / (steps - 1) * k;
            g.ok = g.ok && unmapped(g.start + off, 1);
            ++g.probes;
        }
        g.ok = g.ok && unmapped(g.start + g.length - 1, 1);
        ++g.probes;
        gapProbes += g.probes;
        gapsOk = gapsOk && g.ok;
    }
    uint64_t straddleChecks = 0;
    for (const Shard* s : placed) {
        if (s->base + s->size < capacity) {
            gapsOk = gapsOk && straddles(s->base + s->size - 1, 2);
            ++straddleChecks;
        }
    }
    uint64_t extraBase = 0, extraSize = 0;
    const bool noExtraShard = FabricSpaceShardInfo(placed.size(), &extraBase, &extraSize) == 0;
    const bool beyondCapacity = FabricValidateRange(capacity, 1) == 0 && unmapped(capacity, 1);

    FabricSpaceStatsBlock stats{};
    FabricSpaceStats(&stats);
    PROCESS_MEMORY_COUNTERS_EX mem{};
    GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&mem), sizeof mem);
    const uint64_t unoccupied = capacity - occupied;
    const bool spaceOk = stats.capacity == capacity && stats.shards == placed.size() &&
                         stats.mapped_bytes == occupied && gapBytes == unoccupied && stats.pins == 0 &&
                         stats.peak_view_bytes <= VIEW_BUDGET && gapsOk && noExtraShard && beyondCapacity &&
                         layoutFaults == 0;
    const bool pass = failed == 0 && lineageFaults == 0 && manifestOk && spaceOk;

    std::string j = "{\"schema_version\":1,\"tool\":\"gguf_3200g_header_dump\",\"shards\":[";
    for (size_t i = 0; i < shards.size(); ++i) {
        const Shard& s = shards[i];
        if (i) j += ",";
        j += "\n{\"index\":" + num(i) + ",\"path\":" + quote(utf8(s.path)) + ",\"present\":" + boolean(s.present) +
             ",\"scan_status\":" + quote(s.status) + ",\"fabric_shard_id\":" + num(s.id) +
             ",\"logical_offset\":" + num(s.base) + ",\"length\":" + num(s.size) +
             ",\"observed_bytes\":" + num(s.size) + ",\"version\":" + num(s.version) +
             ",\"architecture\":" + quote(s.architecture) + ",\"alignment\":" + num(s.alignment) +
             ",\"data_offset\":" + num(s.dataOffset) + ",\"split_no\":" + num(s.splitNo) +
             ",\"split_count\":" + num(s.splitCount) + ",\"split_tensors\":" + num(s.splitTensors) +
             ",\"header_sha256\":" + quote(s.headerDigest) +
             ",\"backing\":{\"kind\":\"file\",\"file_offset\":0,\"length\":" + num(s.size) +
             ",\"allocated_bytes\":" + num(s.allocated) + ",\"volume_serial\":" + quote(s.volume) +
             ",\"file_id\":" + quote(s.fileId) + ",\"mapped_view_file\":" + quote(s.mappedName) +
             ",\"mapped_view_matches_file\":" + boolean(s.viewBacked) + "},\"read_probes\":[";
        for (size_t k = 0; k < s.probes.size(); ++k) {
            const Probe& p = s.probes[k];
            if (k) j += ",";
            j += std::string("{\"where\":") + quote(p.where) + ",\"file_offset\":" + num(p.offset) +
                 ",\"logical_offset\":" + num(s.base + p.offset) + ",\"length\":" + num(p.length) +
                 ",\"shard_table_read_at\":" + boolean(p.tableRead) + ",\"fabric_read_at\":" + boolean(p.coreRead) +
                 ",\"fabric_space_read\":" + boolean(p.spaceRead) + ",\"matches_direct_read\":" + boolean(p.match) +
                 ",\"sha256\":" + quote(p.digest) + "}";
        }
        j += "],\"tensors\":[";
        for (size_t k = 0; k < s.tensors.size(); ++k) {
            const Tensor& t = s.tensors[k];
            if (k) j += ",";
            j += "{\"name\":" + quote(t.name) + ",\"qtype\":" + num(t.type) + ",\"dims\":[";
            for (size_t d = 0; d < t.dims.size(); ++d) j += (d ? "," : "") + num(t.dims[d]);
            j += "],\"offset\":" + num(t.offset) + ",\"logical_offset\":" + num(s.base + t.offset) +
                 ",\"nbytes\":" + (t.known ? num(t.bytes) : std::string("null")) + "}";
        }
        j += "]}";
    }
    char pct[32];
    std::snprintf(pct, sizeof pct, "%.4f", 100.0 * double(occupied) / double(capacity));
    j += "\n],\"summary\":{\"capacity_bytes\":" + num(capacity) + ",\"requested_target_gib\":" + num(targetGib) +
         ",\"occupied_bytes\":" + num(occupied) + ",\"unoccupied_bytes\":" + num(unoccupied) +
         ",\"occupied_percent\":" + pct + ",\"present_bytes\":" + num(occupied) +
         ",\"unimplemented_bytes\":" + num(unknown) + ",\"missing_shard_bytes\":0,\"missing_shards\":" + num(missing) +
         ",\"overlap_count\":" + num(overlaps) + ",\"alignment_violations\":" + num(misaligned) +
         ",\"synth_span_count\":0,\"tensor_count\":" + num(tensorCount) + ",\"tensor_bytes\":" + num(tensorTotal) +
         ",\"lineages\":" + num(lineages.size()) + ",\"lineage_faults\":" + num(lineageFaults) +
         ",\"failed_shards\":" + num(failed) + ",\"manifest_records\":" + num(mh.tensorCount) +
         ",\"manifest_valid\":" + boolean(manifestOk) + ",\"manifest_path\":" + quote(utf8(manifestOut)) + "},";
    j += "\"unoccupied\":{\"bytes\":" + num(gapBytes) + ",\"probe_count\":" + num(gapProbes) +
         ",\"straddle_checks\":" + num(straddleChecks) + ",\"no_extra_shard\":" + boolean(noExtraShard) +
         ",\"beyond_capacity_rejected\":" + boolean(beyondCapacity) + ",\"verified_unmapped\":" + boolean(spaceOk) +
         ",\"ranges\":[";
    for (size_t i = 0; i < gaps.size(); ++i) {
        if (i) j += ",";
        j += "{\"logical_offset\":" + num(gaps[i].start) + ",\"length\":" + num(gaps[i].length) +
             ",\"probes\":" + num(gaps[i].probes) + ",\"unmapped\":" + boolean(gaps[i].ok) + "}";
    }
    j += "]},\"fabric_stats\":{\"shards\":" + num(stats.shards) + ",\"mapped_bytes\":" + num(stats.mapped_bytes) +
         ",\"view_budget\":" + num(stats.view_budget) + ",\"peak_view_bytes\":" + num(stats.peak_view_bytes) +
         ",\"pins\":" + num(stats.pins) + ",\"read_bytes\":" + num(stats.read_bytes) +
         ",\"process_private_bytes\":" + num(mem.PrivateUsage) + "},\"status\":" + quote(pass ? "PASS" : "FAIL") + "}\n";
    std::fwrite(j.data(), 1, j.size(), stdout);
    std::fflush(stdout);

    const bool closed = FabricSpaceDestroy() == 1 && FabricShardTableShutdown() == 1;
    return pass && closed ? 0 : 1;
}
