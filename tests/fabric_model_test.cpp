// Compares the MASM model loader and tokenizer with the C++ reference.
// Usage: fabric_model_test [model.gguf ...]
#include "GgufModel.hpp"
#include "Tokenizer.hpp"
#include "fabric_model.h"
#include "fabric_space.h"

#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <string>
#include <vector>

using namespace fabric_infer;

namespace {

int failures = 0;
void check(bool ok, const std::string& what) {
    if (!ok) {
        ++failures;
        if (failures < 30) std::fprintf(stderr, "FAIL: %s\n", what.c_str());
    }
}

std::map<std::string, int64_t> gIds;
int64_t shared(const std::string& p) {
    auto it = gIds.find(p);
    if (it != gIds.end()) return it->second;
    return gIds[p] = FabricSpaceMapShard(std::filesystem::path(p).wstring().c_str());
}

template <typename T> void put(std::string& s, T v) { s.append(reinterpret_cast<const char*>(&v), sizeof v); }
void gstr(std::string& s, const std::string& v) { put<uint64_t>(s, v.size()); s += v; }

std::string utf8(uint32_t cp) {
    std::string s;
    if (cp < 0x80) s += char(cp);
    else if (cp < 0x800) { s += char(0xC0 | (cp >> 6)); s += char(0x80 | (cp & 0x3F)); }
    else if (cp < 0x10000) {
        s += char(0xE0 | (cp >> 12)); s += char(0x80 | ((cp >> 6) & 0x3F)); s += char(0x80 | (cp & 0x3F));
    } else {
        s += char(0xF0 | (cp >> 18)); s += char(0x80 | ((cp >> 12) & 0x3F));
        s += char(0x80 | ((cp >> 6) & 0x3F)); s += char(0x80 | (cp & 0x3F));
    }
    return s;
}

std::string mapped(const std::string& raw) {
    std::string out;
    for (unsigned char b : raw) {
        uint32_t extra = 256, cp = 0;
        for (uint32_t c = 0; c <= b; ++c) {
            bool p = (c >= 33 && c <= 126) || (c >= 161 && c <= 172) || c >= 174;
            cp = p ? c : extra++;
        }
        out += utf8(cp);
    }
    return out;
}

struct Builder {
    std::string kv;
    uint64_t n = 0;
    void key(const std::string& k, uint32_t t) { gstr(kv, k); put(kv, t); ++n; }
    template <typename T> void num(const std::string& k, uint32_t t, T v) { key(k, t); put(kv, v); }
    void str(const std::string& k, const std::string& v) { key(k, 8); gstr(kv, v); }
    void strs(const std::string& k, const std::vector<std::string>& v) {
        key(k, 9); put<uint32_t>(kv, 8); put<uint64_t>(kv, v.size());
        for (auto& s : v) gstr(kv, s);
    }
    void ints(const std::string& k, const std::vector<int32_t>& v) {
        key(k, 9); put<uint32_t>(kv, 5); put<uint64_t>(kv, v.size());
        for (auto i : v) put(kv, i);
    }
    std::string file(const std::vector<std::string>& tensors) {
        std::string h, payload;
        put<uint32_t>(h, 0x46554747); put<uint32_t>(h, 3);
        put<uint64_t>(h, tensors.size()); put(h, n);
        h += kv;
        for (auto& t : tensors) {
            gstr(h, t); put<uint32_t>(h, 2); put<uint64_t>(h, 256); put<uint64_t>(h, 2);
            put<uint32_t>(h, 12); put<uint64_t>(h, payload.size());
            payload.append(288, '\1');
        }
        h.append((32 - h.size() % 32) % 32, '\0');
        return h + payload;
    }
};

void write(const std::filesystem::path& p, const std::string& d) {
    std::ofstream(p, std::ios::binary).write(d.data(), std::streamsize(d.size()));
}

std::string fixture(const std::filesystem::path& dir, const std::string& pre) {
    std::vector<std::string> tokens, merges;
    std::vector<int32_t> types;
    for (int b = 0; b < 256; ++b) { tokens.push_back(mapped(std::string(1, char(b)))); types.push_back(1); }
    const std::vector<std::pair<std::string, std::string>> pairs = {
        {"t", "h"}, {"th", "e"}, {" ", "the"}, {"i", "n"}, {"in", "g"}, {"e", "r"}, {"o", "n"}, {"a", "n"},
        {"l", "l"}, {"H", "e"}, {"He", "ll"}, {"1", "2"}, {"12", "3"}, {".", "."}, {"\n", "\n"}, {" ", " "}};
    for (auto& [a, b] : pairs) {
        merges.push_back(mapped(a) + " " + mapped(b));
        tokens.push_back(mapped(a + b));
        types.push_back(1);
    }
    merges.push_back(mapped("z") + " " + mapped("z"));  // merged form absent from the vocabulary
    for (const char* s : {"<bos>", "<eos>", "<|im_end|>", "[EOS]", "<|im|>"}) { tokens.push_back(s); types.push_back(3); }
    tokens.push_back("<user>"); types.push_back(4);
    Builder a;
    a.str("general.architecture", "deepseek2");
    a.num<uint8_t>("t.u8", 0, 200); a.num<int8_t>("t.i8", 1, -5); a.num<uint16_t>("t.u16", 2, 60000);
    a.num<int16_t>("t.i16", 3, -300); a.num<uint32_t>("t.u32", 4, 4000000000u); a.num<int32_t>("t.i32", 5, -70000);
    a.num<float>("t.f32", 6, 1.5f); a.num<uint8_t>("t.bool", 7, 1); a.num<uint64_t>("t.u64", 10, ~0ull - 1000);
    a.num<int64_t>("t.i64", 11, -9000000000ll); a.num<double>("t.f64", 12, -2.25);
    a.str("tokenizer.ggml.model", "gpt2");
    a.str("tokenizer.ggml.pre", pre);
    a.strs("tokenizer.ggml.tokens", tokens);
    a.strs("tokenizer.ggml.merges", merges);
    a.ints("tokenizer.ggml.token_type", types);
    a.num<uint32_t>("tokenizer.ggml.bos_token_id", 4, 272);
    a.num<uint32_t>("tokenizer.ggml.eos_token_id", 4, 273);
    a.num<uint8_t>("tokenizer.ggml.add_bos_token", 7, 1);
    a.num<uint16_t>("split.no", 2, 0); a.num<uint16_t>("split.count", 2, 2); a.num<int32_t>("split.tensors.count", 5, 3);
    Builder b;
    b.num<uint16_t>("split.no", 2, 1); b.num<uint16_t>("split.count", 2, 2); b.num<int32_t>("split.tensors.count", 5, 3);
    auto p0 = dir / (pre + "-00001-of-00002.gguf");
    write(p0, a.file({"a.weight", "b.weight"}));
    write(dir / (pre + "-00002-of-00002.gguf"), b.file({"c.weight"}));
    return p0.string();
}

std::vector<std::string> corpus() {
    std::vector<std::string> c = {
        "", "Hello world", "the thing in the other one", "  leading and   inner   ", "a\n\nb\r\n  c\t\td",
        "1234567 89.10", "don't I'LL we're they've it's", "CamelCase HTTPServer XMLHttp", "zz zzz",
        "x = foo(bar, baz[0]); // comment\n", "...!!!\n\n", "<bos>hi<eos><|im_end|>[EOS]<user>x",
        "<｜User｜>hello<｜Assistant｜>", "<|im_user|>user<|im_middle|>hi<|im_end|>",
        "\xE4\xBD\xA0\xE5\xA5\xBD\xE4\xB8\x96\xE7\x95\x8C abc \xE3\x81\x93\xE3\x82\x93\xE3\x81\xAB\xE3\x81\xA1\xE3\x81\xAF",
        "caf\xC3\xA9 na\xC3\xAFve \xD0\x9F\xD1\x80\xD0\xB8\xD0\xB2\xD0\xB5\xD1\x82 \xF0\x9F\x98\x80!",
        "e\xCC\x81 \xD8\xA7\xD9\x84\xD8\xB9\xD8\xB1\xD8\xA8\xD9\x8A\xD8\xA9", std::string("bad\xFF\xC3(\xE2\x82", 9),
        std::string("nul\0byte", 8), std::string(300, 'a') + " " + std::string(200, ' ')};
    uint32_t seed = 12345;
    auto rnd = [&] { seed = seed * 1664525u + 1013904223u; return seed >> 8; };
    const uint32_t ranges[][2] = {{0x20, 0x7E}, {0x09, 0x0D}, {0xA0, 0x24F}, {0x300, 0x36F}, {0x370, 0x52F},
                                  {0x600, 0x6FF}, {0x900, 0x97F}, {0x2000, 0x206F}, {0x3000, 0x30FF},
                                  {0x4E00, 0x4FFF}, {0xFF00, 0xFFEF}, {0x1F300, 0x1F5FF}, {0x20000, 0x200FF}};
    for (int i = 0; i < 200; ++i) {
        std::string s;
        int n = 1 + int(rnd() % 60);
        for (int k = 0; k < n; ++k) {
            auto& r = ranges[(rnd() % 3) ? 0 : rnd() % 13];
            s += utf8(r[0] + rnd() % (r[1] - r[0] + 1));
        }
        c.push_back(s);
    }
    return c;
}

void compare(const std::string& path) {
    GgufModel nat, ref;
    std::string e1, e2;
    bool ok1 = nat.open(path, e1, shared), ok2 = ref.open(path, e2, shared, true);
    check(ok1 && ok2, path + " open " + e1 + " " + e2);
    if (!ok1 || !ok2) return;
    check(nat.native() != nullptr && ref.native() == nullptr, "native selection");
    check(nat.shards().size() == ref.shards().size(), "shard count");
    for (size_t i = 0; i < ref.shards().size() && i < nat.shards().size(); ++i) {
        const Shard &a = nat.shards()[i], &b = ref.shards()[i];
        check(a.path == b.path && a.fabricId == b.fabricId && a.logicalBase == b.logicalBase && a.size == b.size &&
                  a.version == b.version && a.tensorCount == b.tensorCount && a.kvCount == b.kvCount &&
                  a.alignment == b.alignment && a.dataOffset == b.dataOffset,
              "shard " + std::to_string(i));
    }
    check(nat.metaKeys() == ref.metaKeys(), "metadata keys");
    for (auto& k : ref.metaKeys()) {
        const MetaValue *a = nat.value(k), *b = ref.value(k);
        check(a && a->type == b->type && !std::memcmp(&a->number, &b->number, 8) && a->text == b->text &&
                  a->strings == b->strings && a->numbers == b->numbers,
              "metadata " + k);
        const auto* m = static_cast<const FabricModel*>(nat.native());
        double x = FabricModelNum(m, k.c_str(), -7.0), y = ref.num(k, -7.0);
        check(!std::memcmp(&x, &y, 8), "num " + k);
    }
    check(nat.tensors().size() == ref.tensors().size(), "tensor count");
    const auto* m = static_cast<const FabricModel*>(nat.native());
    for (size_t i = 0; i < ref.tensors().size() && i < nat.tensors().size(); ++i) {
        const Tensor &a = nat.tensors()[i], &b = ref.tensors()[i];
        check(a.name == b.name && a.type == b.type && a.nDims == b.nDims && !std::memcmp(a.dims, b.dims, 32) &&
                  a.shard == b.shard && a.fileOffset == b.fileOffset && a.logical == b.logical && a.bytes == b.bytes,
              "tensor " + b.name);
        const FabricTensor* f = FabricModelFindTensor(m, b.name.data(), b.name.size());
        check(f == &m->tensors[i], "find " + b.name);
    }
    check(!FabricModelFindTensor(m, "missing", 7), "missing tensor");

    Tokenizer t1, t2;
    bool l1 = t1.load(nat, e1), l2 = t2.load(ref, e2);
    check(l1 == l2, "tokenizer load");
    if (!l1 || !l2) return;
    check(t1.vocabSize() == t2.vocabSize() && t1.bos() == t2.bos() && t1.eos() == t2.eos() && t1.pre() == t2.pre(),
          "tokenizer info");
    size_t total = 0;
    for (auto& s : corpus()) {
        auto a = t1.encode(s), b = t2.encode(s);
        total += b.size();
        check(a == b, "encode " + s);
    }
    for (int32_t id = -1; id <= int32_t(t2.vocabSize()); ++id) {
        check(t1.decode(id) == t2.decode(id), "decode " + std::to_string(id));
        check(t1.isStop(id) == t2.isStop(id), "stop " + std::to_string(id));
    }
    std::printf("%s shards=%zu tensors=%zu vocab=%zu encoded=%zu\n", path.c_str(), ref.shards().size(),
                ref.tensors().size(), t2.vocabSize(), total);
}

void rejects(const std::filesystem::path& dir) {
    Builder a;
    a.str("general.architecture", "deepseek2");
    std::string good = a.file({"a.weight"});
    std::vector<std::string> bad = {"NOPE" + good.substr(4), good.substr(0, 30), good.substr(0, good.size() - 1),
                                    a.file({"a.weight", "a.weight"})};
    Builder c;
    c.num<uint16_t>("split.count", 2, 2);
    bad.push_back(c.file({"a.weight"}));
    for (size_t i = 0; i < bad.size(); ++i) {
        auto p = dir / ("bad" + std::to_string(i) + ".gguf");
        write(p, bad[i]);
        GgufModel n, r;
        std::string e;
        check(!n.open(p.string(), e, shared) && !r.open(p.string(), e, shared, true), "reject " + std::to_string(i));
    }
}

}  // namespace

int main(int argc, char** argv) {
    if (!FabricSpaceInit(64ull << 20) || !FabricSpaceForbidResolve()) return 1;
    if (argc > 1) {
        for (int i = 1; i < argc; ++i) compare(argv[i]);
    } else {
        auto dir = std::filesystem::temp_directory_path() / "fabric_model_test";
        std::filesystem::create_directories(dir);
        compare(fixture(dir, "deepseek-v3"));
        compare(fixture(dir, "kimi-k2"));
        rejects(dir);
        FabricSpaceDestroy();
        std::filesystem::remove_all(dir);
        std::printf("FABRIC_MODEL=%s\n", failures ? "FAIL" : "PASS");
        return failures ? 1 : 0;
    }
    FabricSpaceDestroy();
    std::printf("FABRIC_MODEL=%s\n", failures ? "FAIL" : "PASS");
    return failures ? 1 : 0;
}
