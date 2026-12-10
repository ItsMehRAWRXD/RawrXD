// cross_codec.cpp -- prove the zlib build's decompress() auto-detects an RXDN
// (native-fallback) stream produced by a no-zlib build, and vice versa.
//   cross_codec encode <in> <out>   (compress; producer determines format)
//   cross_codec decode <in> <out>   (decompress; auto-detects format)
#include "codec/compression_core.h"
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

static std::vector<std::uint8_t> ReadAll(const char* path) {
    FILE* f = fopen(path, "rb");
    if (!f) return {};
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    std::vector<std::uint8_t> v(n > 0 ? n : 0);
    if (n > 0) fread(v.data(), 1, (std::size_t)n, f);
    fclose(f);
    return v;
}

int main(int argc, char** argv) {
    if (argc != 4) { std::printf("usage: cross_codec encode|decode <in> <out>\n"); return 2; }
    const std::string mode = argv[1];
    const std::vector<std::uint8_t> in = ReadAll(argv[2]);
    FILE* fo = fopen(argv[3], "wb");
    if (!fo) { std::printf("cannot open output\n"); return 2; }
    if (mode == "encode") {
        const auto r = rawrxd::compression::compress(in.data(), in.size());
        if (r.status != rawrxd::compression::Status::Ok) { std::printf("encode failed\n"); fclose(fo); return 1; }
        fwrite(r.bytes.data(), 1, r.bytes.size(), fo);
        std::printf("encoded %zu -> %zu (magic %02x %02x %02x %02x)\n", in.size(),
                    r.bytes.size(), r.bytes.size() >= 4 ? r.bytes[0] : 0,
                    r.bytes.size() >= 4 ? r.bytes[1] : 0,
                    r.bytes.size() >= 4 ? r.bytes[2] : 0,
                    r.bytes.size() >= 4 ? r.bytes[3] : 0);
    } else {
        const auto r = rawrxd::compression::decompress(
            in.data(), in.size(), rawrxd::compression::MaxOutputBytes);
        if (r.status != rawrxd::compression::Status::Ok) { std::printf("decode failed\n"); fclose(fo); return 1; }
        fwrite(r.bytes.data(), 1, r.bytes.size(), fo);
        std::printf("decoded %zu -> %zu\n", in.size(), r.bytes.size());
    }
    fclose(fo);
    return 0;
}