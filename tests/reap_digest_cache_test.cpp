#include "deep2/ReapDigestCache.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>

int main(int argc, char** argv) {
    if (argc != 2) return 2;
    const std::filesystem::path root = argv[1];
    std::filesystem::remove_all(root);
    std::filesystem::create_directories(root);
    const auto payload = root / "payload.gguf";
    const auto cache = root / "digest-cache.tsv";
    {
        std::ofstream out(payload, std::ios::binary);
        out << "payload-v1";
    }

    Deep2::ReapDigestCache::Store writer;
    if (!writer.Load(cache)) return 3;
    writer.RecordFresh(payload, std::string(64, 'a'), 10);
    if (!writer.Save()) return 4;

    Deep2::ReapDigestCache::Store reader;
    if (!reader.Load(cache)) return 5;
    std::string digest;
    if (!reader.Lookup(payload, digest) || digest != std::string(64, 'a')) return 6;

    {
        std::ofstream out(payload, std::ios::binary | std::ios::trunc);
        out << "payload-v2-with-different-size";
    }
    if (reader.Lookup(payload, digest)) return 7;

    {
        std::ofstream out(cache, std::ios::binary | std::ios::trunc);
        out << "corrupt\n";
    }
    Deep2::ReapDigestCache::Store corrupt;
    if (corrupt.Load(cache)) return 8;
    std::cout << "PASS digest cache reuse/invalidation/corruption" << std::endl;
    return 0;
}
