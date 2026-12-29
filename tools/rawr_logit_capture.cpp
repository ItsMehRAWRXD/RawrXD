#include "../src/deep2/NativeLogitCapture.hpp"

#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <limits>
#include <string>
#include <vector>

using namespace RawrXD::Deep2::Parity;

namespace {
bool ParseU32(const char* text, std::uint32_t& value) {
    if (!text || !*text) return false;
    char* end = nullptr;
    const unsigned long parsed = std::strtoul(text, &end, 10);
    if (end == text || *end != '\0' || parsed > std::numeric_limits<std::uint32_t>::max())
        return false;
    value = static_cast<std::uint32_t>(parsed);
    return true;
}

bool ReadRaw(const std::filesystem::path& path, std::uint32_t vocabulary,
             std::vector<float>& values) {
    std::ifstream input(path, std::ios::binary);
    if (!input) return false;
    input.seekg(0, std::ios::end);
    const auto bytes = input.tellg();
    const std::uint64_t expected = std::uint64_t(vocabulary) * sizeof(float);
    if (bytes < 0 || std::uint64_t(bytes) != expected) return false;
    input.seekg(0, std::ios::beg);
    values.resize(vocabulary);
    input.read(reinterpret_cast<char*>(values.data()), static_cast<std::streamsize>(expected));
    if (!input) return false;
    for (float value : values) if (!std::isfinite(value)) return false;
    return true;
}
}

int main(int argc, char** argv) {
    if (argc < 5 || argc > 6) {
        std::fprintf(stderr,
                     "Usage: rawr_logit_capture output.rxl vocabulary tokens.txt raw_dir [prefix]\n");
        return 2;
    }
    std::uint32_t vocabulary = 0;
    if (!ParseU32(argv[2], vocabulary) || vocabulary == 0 || vocabulary > 1048576) {
        std::fprintf(stderr, "INVALID_VOCABULARY\n");
        return 2;
    }
    std::ifstream tokenFile(argv[3]);
    if (!tokenFile) {
        std::fprintf(stderr, "TOKEN_FILE_OPEN_FAILED\n");
        return 1;
    }
    std::vector<std::uint32_t> tokens;
    std::uint64_t token = 0;
    while (tokenFile >> token) {
        if (token >= vocabulary || token > std::numeric_limits<std::uint32_t>::max()) {
            std::fprintf(stderr, "TOKEN_OUT_OF_RANGE index=%zu\n", tokens.size());
            return 1;
        }
        tokens.push_back(static_cast<std::uint32_t>(token));
    }
    if (tokens.empty() || tokens.size() > std::numeric_limits<std::uint32_t>::max()) {
        std::fprintf(stderr, "TOKEN_FILE_EMPTY_OR_TOO_LARGE\n");
        return 1;
    }
    const std::string prefix = argc == 6 ? argv[5] : "d2_logits_pos";
    CaptureWriter writer(argv[1], vocabulary, static_cast<std::uint32_t>(tokens.size()));
    for (std::size_t pos = 0; pos < tokens.size(); ++pos) {
        std::vector<float> values;
        const auto path = std::filesystem::path(argv[4]) /
                          (prefix + std::to_string(pos) + ".bin");
        if (!ReadRaw(path, vocabulary, values) ||
            !writer.Append(static_cast<std::uint32_t>(pos), tokens[pos], values)) {
            std::fprintf(stderr, "CAPTURE_APPEND_FAILED pos=%zu path=%s\n",
                         pos, path.string().c_str());
            return 1;
        }
    }
    if (!writer.Finish()) {
        std::fprintf(stderr, "CAPTURE_FINISH_FAILED\n");
        return 1;
    }
    std::printf("CAPTURE_OK path=%s positions=%zu vocabulary=%u\n",
                argv[1], tokens.size(), vocabulary);
    return 0;
}
