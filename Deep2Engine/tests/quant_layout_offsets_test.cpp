// The Vulkan shader's view of a quant block, checked against the C layout.
//
// The problem this suite exists for
// ---------------------------------
// A quantized GEMV shader reads a packed block at hardcoded byte offsets. The
// offsets are a property of the block format, and they are not the same for
// every format: the Q2_K block in the GGUF format this project uses puts its
// scales first and its two super-block scales last, while the Q4_K and Q6_K
// blocks put the super-block scale first.
//
// A shader that uses the wrong offsets does not crash and does not produce
// NaN. It produces plausible-looking weights read from the wrong bytes, and
// the failure shows up much later as slightly wrong logits. This suite makes
// the offsets a checked property instead of a comment.
//
// The offsets are read out of the shader source, so the suite tracks the
// production code rather than a copy of it, and they are compared against the
// C struct definitions in ggml-common.h, which is the format the GGUF files
// on disk actually use.
//
// The output format matches the other suites in this tree:
//
//   RESULTS: <passed> passed, <failed> failed

// The block layouts live behind ggml's own declaration guard. Defining it
// here is what the ggml sources do before including this header.
#define GGML_COMMON_DECL_C
#include "ggml-common.h"

#include <cstddef>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <map>
#include <regex>
#include <sstream>
#include <string>

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool condition, const std::string& what)
{
    if (condition) {
        ++g_passed;
        std::cout << "PASS  " << what << "\n";
    } else {
        ++g_failed;
        std::cout << "FAIL  " << what << "\n";
    }
}

// Reads the "const uint NAME = N;" declarations out of the shader.
std::map<std::string, uint32_t> readShaderConstants(const std::string& path, bool& ok)
{
    std::map<std::string, uint32_t> values;
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        ok = false;
        return values;
    }
    ok = true;

    std::ostringstream buffer;
    buffer << in.rdbuf();
    const std::string source = buffer.str();

    const std::regex pattern(R"(const\s+uint\s+([A-Za-z0-9_]+)\s*=\s*([0-9]+)u\s*;)");
    for (std::sregex_iterator it(source.begin(), source.end(), pattern), end; it != end; ++it) {
        values[(*it)[1].str()] = static_cast<uint32_t>(std::stoul((*it)[2].str()));
    }
    return values;
}

void expectOffset(const std::map<std::string, uint32_t>& shader,
                  const std::string& name,
                  size_t expected,
                  const std::string& what)
{
    const auto it = shader.find(name);
    if (it == shader.end()) {
        check(false, what + " (the shader does not declare " + name + ")");
        return;
    }
    if (it->second == expected) {
        check(true, what);
    } else {
        check(false, what + " (the shader says " + std::to_string(it->second) + ", the block says " +
                           std::to_string(expected) + ")");
    }
}

} // namespace

int main(int argc, char** argv)
{
    std::string shaderPath = (argc > 1) ? argv[1] : "";
    if (shaderPath.empty()) {
        std::cout << "usage: quant_layout_offsets_test <deep2_qgemv.comp>\n";
        std::cout << "RESULTS: 0 passed, 1 failed\n";
        return 1;
    }

    bool ok = false;
    const std::map<std::string, uint32_t> shader = readShaderConstants(shaderPath, ok);
    check(ok, "the shader source was read");
    if (!ok) {
        std::cout << "\nRESULTS: " << g_passed << " passed, " << g_failed << " failed\n";
        return 1;
    }

    // Q8_0: { ggml_half d; int8_t qs[32]; }
    expectOffset(shader, "Q8_0_BYTES", sizeof(block_q8_0), "Q8_0: the block size matches the struct");
    expectOffset(shader, "Q8_0_OFF_D", offsetof(block_q8_0, d), "Q8_0: the scale offset matches the struct");
    expectOffset(shader, "Q8_0_OFF_QS", offsetof(block_q8_0, qs), "Q8_0: the quants offset matches the struct");

    // Q2_K: { uint8_t scales[16]; uint8_t qs[64]; ggml_half d; ggml_half dmin; }
    expectOffset(shader, "Q2K_BYTES", sizeof(block_q2_K), "Q2_K: the block size matches the struct");
    expectOffset(shader, "Q2K_OFF_SCALES", offsetof(block_q2_K, scales), "Q2_K: the scales offset matches the struct");
    expectOffset(shader, "Q2K_OFF_QS", offsetof(block_q2_K, qs), "Q2_K: the quants offset matches the struct");
    expectOffset(shader, "Q2K_OFF_D", offsetof(block_q2_K, d), "Q2_K: the super-block scale offset matches the struct");
    expectOffset(shader, "Q2K_OFF_DMIN", offsetof(block_q2_K, dmin), "Q2_K: the super-block min offset matches the struct");

    // Q4_K: { ggml_half d; ggml_half dmin; uint8_t scales[12]; uint8_t qs[128]; }
    expectOffset(shader, "Q4K_BYTES", sizeof(block_q4_K), "Q4_K: the block size matches the struct");
    expectOffset(shader, "Q4K_OFF_D", offsetof(block_q4_K, d), "Q4_K: the super-block scale offset matches the struct");
    expectOffset(shader, "Q4K_OFF_DMIN", offsetof(block_q4_K, dmin), "Q4_K: the super-block min offset matches the struct");
    expectOffset(shader, "Q4K_OFF_SCALES", offsetof(block_q4_K, scales), "Q4_K: the scales offset matches the struct");
    expectOffset(shader, "Q4K_OFF_QS", offsetof(block_q4_K, qs), "Q4_K: the quants offset matches the struct");

    // Q6_K: { uint8_t ql[128]; uint8_t qh[64]; int8_t scales[16]; ggml_half d; }
    expectOffset(shader, "Q6K_BYTES", sizeof(block_q6_K), "Q6_K: the block size matches the struct");
    expectOffset(shader, "Q6K_OFF_QL", offsetof(block_q6_K, ql), "Q6_K: the low quants offset matches the struct");
    expectOffset(shader, "Q6K_OFF_QH", offsetof(block_q6_K, qh), "Q6_K: the high quants offset matches the struct");
    expectOffset(shader, "Q6K_OFF_SCALES", offsetof(block_q6_K, scales), "Q6_K: the scales offset matches the struct");
    expectOffset(shader, "Q6K_OFF_D", offsetof(block_q6_K, d), "Q6_K: the super-block scale offset matches the struct");

    std::cout << "\nRESULTS: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
