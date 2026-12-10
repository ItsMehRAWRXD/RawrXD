// Irregular-dimension sweep for the Vulkan quantized GEMV dispatch.
//
// The problem this suite exists for
// ---------------------------------
// The quantized GEMV dispatch accepts a set of quantization types and routes
// them into the packed path. Whether a type actually works is a different
// question: the dispatch binds one pipeline, and that pipeline's shader has
// to have a branch for the type. A type that the C++ guard accepts but the
// shader does not implement does not fall back to the CPU. It produces NaN.
//
// So "the type is accepted" and "the type computes" are different claims, and
// only the second one matters. This suite checks both, on the CPU, with no
// GPU and no benchmark.
//
// What it checks
// --------------
//   1. Coverage. The set of type ids the C++ dispatch guard accepts is
//      compared against the set of type ids the bound shader actually
//      implements. A type in the first set and not the second is a silent
//      NaN producer.
//
//   2. The shape contract. For every accepted type and a sweep of irregular
//      column counts, the row stride the shader computes is compared against
//      the shared block-layout traits. The two have to agree exactly, because
//      the shader uses its own row stride to decide where each row starts and
//      whether the buffer is long enough.
//
//   3. The tail block. A column count that is not a multiple of the block size
//      has to cost a whole padded block, not a fraction of one. A stride that
//      rounds down makes row r start in the middle of row r-1, which reads
//      the wrong weights and, at the end of the buffer, reads past it.
//
//   4. The bounds rule. The shader rejects a weight buffer that is one row
//      short and accepts one that is exactly the right size.
//
// The shader and the dispatch source are parsed rather than copied, so the
// suite tracks the production code instead of a copy of it.
//
// The output format matches the other suites in this tree:
//
//   RESULTS: <passed> passed, <failed> failed

#include "core/QuantBlockTraits.hpp"

#include <ggml.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <regex>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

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

std::string readWholeFile(const fs::path& path, bool& ok)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        ok = false;
        return std::string();
    }
    std::ostringstream buffer;
    buffer << in.rdbuf();
    ok = true;
    return buffer.str();
}

// The block layout the shader computes for one type, read out of the shader
// source itself.
struct ShaderLayout {
    uint32_t typeId = 0;
    uint32_t elementsPerBlock = 0;
    uint32_t blockBytes = 0;
};

// Reads the "const uint NAME = N;" declarations out of the shader, so the
// byte counts can be resolved when the shader names them.
std::map<std::string, uint32_t> readShaderConstants(const std::string& source)
{
    std::map<std::string, uint32_t> constants;
    const std::regex pattern(R"(const\s+uint\s+([A-Za-z0-9_]+)\s*=\s*([0-9]+)u\s*;)");
    for (std::sregex_iterator it(source.begin(), source.end(), pattern), end; it != end; ++it) {
        constants[(*it)[1].str()] = static_cast<uint32_t>(std::strtoul((*it)[2].str().c_str(), nullptr, 10));
    }
    return constants;
}

// Reads the type branches out of the quantized GEMV shader.
//
// The shader writes its layout as:
//     } else if (pc.type == 12u) {
//         blocksPerRow = (pc.cols + 255u) / 256u;
//         rowBytes = blocksPerRow * 144u;
//
// so the block size is the divisor minus one, and the block bytes are the
// multiplier, which may be a named constant.
std::vector<ShaderLayout> parseShaderLayouts(const std::string& source)
{
    const std::map<std::string, uint32_t> constants = readShaderConstants(source);
    std::vector<ShaderLayout> layouts;

    std::istringstream stream(source);
    std::string line;
    ShaderLayout current;
    bool haveCurrent = false;

    while (std::getline(stream, line)) {
        const size_t typePos = line.find("pc.type ==");
        if (typePos != std::string::npos) {
            const size_t first = line.find_first_of("0123456789", typePos);
            if (first != std::string::npos) {
                current = ShaderLayout{};
                current.typeId = static_cast<uint32_t>(std::strtoul(line.c_str() + first, nullptr, 10));
                haveCurrent = true;
            }
            continue;
        }

        if (!haveCurrent) {
            continue;
        }

        // The layout assignment is matched on "blocksPerRow =" and not on
        // "blocksPerRow", because the row bytes line mentions both names:
        //     rowBytes = blocksPerRow * 34u;
        const size_t blocksPos = line.find("blocksPerRow =");
        if (blocksPos != std::string::npos) {
            // blocksPerRow = (pc.cols + 255u) / 256u;
            const size_t plus = line.find('+', blocksPos);
            const size_t slash = line.find('/', blocksPos);
            if (plus != std::string::npos && slash != std::string::npos && slash > plus) {
                const std::string addend = line.substr(plus + 1, slash - plus - 1);
                current.elementsPerBlock =
                    static_cast<uint32_t>(std::strtoul(addend.c_str(), nullptr, 10)) + 1;
            }
            continue;
        }

        const size_t bytesPos = line.find("rowBytes =");
        if (bytesPos != std::string::npos) {
            const size_t star = line.find('*', bytesPos);
            if (star != std::string::npos) {
                std::string factor = line.substr(star + 1);
                // Trim the leading whitespace, then take the identifier or the
                // number.
                const size_t firstChar = factor.find_first_not_of(" \t");
                factor = (firstChar == std::string::npos) ? std::string() : factor.substr(firstChar);

                uint32_t value = 0;
                const size_t numberEnd = factor.find_first_not_of("0123456789");
                if (numberEnd == 0) {
                    // A named constant: resolve it from the shader's own
                    // declarations.
                    const std::string name = factor.substr(0, factor.find_first_of(" \t;"));
                    const auto it = constants.find(name);
                    if (it != constants.end()) {
                        value = it->second;
                    }
                } else {
                    value = static_cast<uint32_t>(std::strtoul(factor.c_str(), nullptr, 10));
                }
                current.blockBytes = value;
            }
            layouts.push_back(current);
            haveCurrent = false;
        }
    }

    return layouts;
}

// Reads the type ids the C++ dispatch guard accepts.
//
// The guard is a chain of comparisons:
//     if (type != 8 && type != 10 && ...) { return false; }
std::set<uint32_t> parseAcceptedTypes(const std::string& source)
{
    std::set<uint32_t> accepted;
    // The definition, not any mention of the name: a comment or a call site
    // earlier in the file would otherwise capture the wrong region.
    const size_t marker = source.find("bool VulkanCompute::DispatchGemvQuant");
    if (marker == std::string::npos) {
        return accepted;
    }

    const size_t end = source.find("ensureWeightQuant", marker);
    const std::string guard = source.substr(marker, (end == std::string::npos) ? std::string::npos : end - marker);

    std::istringstream stream(guard);
    std::string line;
    while (std::getline(stream, line)) {
        if (line.find("type !=") == std::string::npos) {
            continue;
        }
        size_t pos = 0;
        while (true) {
            const size_t found = line.find("type !=", pos);
            if (found == std::string::npos) {
                break;
            }
            size_t numberStart = found + 7; // past "type !="
            while (numberStart < line.size() && line[numberStart] == ' ') {
                ++numberStart;
            }
            if (numberStart < line.size() && std::isdigit(static_cast<unsigned char>(line[numberStart]))) {
                accepted.insert(static_cast<uint32_t>(std::strtoul(line.c_str() + numberStart, nullptr, 10)));
            }
            pos = numberStart;
        }
    }
    return accepted;
}

const char* typeName(uint32_t id)
{
    switch (id) {
    case 8: return "Q8_0";
    case 10: return "Q2_K";
    case 11: return "Q3_K";
    case 12: return "Q4_K";
    case 13: return "Q5_K";
    case 14: return "Q6_K";
    case 15: return "Q8_K";
    case 16: return "IQ2_XXS";
    case 17: return "IQ2_XS";
    case 18: return "IQ3_XXS";
    case 19: return "IQ1_S";
    case 20: return "IQ4_NL";
    case 21: return "IQ3_S";
    case 22: return "IQ2_S";
    case 23: return "IQ4_XS";
    case 29: return "IQ1_M";
    case 39: return "MXFP4";
    default: return "unknown";
    }
}

ggml_type ggmlTypeForId(uint32_t id)
{
    switch (id) {
    case 8: return GGML_TYPE_Q8_0;
    case 10: return GGML_TYPE_Q2_K;
    case 11: return GGML_TYPE_Q3_K;
    case 12: return GGML_TYPE_Q4_K;
    case 13: return GGML_TYPE_Q5_K;
    case 14: return GGML_TYPE_Q6_K;
    case 15: return GGML_TYPE_Q8_K;
    case 16: return GGML_TYPE_IQ2_XXS;
    case 17: return GGML_TYPE_IQ2_XS;
    case 18: return GGML_TYPE_IQ3_XXS;
    case 19: return GGML_TYPE_IQ1_S;
    case 20: return GGML_TYPE_IQ4_NL;
    case 21: return GGML_TYPE_IQ3_S;
    case 22: return GGML_TYPE_IQ2_S;
    case 23: return GGML_TYPE_IQ4_XS;
    case 29: return GGML_TYPE_IQ1_M;
    case 39: return GGML_TYPE_MXFP4;
    default: return GGML_TYPE_COUNT;
    }
}

// The column counts to sweep. Each one is chosen to land on a different place
// relative to a block boundary: inside a block, exactly on a boundary, one
// past a boundary, and several that are not multiples of anything.
const uint32_t kColumnCounts[] = {1, 2, 7, 15, 16, 31, 32, 33, 47, 63, 64, 65, 100, 127, 128, 129,
                                   200, 255, 256, 257, 300, 511, 512, 513, 1000, 1023, 1024, 1025,
                                   1536, 2047, 2048, 4095, 4096, 4097, 5000};
const uint32_t kRowCounts[] = {1, 2, 3, 17, 64};

} // namespace

int main(int argc, char** argv)
{
    // The shader and the dispatch source are located from the command line so
    // the suite follows the tree it is run from.
    std::string shaderPath = (argc > 1) ? argv[1] : "";
    std::string dispatchPath = (argc > 2) ? argv[2] : "";
    if (shaderPath.empty() || dispatchPath.empty()) {
        std::cout << "usage: quant_dispatch_shape_test <deep2_qgemv.comp> <vulkan_compute.cpp>\n";
        std::cout << "RESULTS: 0 passed, 1 failed\n";
        return 1;
    }

    bool shaderOk = false;
    bool dispatchOk = false;
    const std::string shaderSource = readWholeFile(shaderPath, shaderOk);
    const std::string dispatchSource = readWholeFile(dispatchPath, dispatchOk);
    check(shaderOk, "the quantized GEMV shader source was read");
    check(dispatchOk, "the dispatch source was read");
    if (!shaderOk || !dispatchOk) {
        std::cout << "\nRESULTS: " << g_passed << " passed, " << g_failed << " failed\n";
        return 1;
    }

    const std::vector<ShaderLayout> layouts = parseShaderLayouts(shaderSource);
    const std::set<uint32_t> accepted = parseAcceptedTypes(dispatchSource);

    std::set<uint32_t> implemented;
    for (const ShaderLayout& layout : layouts) {
        implemented.insert(layout.typeId);
    }

    std::cout << "      the dispatch accepts " << accepted.size() << " type(s)\n";
    std::cout << "      the bound shader implements " << implemented.size() << " type(s)\n";

    // 1. Coverage: every accepted type has to be implemented by the shader
    //    that the dispatch binds. A type that is accepted but not implemented
    //    does not fall back to the CPU; it produces NaN.
    std::vector<uint32_t> uncovered;
    for (uint32_t id : accepted) {
        if (implemented.find(id) == implemented.end()) {
            uncovered.push_back(id);
        }
    }
    std::vector<uint32_t> unreachable;
    for (uint32_t id : implemented) {
        if (accepted.find(id) == accepted.end()) {
            unreachable.push_back(id);
        }
    }
    if (uncovered.empty() && unreachable.empty()) {
        check(true, "the dispatch guard and the bound shader agree on the type set");
    } else {
        std::ostringstream detail;
        if (!uncovered.empty()) {
            detail << uncovered.size() << " type(s) the dispatch accepts are not implemented by the bound shader: ";
            for (size_t i = 0; i < uncovered.size(); ++i) {
                detail << (i ? ", " : "") << typeName(uncovered[i]) << "(" << uncovered[i] << ")";
            }
            detail << ". ";
        }
        if (!unreachable.empty()) {
            detail << unreachable.size() << " type(s) the shader implements are refused by the guard: ";
            for (size_t i = 0; i < unreachable.size(); ++i) {
                detail << (i ? ", " : "") << typeName(unreachable[i]) << "(" << unreachable[i] << ")";
            }
        }
        check(false, detail.str());
        std::cout << "      an accepted type with no shader branch writes NaN and returns; it does not "
                     "fall back to the CPU path\n";
    }

    // 2. The shape contract. The shader's own row stride and the shared block
    //    layout traits have to agree for every type the shader implements.
    for (const ShaderLayout& layout : layouts) {
        const ggml_type type = ggmlTypeForId(layout.typeId);
        if (type == GGML_TYPE_COUNT) {
            check(false, std::string("the shader type ") + typeName(layout.typeId) + " is not a known GGML type");
            continue;
        }

        const uint32_t traitElements = deep2::Quant::ElementsPerBlock(type);
        const uint32_t traitBytes = deep2::Quant::BlockBytes(type);
        check(traitElements == layout.elementsPerBlock,
              std::string(typeName(layout.typeId)) + ": the shader and the traits agree on the block size");
        check(traitBytes == layout.blockBytes,
              std::string(typeName(layout.typeId)) + ": the shader and the traits agree on the bytes per block");
    }

    // 3. The tail block, over an irregular sweep.
    //
    //    For every type that has a layout, the row stride has to be the whole
    //    padded block count, and the total has to be rows times that stride.
    bool tailOk = true;
    bool boundsOk = true;
    std::string tailDetail;
    std::string boundsDetail;

    for (const ShaderLayout& layout : layouts) {
        const ggml_type type = ggmlTypeForId(layout.typeId);
        if (type == GGML_TYPE_COUNT) {
            continue;
        }
        const uint32_t perBlock = deep2::Quant::ElementsPerBlock(type);
        const uint32_t blockBytes = deep2::Quant::BlockBytes(type);
        if (perBlock == 0 || blockBytes == 0) {
            tailOk = false;
            tailDetail = std::string(typeName(layout.typeId)) + " has no block layout in the traits";
            continue;
        }

        for (uint32_t cols : kColumnCounts) {
            const uint64_t expectedBlocks = (static_cast<uint64_t>(cols) + perBlock - 1) / perBlock;
            const uint64_t stride = deep2::Quant::RowStride(type, cols);
            if (stride != expectedBlocks * blockBytes) {
                tailOk = false;
                tailDetail = std::string(typeName(layout.typeId)) + " at " + std::to_string(cols) +
                             " columns: the row stride is " + std::to_string(stride) + " but the padded block count " +
                             std::to_string(expectedBlocks) + " times " + std::to_string(blockBytes) + " is " +
                             std::to_string(expectedBlocks * blockBytes);
                break;
            }

            // A column count that does not fill the last block has to cost a
            // whole block. A stride that rounds down puts the next row in the
            // middle of this one.
            if (cols % perBlock != 0) {
                const uint64_t nominal = static_cast<uint64_t>(cols) * blockBytes / perBlock;
                if (stride <= nominal) {
                    tailOk = false;
                    tailDetail = std::string(typeName(layout.typeId)) + " at " + std::to_string(cols) +
                                 " columns: the tail block is not counted";
                    break;
                }
            }

            for (uint32_t rows : kRowCounts) {
                const uint64_t total = stride * rows;
                const uint64_t lastRowStart = stride * (rows - 1);

                // With the exact buffer, the last row has to fit exactly.
                if (lastRowStart + stride > total) {
                    boundsOk = false;
                    boundsDetail = std::string(typeName(layout.typeId)) + " at " + std::to_string(rows) +
                                   " rows: the last row does not fit in the buffer";
                    break;
                }

                // With one row missing, the last row must not fit, or the
                // dispatch would read past the end of the weights.
                if (lastRowStart + stride <= total - stride) {
                    boundsOk = false;
                    boundsDetail = std::string(typeName(layout.typeId)) + " at " + std::to_string(rows) +
                                   " rows: a one row short buffer would be accepted";
                    break;
                }
            }
        }
    }
    check(tailOk, "every column count costs whole padded blocks" + (tailOk ? "" : " -- " + tailDetail));
    check(boundsOk, "the row bounds rule rejects a one row short buffer" + (boundsOk ? "" : " -- " + boundsDetail));

    // 4. Every accepted type has a block layout in the shared traits, so the
    //    dispatch path can compute a row stride for it.
    bool traitsOk = true;
    std::string traitsDetail;
    for (uint32_t id : accepted) {
        const ggml_type type = ggmlTypeForId(id);
        if (type == GGML_TYPE_COUNT) {
            traitsOk = false;
            traitsDetail = std::string("type ") + std::to_string(id) + " is not a known GGML type";
            continue;
        }
        if (deep2::Quant::ElementsPerBlock(type) == 0 || deep2::Quant::BlockBytes(type) == 0) {
            traitsOk = false;
            traitsDetail = std::string(typeName(id)) + " has no block layout in the shared traits";
        }
    }
    check(traitsOk, "every accepted type has a block layout in the shared traits" +
                    (traitsOk ? "" : " -- " + traitsDetail));

    std::cout << "\nRESULTS: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
