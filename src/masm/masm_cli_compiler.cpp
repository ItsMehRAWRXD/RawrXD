#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

extern "C" {
    int __fastcall RgieCoff_AssembleAndLinkInMemory(
        const char* asmSourceUtf8,
        size_t asmLen,
        uint8_t* outImageBuf,
        size_t outImageCap,
        size_t* outImageWritten,
        bool emitDll);
}

static bool HasExtensionCaseInsensitive(const std::string& path, const char* ext) {
    size_t elen = std::strlen(ext);
    if (path.size() < elen) return false;
    std::string tail = path.substr(path.size() - elen);
    for (char& c : tail) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return tail == ext;
}

int main(int argc, char** argv) {
    std::string inputPath;
    std::string outputPath;
    bool emitDll = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if ((arg == "-o" || arg == "/Fo" || arg == "/Fe") && i + 1 < argc) {
            outputPath = argv[++i];
        } else if (arg.rfind("/Fo", 0) == 0) {
            outputPath = arg.substr(3);
        } else if (arg.rfind("/Fe", 0) == 0) {
            outputPath = arg.substr(3);
        } else if (arg == "/LD" || arg == "--dll" || arg == "-shared") {
            emitDll = true;
        } else if (arg == "-h" || arg == "--help") {
            std::printf("Usage: masm_cli_compiler <input.asm> -o <output.exe|dll> [--dll]\n");
            return 0;
        } else if (arg[0] != '-' && arg[0] != '/') {
            inputPath = arg;
        }
    }

    if (inputPath.empty()) {
        std::fprintf(stderr, "[masm_cli_compiler] error: missing input .asm file\n");
        return 1;
    }

    if (outputPath.empty()) {
        size_t dot = inputPath.find_last_of('.');
        std::string stem = (dot == std::string::npos) ? inputPath : inputPath.substr(0, dot);
        outputPath = stem + (emitDll ? ".dll" : ".exe");
    } else if (HasExtensionCaseInsensitive(outputPath, ".dll")) {
        emitDll = true;
    }

    std::ifstream in(inputPath, std::ios::binary);
    if (!in) {
        std::fprintf(stderr, "[masm_cli_compiler] error: cannot open '%s'\n", inputPath.c_str());
        return 2;
    }

    std::string source((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (source.empty()) {
        std::fprintf(stderr, "[masm_cli_compiler] error: empty source '%s'\n", inputPath.c_str());
        return 3;
    }

    constexpr size_t kMaxImageBytes = 16 * 1024 * 1024;
    std::vector<uint8_t> imageBuf(kMaxImageBytes, 0);
    size_t bytesWritten = 0;

    int rc = RgieCoff_AssembleAndLinkInMemory(
        source.data(),
        source.size(),
        imageBuf.data(),
        imageBuf.size(),
        &bytesWritten,
        emitDll);

    if (rc != 0 || bytesWritten == 0) {
        std::fprintf(stderr, "[masm_cli_compiler] error: in-memory COFF/PE emit failed (rc=%d, bytes=%zu)\n", rc, bytesWritten);
        return (rc != 0) ? rc : 4;
    }

    std::ofstream out(outputPath, std::ios::binary | std::ios::trunc);
    if (!out) {
        std::fprintf(stderr, "[masm_cli_compiler] error: cannot write '%s'\n", outputPath.c_str());
        return 5;
    }

    out.write(reinterpret_cast<const char*>(imageBuf.data()), static_cast<std::streamsize>(bytesWritten));
    out.flush();
    if (!out.good()) {
        std::fprintf(stderr, "[masm_cli_compiler] error: disk flush failed for '%s'\n", outputPath.c_str());
        return 6;
    }

    std::printf("[masm_cli_compiler] emitted %zu bytes -> %s\n", bytesWritten, outputPath.c_str());
    return 0;
}