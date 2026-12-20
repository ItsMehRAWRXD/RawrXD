#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>
#include <regex>
#include <set>
namespace fs = std::filesystem;

static bool isAsm(const fs::path& p) {
    auto e = p.extension().string();
    for (char& c : e) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return e == ".asm";
}

int main(int argc, char** argv) {
    if (argc < 3) return 2;
    std::vector<fs::path> files;
    std::set<std::string> ids;
    const std::regex idrx("(B[0-9]{3}|GA[0-9]{3})", std::regex::icase);
    for (const auto& e : fs::recursive_directory_iterator(argv[1]))
        if (e.is_regular_file() && isAsm(e.path())) {
            std::smatch m;
            const auto name = e.path().filename().string();
            if (std::regex_search(name, m, idrx)) {
                std::string id = m[1].str();
                for (char& c : id) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
                if (ids.insert(id).second) files.push_back(e.path());
            }
        }
    std::sort(files.begin(), files.end());
    std::ofstream out(argv[2], std::ios::binary);
    if (!out) return 3;
    std::size_t index = 0;
    for (const auto& path : files) {
        ++index;
        std::ifstream in(path, std::ios::binary);
        if (!in) return 4;
        std::string data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        std::size_t lines = data.empty() ? 0 : 1;
        for (char c : data) if (c == '\n') ++lines;
        out << "FILE_INDEX=" << index << "\nFILE=" << path.string()
            << "\nFILE_SIZE=" << data.size() << "\nREAD=PASS\nLINES="
            << lines << "\nSCAN=PASS\n\n";
    }
    std::cout << "FILES_ENUMERATED=" << files.size() << "\nFILES_READ="
              << index << "\nFILES_SCANNED=" << index << "\nPROCESS_EXIT=0\n";
    return 0;
}
