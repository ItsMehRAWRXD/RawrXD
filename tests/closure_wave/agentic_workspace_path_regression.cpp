#include "backend/AgenticWorkspacePath.h"
#include <filesystem>
#include <fstream>
#include <iostream>
#include <chrono>
#include <string>
#include <system_error>

namespace fs = std::filesystem;
using RawrXD::Backend::AgenticWorkspacePath::WithinWorkspace;

int main() {
    int failures=0, assertions=0, symlinks=0;
    const auto check=[&](bool condition,const char* label){
        ++assertions;
        if (!condition) { std::cerr << "FAIL " << label << '\n'; ++failures; }
    };
    const auto seed=std::chrono::steady_clock::now().time_since_epoch().count();
    const fs::path temp=fs::temp_directory_path()/ ("rawrxd-path-regression-"+std::to_string(seed));
    const fs::path root=temp/"workspace";
    const fs::path outside=temp/"outside";
    const fs::path similarlyNamed=temp/"workspace-plus";
    std::error_code ec;
    fs::create_directories(root/".git",ec);
    fs::create_directories(outside,ec);
    fs::create_directories(similarlyNamed,ec);
    if (ec) { std::cerr << "fixture setup failed: "<<ec.message()<<'\n'; return 2; }
    const auto cleanup=[&]{
        std::error_code cleanupError;
        fs::remove_all(temp,cleanupError);
    };
    try {
        std::ofstream(root/".env") << "SECRET_PLACEHOLDER=TEST\n";
        std::ofstream(outside/"foreign.txt") << "outside\n";
        check(WithinWorkspace(root,root),"workspace root allowed for directory list");
        check(WithinWorkspace(root/".env",root),"dotfile inside workspace allowed");
        check(WithinWorkspace(root/".git",root),"dot-prefixed directory allowed");
        check(WithinWorkspace(root/"new"/"nested.txt",root),"missing new file inside workspace allowed");
        check(!WithinWorkspace(outside/"foreign.txt",root),"absolute outside denied");
        check(!WithinWorkspace(similarlyNamed/"file.txt",root),"sibling prefix collision denied");
        check(!WithinWorkspace(root/".."/"outside"/"foreign.txt",root),"parent traversal denied");
        check(!WithinWorkspace(root/"new"/".."/".."/"outside"/"foreign.txt",root),"deep traversal denied");
        check(!WithinWorkspace({},root),"empty target denied");
        check(!WithinWorkspace(root,{}),"empty root denied");
        check(!WithinWorkspace(root,temp/"missing-workspace"),"missing workspace root denied");
        fs::create_directory_symlink(outside,root/"outside-link",ec);
        if (!ec) {
            ++symlinks;
            check(!WithinWorkspace(root/"outside-link"/"foreign.txt",root),"symlinked ancestor escape denied");
            check(!WithinWorkspace(root/"outside-link"/"not-created.txt",root),"symlinked ancestor with absent target denied");
        } else { std::cout << "SKIP symlink escape checks: " << ec.message() << '\n'; }
        ec.clear();
        fs::create_directory_symlink(root/".git",root/"inside-link",ec);
        if (!ec) {
            ++symlinks;
            check(WithinWorkspace(root/"inside-link"/"newfile.txt",root),"in-workspace symlink resolves within trusted root");
        } else { std::cout << "SKIP symlink internal check: " << ec.message() << '\n'; }
    } catch (const std::exception& ex) {
        cleanup(); std::cerr << "fixture error: " << ex.what() << '\n'; return 2;
    }
    cleanup();
    if (failures) return 1;
    std::cout << "AGENTIC_WORKSPACE_PATH=PASS assertions=" << assertions
              << " symlinks=" << symlinks << " CERTIFIED=0\n";
    return 0;
}
