#include "agentic/WorkspaceToolPathPolicy.hpp"
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <chrono>

namespace fs = std::filesystem;
namespace policy = RawrXD::Agent::WorkspacePathPolicy;
static int failures = 0;
static void check(bool result, const char* label) {
    if (!result) { std::cerr << "FAIL: " << label << "\n"; ++failures; }
}
int main() {
    std::error_code ec;
    const auto token = std::chrono::steady_clock::now().time_since_epoch().count();
    auto temp = fs::temp_directory_path() / ("rawrxd-workspace-" + std::to_string(token));
    auto root = temp / "workspace";
    auto other = temp / "outside";
    fs::create_directories(root / "src", ec);
    if (ec) return 2;
    fs::create_directories(other, ec);
    if (ec) return 2;
    std::ofstream(root / "src" / "owned.cpp") << "authorized";
    std::ofstream(other / "secret.cpp") << "outside";
    std::string error;
    check(!policy::Resolve(root, ".", error).empty(), "root allowed");
    check(!policy::Resolve(root, "src/owned.cpp", error).empty(), "owned file allowed");
    check(!policy::Resolve(root, "src/future.cpp", error).empty(), "new child allowed");
    check(policy::Resolve(root, "../outside/secret.cpp", error).empty(), "parent escape rejected");
    check(policy::Resolve(root, (other / "secret.cpp").string(), error).empty(),
          "absolute external rejected");
    check(policy::Resolve(root / "missing", "test.cpp", error).empty(),
          "missing workspace root rejected");
    check(policy::Resolve(root, std::string("name\0shadow", 11), error).empty(),
          "embedded NUL rejected");
    fs::create_symlink(other / "secret.cpp", root / "src" / "linked.cpp", ec);
    if (!ec) check(policy::Resolve(root, "src/linked.cpp", error).empty(),
                   "symlinked external file rejected");
    ec.clear();
    fs::create_directory_symlink(other, root / "linked-dir", ec);
    if (!ec) check(policy::Resolve(root, "linked-dir/secret.cpp", error).empty(),
                   "symlinked external ancestor rejected");
    fs::remove_all(temp, ec);
    if (failures) return 1;
    std::cout << "workspace canonical boundary PASS (symlink checks when supported)\n";
    return 0;
}
