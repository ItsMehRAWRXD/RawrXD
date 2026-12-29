// GUI-RUN acceptance fixture (Batch 3B).
// Deterministic: reports its working directory, writes fixed stdout + stderr,
// and exits with a known nonzero code so the harness can verify cwd, output
// capture and exit-code propagation through the production Run command.
#include <cstdio>
#include <direct.h>
#include <cstdlib>

int main() {
    char cwd[4096] = {0};
    if (_getcwd(cwd, static_cast<int>(sizeof(cwd))) == nullptr) {
        std::snprintf(cwd, sizeof(cwd), "<getcwd-failed>");
    }
    std::printf("RAWRXD_RUN_STDOUT cwd=%s\n", cwd);
    std::fflush(stdout);
    std::fprintf(stderr, "RAWRXD_RUN_STDERR deterministic-stderr\n");
    std::fflush(stderr);
    return 42;  // known nonzero exit code
}