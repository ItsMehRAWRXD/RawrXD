// Minimal Fabric E2E test - isolate crash
#include <cstdio>
#include <cstdint>

extern "C" {
    uint64_t FabricGetCapacity();
}

int main() {
    // Disable buffering so we see output before any crash
    setvbuf(stdout, NULL, _IONBF, 0);
    
    printf("Starting minimal test...\n");
    fflush(stdout);
    
    uint64_t cap = FabricGetCapacity();
    printf("Capacity: %llu\n", (unsigned long long)cap);
    fflush(stdout);
    
    printf("Done.\n");
    return 0;
}
