#include <cstdio>
#include <cstdlib>
#include <iostream>

int main() {
    const char* path = "F:\\rawrxd\\gemma3-1b-Q2_K.gguf";
    FILE* fp = std::fopen(path, "rb");
    if (!fp) {
        std::cerr << "Cannot open: " << path << " errno=" << errno << std::endl;
        return 1;
    }
    std::cout << "Opened: " << path << std::endl;
    fseek(fp, 0, SEEK_END);
    long size = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    std::cout << "Size: " << size << " bytes" << std::endl;
    fclose(fp);
    return 0;
}
