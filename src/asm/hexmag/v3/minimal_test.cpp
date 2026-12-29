#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iostream>

int main() {
    const char* path = "F:\\rawrxd\\gemma3-1b-Q2_K.gguf";
    FILE* fp = fopen(path, "rb");
    if (!fp) { std::cerr << "Cannot open" << std::endl; return 1; }
    
    char magic[4];
    if (fread(magic, 1, 4, fp) != 4) { std::cerr << "Short read magic" << std::endl; fclose(fp); return 1; }
    std::cout << "Magic: " << magic << std::endl;
    
    uint32_t version = 0;
    if (fread(&version, 4, 1, fp) != 1) { std::cerr << "Short read version" << std::endl; fclose(fp); return 1; }
    std::cout << "Version: " << version << std::endl;
    
    uint64_t tensor_count = 0, kv_count = 0;
    if (fread(&tensor_count, 8, 1, fp) != 1) { std::cerr << "Short read tensor_count" << std::endl; fclose(fp); return 1; }
    if (fread(&kv_count, 8, 1, fp) != 1) { std::cerr << "Short read kv_count" << std::endl; fclose(fp); return 1; }
    std::cout << "Tensor count: " << tensor_count << std::endl;
    std::cout << "KV count: " << kv_count << std::endl;
    
    std::cout << "All header reads OK" << std::endl;
    fclose(fp);
    return 0;
}
