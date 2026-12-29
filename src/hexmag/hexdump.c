#include <stdio.h>

int main(int argc, char **argv) {
    if (argc < 2) return 1;
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 1;
    uint8_t buf[64];
    size_t n = fread(buf, 1, 64, f);
    for (size_t i = 0; i < n; i++) {
        if (i % 16 == 0) printf("\n%04zx: ", i);
        printf("%02x ", buf[i]);
    }
    printf("\n");
    fclose(f);
    return 0;
}
