#include <stdio.h>
#include <stdint.h>

int main(int argc, char **argv) {
    if (argc < 2) return 1;
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 1;
    unsigned char buf[256];
    size_t n = fread(buf, 1, 256, f);
    for (size_t i = 0; i < n; i++) {
        if (i % 16 == 0) printf("\n%04zx: ", i);
        printf("%02x ", buf[i]);
    }
    printf("\n");
    fclose(f);
    return 0;
}
