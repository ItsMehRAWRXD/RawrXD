#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

static uint16_t rd16(const uint8_t *p) { return p[0] | (p[1] << 8); }
static uint32_t rd32(const uint8_t *p) { return p[0] | (p[1] << 8) | (p[2] << 16) | (p[3] << 24); }

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "Usage: %s <ramf>\n", argv[0]); return 1; }
    FILE *f = fopen(argv[1], "rb");
    if (!f) { fprintf(stderr, "Cannot open\n"); return 1; }

    uint8_t hdr[64];
    fread(hdr, 1, 64, f);

    /* Section 5 is the lexicon at offset 0x11C0, len 0x9E */
    uint64_t lex_off = 0x11C0;
    uint64_t lex_len = 0x9E;
    uint8_t *lex = malloc(lex_len);
    if (!lex) { fprintf(stderr, "OOM\n"); fclose(f); return 1; }
    fseek(f, lex_off, SEEK_SET);
    fread(lex, 1, lex_len, f);

    printf("=== RAMF HEADER ===\n");
    printf("  magic:     '%c%c%c%c'\n", hdr[0], hdr[1], hdr[2], hdr[3]);
    printf("  version:   %u\n", rd16(hdr + 4));
    printf("  sections:  %u\n", rd16(hdr + 6));
    printf("  concepts:   %u\n", rd32(hdr + 0x0C));
    printf("  edges:      %u\n", rd32(hdr + 0x10));
    printf("  triples:    %u\n", triple_count);
    printf("  provenance: %u\n", prov_count);
    printf("  lexicon:    %u bytes\n", lexicon_bytes);

    /* Directory entries at 0x40, each 48 bytes */
    printf("\nDIRECTORY:\n");
    for (uint32_t i = 0; i < rd16(hdr + 6); i++) {
        uint8_t e[48];
        fseek(f, 0x40 + i * 48, SEEK_SET);
        fread(e, 1, 48, f);
        uint64_t id   = rd64(e + 0);
        uint64_t off  = rd64(e + 8);
        uint64_t len  = rd64(e + 16);
        uint32_t cnt   = rd32(e + 24);
        uint32_t stride= rd32(e + 28);
        printf("  DIR[%u]: id=%llu off=%llu len=%llu count=%u stride=%u\n",
               (unsigned long long)i, (unsigned long long)id,
               (unsigned long long)off, (unsigned long long)len,
               (unsigned int)cnt, (unsigned int)stride);
    }

    /* Print lexicon as text */
    printf("\nLEXICON (%llu bytes):\n", (unsigned long long)lex_len);
    for (uint64_t j = 0; j < lex_len; j++) {
        char c = lex[j];
        if (c >= 32 && c < 127) putchar(c);
        else printf(".");
    }
    printf("\n\n");

    /* Section 2 at offset 0xA00, len=276, count=69, stride=4 */
    printf("=== SECTION ID=2 (offset=0xA00, len=%llu, count=%u, stride=4) ===\n",
           (unsigned long long)sec2_len, (unsigned int)count);
    uint64_t sec2_off = 0xA00;
    uint64_t sec2_len = 0x114;
    uint32_t count = 69;
    uint32_t *entries = malloc(sec2_len);
    fseek(f, sec2_off, SEEK_SET);
    fread(entries, 1, sec2_len, f);

    for (uint32_t i = 0; i < count; i++) {
        uint32_t v = rd32(entries + i * 4);
        printf("  [%2u] = %u (0x%08X)", (unsigned int)i, v, v);
        
        if (v < lex_len) {
            char c = lex[v];
            if (c >= 32 && c < 127) printf(" -> '%c'", c);
            else if (c == 0) printf(" -> NUL");
        }
        printf("\n");
    }

    free(lex);
    free(entries);
    fclose(f);
    return 0;
}
