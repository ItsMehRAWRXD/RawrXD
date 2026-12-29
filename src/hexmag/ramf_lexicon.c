#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

static uint16_t rd16(const uint8_t *p) { return p[0] | (p[1] << 8); }
static uint32_t rd32(const uint8_t *p) { return p[0] | (p[1] << 8) | (p[2] << 16) | (p[3] << 24); }
static uint64_t rd64(const uint8_t *p) { return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32); }

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "Usage: %s <ramf>\n", argv[0]); return 1; }
    FILE *f = fopen(argv[1], "rb");
    if (!f) { fprintf(stderr, "Cannot open\n"); return 1; }

    uint8_t hdr[64];
    fread(hdr, 1, 64, f);

    uint32_t concept_count = rd32(hdr + 0x0C);
    uint32_t edge_count    = rd32(hdr + 0x10);
    uint32_t triple_count  = rd32(hdr + 0x14);
    uint32_t prov_count    = rd32(hdr + 0x18);
    uint32_t lexicon_bytes = rd32(hdr + 0x1C);   // FIX: uint32, not uint64

    printf("=== RAMF HEADER ===\n");
    printf("  magic:     '%c%c%c%c'\n", hdr[0], hdr[1], hdr[2], hdr[3]);
    printf("  version:   %u\n", rd16(hdr + 4));
    printf("  sections:  %u\n", rd16(hdr + 6));
    printf("  concepts:   %u\n", concept_count);
    printf("  edges:      %u\n", edge_count);
    printf("  triples:    %u\n", triple_count);
    printf("  provenance: %u\n", prov_count);
    printf("  lexicon:    %u bytes\n", lexicon_bytes);

    /* Directory entries at 0x40, each 48 bytes */
    printf("\nDIRECTORY:\n");
    for (uint32_t i = 0; i < rd16(hdr + 6); i++) {
        uint8_t e[48];
        fseek(f, 0x40 + i * 48, SEEK_SET);
        fread(e, 1, 48, f);
        uint64_t id    = rd64(e + 0);
        uint64_t off   = rd64(e + 8);
        uint64_t len   = rd64(e + 16);
        uint32_t cnt   = rd32(e + 24);
        uint32_t stride= rd32(e + 28);
        uint64_t cksum = rd64(e + 32);
        printf("  DIR[%u]: id=%llu off=%llu len=%llu count=%u stride=%u cksum=0x%llx\n",
               (unsigned long long)i, (unsigned long long)id,
               (unsigned long long)off, (unsigned long long)len,
               (unsigned int)cnt, (unsigned int)stride,
               (unsigned long long)cksum);
    }

    /* Find lexicon section: stride == 1, count == lexicon_bytes */
    uint64_t lex_off = 0, lex_len = 0;
    int lex_found = 0;
    for (uint32_t i = 0; i < rd16(hdr + 6); i++) {
        uint8_t e[48];
        fseek(f, 0x40 + i * 48, SEEK_SET);
        fread(e, 1, 48, f);
        uint64_t id   = rd64(e + 0);
        uint64_t off  = rd64(e + 8);
        uint64_t len  = rd64(e + 16);
        uint32_t cnt  = rd32(e + 24);
        uint32_t stride=rd32(e + 28);
        if (stride == 1 && cnt == lexicon_bytes) {
            lex_off = off; lex_len = len;
            printf("  -> Section %u is LEXICON: id=%llu off=%llu len=%llu\n",
                   (unsigned long long)i, (unsigned long long)id,
                   (unsigned long long)off, (unsigned long long)len);
            break;
        }
    }

    if (lex_len > 0) {
        uint8_t *lex = malloc(lex_len);
        if (!lex) { fprintf(stderr, "OOM\n"); fclose(f); return 1; }
        fseek(f, lex_off, SEEK_SET);
        fread(lex, 1, lex_len, f);

        printf("\nLEXICON (%llu bytes):\n", (unsigned long long)lex_len);
        for (uint64_t j = 0; j < lex_len; j++) {
            char c = lex[j];
            if (c >= 32 && c < 127) putchar(c);
            else putchar('.');
        }
        printf("\n\n");

        printf("SEARCHING FOR 'gcd':\n");
        int found = 0;
        for (uint64_t j = 0; j + 2 < lex_len; j++) {
            if (lex[j] == 'g' && lex[j + 1] == 'c' && lex[j + 2] == 'd') {
                printf("  Found 'gcd' at lexicon offset %llu (file offset 0x%llx)\n",
                       (unsigned long long)j, (unsigned long long)(lex_off + j));
                printf("  Context: ");
                for (uint64_t k = (j > 5 ? j - 5 : 0); k < lex_len && k < j + 10; k++) {
                    char c = lex[k];
                    if (c >= 32 && c < 127) putchar(c); else putchar('.');
                }
                printf("\n");
                found = 1;
            }
        }
        if (!found) printf("  'gcd' NOT FOUND in lexicon\n");

        /* List all printable strings */
        printf("\nAll printable strings (>2 chars):\n");
        for (uint64_t j = 0; j < lex_len; j++) {
            if (lex[j] >= 32 && lex[j] < 127) {
                uint64_t start = j;
                while (j < lex_len && lex[j] >= 32 && lex[j] < 127) j++;
                printf("  offset=%llu len=%llu: '", (unsigned long long)start, (unsigned long long)(j - start));
                for (uint64_t k = start; k < j; k++) putchar(lex[k]);
                printf("'\n");
            }
        }

        free(lex);
    }

    fclose(f);
    return 0;
}
