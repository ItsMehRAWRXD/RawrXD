/*==============================================================================
 * gguf_digest.c — GD06/GD07 GGUF model digester
 *
 * Bounded GGUF parser that extracts model capability metadata without loading
 * the entire file into memory. Reads header + metadata KV pairs only; tensor
 * data is skipped by offset.
 *
 * Outputs a JSON capability manifest describing:
 *   - architecture, vocab_size, embedding_length, num_layers, etc.
 *   - quantization type, tensor count, file size
 *   - all raw metadata key-value pairs (for fingerprinting)
 *
 * Compile:  gcc -O2 -Wall -Wextra -std=c11 -o gguf_digest gguf_digest.c
 * Run:      ./gguf_digest <file.gguf> [output.json]
 *============================================================================*/

#include <stdint.h>
#include <inttypes.h>

#if defined(_WIN32)
#define GG_SEEK _fseeki64
#define GG_TELL _ftelli64
typedef int64_t gg_offset_t;
#else
#ifndef _FILE_OFFSET_BITS
#define _FILE_OFFSET_BITS 64
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <sys/types.h>
#define GG_SEEK fseeko
#define GG_TELL ftello
typedef off_t gg_offset_t;
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

/*------------------------------------------------------------------------------
 * GGUF constants
 *----------------------------------------------------------------------------*/
#define GGUF_MAGIC 0x46554747  /* "GGUF" little-endian */
#define GGUF_VERSION 3

/* GGML value types */
enum GGMLType {
    GGML_TYPE_F32   = 0,
    GGML_TYPE_F16   = 1,
    GGML_TYPE_Q4_0  = 2,
    GGML_TYPE_Q4_1  = 3,
    GGML_TYPE_Q5_0  = 6,
    GGML_TYPE_Q5_1  = 7,
    GGML_TYPE_Q8_0  = 8,
    GGML_TYPE_Q16   = 10,
    GGML_TYPE_Q2_K  = 15,
    GGML_TYPE_Q3_K  = 16,
    GGML_TYPE_Q4_K  = 17,
    GGML_TYPE_Q5_K  = 18,
    GGML_TYPE_Q6_K  = 19,
    GGML_TYPE_Q8_K  = 20,
    GGML_TYPE_IQ2_XXS = 61,
    GGML_TYPE_IQ2_XS  = 62,
    GGML_TYPE_IQ3_XXS = 63,
};

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint64_t tensor_count;
    uint64_t metadata_kv_count;
} GGUFHeader;

typedef struct {
    char *key;
    uint32_t value_type;
    void *value;      /* owned for string/array, else inline */
    size_t value_size;
} MetaKV;

typedef struct {
    char *path;
    uint64_t file_size;
    int parse_ok;
    GGUFHeader header;
    MetaKV *metadata;
    uint64_t metadata_count;
    char *architecture;
    uint32_t vocab_size;
    uint32_t embedding_length;
    uint32_t num_layers;
    uint32_t num_heads;
    uint32_t num_kv_heads;
    uint32_t intermediate_size;
    float rope_theta;
    uint32_t max_position_embeddings;
    uint32_t num_experts;
    uint32_t num_experts_per_token;
    char *quant_type;   /* dominant tensor type */
    char *error;
} ModelDigest;

typedef struct { uint64_t off, end; } TensorSpan;
static const char * __attribute__((unused)) ggml_type_name(uint32_t t) {
    switch (t) {
        case 0: return "F32";
        case 1: return "F16";
        case 2: return "Q4_0";
        case 3: return "Q4_1";
        case 6: return "Q5_0";
        case 7: return "Q5_1";
        case 8: return "Q8_0";
        case 10: return "Q16";
        case 15: return "Q2_K";
        case 16: return "Q3_K";
        case 17: return "Q4_K";
        case 18: return "Q5_K";
        case 19: return "Q6_K";
        case 20: return "Q8_K";
        case 61: return "IQ2_XXS";
        case 62: return "IQ2_XS";
        case 63: return "IQ3_XXS";
        default: return "UNKNOWN";
    }
}

static void die(ModelDigest *d, const char *msg) {
    if (d->error) free(d->error);
    d->error = strdup(msg);
    d->parse_ok = 0;
}

/*------------------------------------------------------------------------------
 * Helpers
 *----------------------------------------------------------------------------*/
static uint32_t rd_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd_u64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= (uint64_t)p[i] << (8 * i);
    return v;
}

static float __attribute__((unused)) rd_f32(const uint8_t *p) {
    uint32_t u = rd_u32(p);
    float f;
    memcpy(&f, &u, 4);
    return f;
}

static double __attribute__((unused)) rd_f64(const uint8_t *p) {
    uint64_t u = rd_u64(p);
    double d;
    memcpy(&d, &u, 8);
    return d;
}

/* Read a null-terminated string from file at offset. Returns allocated string
 * or NULL on failure. Max 64 KB. */
static char * __attribute__((unused)) read_cstring(FILE *f, uint64_t offset) {
    (void)f; (void)offset;
    return NULL;
}

/*------------------------------------------------------------------------------
 * Header parse
 *----------------------------------------------------------------------------*/
static int parse_header(FILE *f, GGUFHeader *h) {
    uint8_t buf[24];
    if (GG_SEEK(f, 0, SEEK_SET) != 0) return 0;
    if (fread(buf, 1, 24, f) != 24) return 0;

    h->magic = rd_u32(buf);
    if (h->magic != GGUF_MAGIC) return 0;

    h->version = rd_u32(buf + 4);
    h->tensor_count = rd_u64(buf + 8);
    h->metadata_kv_count = rd_u64(buf + 16);

    return 1;
}

/*------------------------------------------------------------------------------
 * Metadata KV parse
 *
 * GGUF V3 metadata layout:
 *   Header:    24 bytes (magic, version, tensor_count, kv_count)
 *   Record:    uint64 key_length, key_bytes, uint32 value_type, value
 *   Alignment: NONE between metadata records
 *   Alignment: applied only after tensor descriptor table, before tensor data
 *----------------------------------------------------------------------------*/
static int parse_metadata(FILE *f, ModelDigest *d) {
    uint64_t count = d->header.metadata_kv_count;

    d->metadata = count ? calloc(count, sizeof(MetaKV)) : NULL;
    if (count && !d->metadata) { die(d, "out of memory"); return 0; }

    for (uint64_t i = 0; i < count; i++) {
        MetaKV *kv = &d->metadata[i];

        /* --- Key length: uint64 --- */
        uint8_t klenbuf[8];
        if (fread(klenbuf, 1, 8, f) != 8) { die(d, "read keylen"); return 0; }
        uint64_t key_len = rd_u64(klenbuf);
        if (key_len == 0 || key_len > 4096) { die(d, "invalid key length"); return 0; }

        /* --- Key bytes (NOT null-terminated) --- */
        kv->key = calloc(1, key_len + 1);
        if (!kv->key) { die(d, "oom"); return 0; }
        if (fread(kv->key, 1, key_len, f) != key_len) { die(d, "read key"); return 0; }

        /* --- Value type: uint32 --- */
        uint8_t vtbuf[4];
        if (fread(vtbuf, 1, 4, f) != 4) { die(d, "read vtype"); return 0; }
        kv->value_type = rd_u32(vtbuf);
        fprintf(stderr, "DEBUG: kv[%llu] key='%s' type=%u at pos=%lld\n",
                (unsigned long long)i, kv->key, kv->value_type, GG_TELL(f)-4);

        /* --- Value --- */
        switch (kv->value_type) {
            case 0:  /* uint8 */
                kv->value_size = 1;
                kv->value = calloc(1, 1);
                if (!kv->value) { die(d, "oom"); return 0; }
                if (fread(kv->value, 1, 1, f) != 1) { die(d, "read u8"); return 0; }
                break;

            case 1:  /* int8 */
                kv->value_size = 1;
                kv->value = calloc(1, 1);
                if (!kv->value) { die(d, "oom"); return 0; }
                if (fread(kv->value, 1, 1, f) != 1) { die(d, "read i8"); return 0; }
                break;

            case 2:  /* uint16 */
                kv->value_size = 2;
                kv->value = calloc(1, 2);
                if (!kv->value) { die(d, "oom"); return 0; }
                if (fread(kv->value, 1, 2, f) != 2) { die(d, "read u16"); return 0; }
                break;

            case 3:  /* int32 */
                kv->value_size = 4;
                kv->value = calloc(1, 4);
                if (!kv->value) { die(d, "oom"); return 0; }
                if (fread(kv->value, 1, 4, f) != 4) { die(d, "read i32"); return 0; }
                break;

            case 4:  /* uint32 */
                kv->value_size = 4;
                kv->value = calloc(1, 4);
                if (!kv->value) { die(d, "oom"); return 0; }
                if (fread(kv->value, 1, 4, f) != 4) { die(d, "read u32"); return 0; }
                break;

            case 5:  /* int32 */
                kv->value_size = 4;
                kv->value = calloc(1, 4);
                if (!kv->value) { die(d, "oom"); return 0; }
                if (fread(kv->value, 1, 4, f) != 4) { die(d, "read i32"); return 0; }
                break;

            case 6:  /* float32 */
                kv->value_size = 4;
                kv->value = calloc(1, 4);
                if (!kv->value) { die(d, "oom"); return 0; }
                if (fread(kv->value, 1, 4, f) != 4) { die(d, "read f32"); return 0; }
                break;

            case 7:  /* bool */
                kv->value_size = 1;
                kv->value = calloc(1, 1);
                if (!kv->value) { die(d, "oom"); return 0; }
                if (fread(kv->value, 1, 1, f) != 1) { die(d, "read bool"); return 0; }
                break;

            case 8:  /* string */
                {
                    uint8_t slenbuf[8];
                    if (fread(slenbuf, 1, 8, f) != 8) { die(d, "read strlen"); return 0; }
                    uint64_t slen = rd_u64(slenbuf);
                    if (slen > 1024 * 1024) { die(d, "string too long"); return 0; }
                    kv->value_size = slen;
                    kv->value = calloc(1, slen + 1);
                    if (!kv->value) { die(d, "oom"); return 0; }
                    if (fread(kv->value, 1, slen, f) != slen) { die(d, "read str"); return 0; }
                }
                break;

            case 9:  /* array */
                {
                    uint8_t atbuf[4];
                    if (fread(atbuf, 1, 4, f) != 4) { die(d, "read arr type"); return 0; }
                    uint32_t elem_type = rd_u32(atbuf);
                    uint8_t cntbuf[8];
                    if (fread(cntbuf, 1, 8, f) != 8) { die(d, "read arr count"); return 0; }
                    uint64_t elem_count = rd_u64(cntbuf);
                    size_t elem_size = 0;
                    switch (elem_type) {
                        case 0: elem_size = 1; break;
                        case 1: elem_size = 1; break;
                        case 2: elem_size = 2; break;
                        case 3: elem_size = 4; break;
                        case 4: elem_size = 8; break;
                        case 5: elem_size = 4; break;
                        case 6: elem_size = 4; break;  /* float32 */
                        case 7: elem_size = 1; break;
                        case 8: elem_size = 0; break; /* strings - skip */
                        case 10: elem_size = 8; break;
                        case 11: elem_size = 8; break;
                        case 12: elem_size = 8; break;
                        default: elem_size = 1; break;
                    }
                    if (elem_type == 8) {
                        /* Capture vocabulary count from tokenizer.ggml.tokens */
                        if (strcmp(kv->key, "tokenizer.ggml.tokens") == 0) {
                            if (elem_count > UINT32_MAX) { die(d, "vocab size overflow"); return 0; }
                            d->vocab_size = (uint32_t)elem_count;
                        }
                        for (uint64_t e = 0; e < elem_count; e++) {
                            uint8_t esbuf[8];
                            if (fread(esbuf, 1, 8, f) != 8) { die(d, "read arrstr len"); return 0; }
                            uint64_t eslen = rd_u64(esbuf);
                            if (GG_SEEK(f, (gg_offset_t)eslen, SEEK_CUR) != 0) { die(d, "skip arrstr"); return 0; }
                        }
                    } else {
                        if (GG_SEEK(f, (gg_offset_t)(elem_size * elem_count), SEEK_CUR) != 0) {
                            die(d, "skip array"); return 0;
                        }
                    }
                }
                break;

            case 10: /* uint64 */
                kv->value_size = 8;
                kv->value = calloc(1, 8);
                if (!kv->value) { die(d, "oom"); return 0; }
                if (fread(kv->value, 1, 8, f) != 8) { die(d, "read u64"); return 0; }
                break;

            case 11: /* int64 */
                kv->value_size = 8;
                kv->value = calloc(1, 8);
                if (!kv->value) { die(d, "oom"); return 0; }
                if (fread(kv->value, 1, 8, f) != 8) { die(d, "read i64"); return 0; }
                break;

            case 12: /* float64 */
                kv->value_size = 8;
                kv->value = calloc(1, 8);
                if (!kv->value) { die(d, "oom"); return 0; }
                if (fread(kv->value, 1, 8, f) != 8) { die(d, "read f64"); return 0; }
                break;

            default:
                /* Unknown type - stop parsing */
                die(d, "unknown metadata type");
                return 0;
        }
    }

    d->metadata_count = count;
    return 1;
}

/*------------------------------------------------------------------------------
 * Extract named metadata
 *----------------------------------------------------------------------------*/
static MetaKV *find_meta(ModelDigest *d, const char *key) {
    for (uint64_t i = 0; i < d->metadata_count; i++) {
        if (strcmp(d->metadata[i].key, key) == 0) return &d->metadata[i];
    }
    return NULL;
}

static const char *meta_string(MetaKV *kv) {
    if (!kv || kv->value_type != 8) return "";
    return (const char *)kv->value;
}

static uint64_t meta_uint(MetaKV *kv) {
    if (!kv) return 0;
    if (kv->value_type == 0) return *(uint8_t *)kv->value;
    if (kv->value_type == 1) return (uint64_t)*(int8_t *)kv->value;
    if (kv->value_type == 2) return *(uint16_t *)kv->value;
    if (kv->value_type == 3) return (uint64_t)*(int32_t *)kv->value;
    if (kv->value_type == 4) return *(uint32_t *)kv->value;
    if (kv->value_type == 5) {
        int32_t v;
        if (!kv->value || kv->value_size != sizeof(v))
            return 0;
        memcpy(&v, kv->value, sizeof(v));
        return v >= 0 ? (uint64_t)v : 0;
    }
    if (kv->value_type == 6) return *(uint32_t *)kv->value;  /* float32 bits */
    if (kv->value_type == 7) return *(uint8_t *)kv->value;   /* bool */
    if (kv->value_type == 10) return *(uint64_t *)kv->value;
    if (kv->value_type == 11) return *(int64_t *)kv->value;
    if (kv->value_type == 12) return *(uint64_t *)kv->value; /* float64 bits */
    return 0;
}

static uint32_t __attribute__((unused)) gguf_scalar_width(uint32_t type) {
    static const uint8_t widths[13] = {
        1,  /* 0  UINT8   */
        1,  /* 1  INT8    */
        2,  /* 2  UINT16  */
        2,  /* 3  INT16   */
        4,  /* 4  UINT32  */
        4,  /* 5  INT32   */
        4,  /* 6  FLOAT32 */
        1,  /* 7  BOOL    */
        0,  /* 8  STRING  */
        0,  /* 9  ARRAY   */
        8,  /* 10 UINT64  */
        8,  /* 11 INT64   */
        8   /* 12 FLOAT64 */
    };
    return type < 13 ? widths[type] : 0;
}

static uint64_t gg_block_elements(uint32_t type) {
    switch (type) {
        case 2: case 3: case 6: case 7: case 8: return 32;
        case 10: case 11: case 12: case 13: case 14: case 15: return 256;
        default: return 1;
    }
}

static uint64_t gg_block_bytes(uint32_t type) {
    switch (type) {
        case 0: return 4;   /* F32 */
        case 1: return 2;   /* F16 */
        case 2: return 18;  /* Q4_0 */
        case 3: return 20;  /* Q4_1 */
        case 6: return 22;  /* Q5_0 */
        case 7: return 24;  /* Q5_1 */
        case 8: return 34;  /* Q8_0 */
        case 10: return 84; /* Q2_K */
        case 11: return 110; /* Q3_K */
        case 12: return 144; /* Q4_K */
        case 13: return 176; /* Q5_K */
        case 14: return 210; /* Q6_K */
        case 15: return 292; /* Q8_K */
        case 30: return 2;  /* BF16 */
        default: return 0;
    }
}

static uint64_t meta_arch_uint(ModelDigest *d, const char *suffix) {
    char key[256];
    if (!d || !suffix || !d->architecture || !d->architecture[0])
        return 0;
    int n = snprintf(key, sizeof(key), "%s.%s", d->architecture, suffix);
    if (n < 0 || (size_t)n >= sizeof(key))
        return 0;
    return meta_uint(find_meta(d, key));
}

static int extract_fields(ModelDigest *d) {
    MetaKV *arch = find_meta(d, "general.architecture");
    if (arch) d->architecture = strdup(meta_string(arch));

    MetaKV *vs = find_meta(d, "general.vocab_size");
    if (vs) d->vocab_size = (uint32_t)meta_uint(vs);

    d->embedding_length = (uint32_t)meta_arch_uint(d, "embedding_length");
    d->num_layers = (uint32_t)meta_arch_uint(d, "block_count");
    d->num_heads = (uint32_t)meta_arch_uint(d, "attention.head_count");
    d->num_kv_heads = (uint32_t)meta_arch_uint(d, "attention.head_count_kv");
    d->max_position_embeddings = (uint32_t)meta_arch_uint(d, "context_length");
    d->num_experts = (uint32_t)meta_arch_uint(d, "expert_count");
    d->num_experts_per_token = (uint32_t)meta_arch_uint(d, "expert_used_count");

    MetaKV *rt = find_meta(d, "llama.rope.theta");
    if (!rt) rt = find_meta(d, "gemma3.rope.theta");
    if (!rt) rt = find_meta(d, "falcon.rope.theta");
    if (rt && rt->value_type == 6) d->rope_theta = *(float *)rt->value;
    else if (rt && rt->value_type == 12) d->rope_theta = *(double *)rt->value;

    return 1;
}

/*------------------------------------------------------------------------------
 * JSON output
 *----------------------------------------------------------------------------*/
static void json_escape(FILE *out, const char *s) {
    fputc('"', out);
    for (; *s; s++) {
        switch (*s) {
            case '"': fputs("\\\"", out); break;
            case '\\': fputs("\\\\", out); break;
            case '\n': fputs("\\n", out); break;
            case '\r': fputs("\\r", out); break;
            case '\t': fputs("\\t", out); break;
            default: fputc(*s, out); break;
        }
    }
    fputc('"', out);
}

static void write_manifest(ModelDigest *d, FILE *out) {
    fprintf(out, "{\n");
    fprintf(out, "  \"path\": ");
    json_escape(out, d->path ? d->path : "");
    fprintf(out, ",\n");
    fprintf(out, "  \"file_size\": %" PRIu64 ",\n", d->file_size);
    fprintf(out, "  \"parse_ok\": %s,\n", d->parse_ok ? "true" : "false");
    if (d->error) {
        fprintf(out, "  \"error\": ");
        json_escape(out, d->error);
        fprintf(out, ",\n");
    }
    fprintf(out, "  \"gguf\": {\n");
    fprintf(out, "    \"version\": %u,\n", d->header.version);
    fprintf(out, "    \"tensor_count\": %" PRIu64 ",\n", d->header.tensor_count);
    fprintf(out, "    \"metadata_kv_count\": %" PRIu64 "\n", d->header.metadata_kv_count);
    fprintf(out, "  },\n");
    fprintf(out, "  \"metadata\": {\n");
    fprintf(out, "    \"architecture\": ");
    json_escape(out, d->architecture ? d->architecture : "");
    fprintf(out, ",\n");
    fprintf(out, "    \"vocab_size\": %u,\n", d->vocab_size);
    fprintf(out, "    \"embedding_length\": %u,\n", d->embedding_length);
    fprintf(out, "    \"num_layers\": %u,\n", d->num_layers);
    fprintf(out, "    \"num_heads\": %u,\n", d->num_heads);
    fprintf(out, "    \"num_kv_heads\": %u,\n", d->num_kv_heads);
    fprintf(out, "    \"num_experts\": %u,\n", d->num_experts);
    fprintf(out, "    \"num_experts_per_token\": %u,\n", d->num_experts_per_token);
    fprintf(out, "    \"rope_theta\": %g,\n", d->rope_theta);
    fprintf(out, "    \"max_position_embeddings\": %u\n", d->max_position_embeddings);
    fprintf(out, "  },\n");
    fprintf(out, "  \"raw_metadata\": [\n");
    for (uint64_t i = 0; i < d->metadata_count; i++) {
        MetaKV *kv = &d->metadata[i];
        fprintf(out, "    {\"key\": ");
        json_escape(out, kv->key);
        fprintf(out, ", \"type\": %u", kv->value_type);
        if (kv->value_type == 8) {
            fprintf(out, ", \"value\": ");
            json_escape(out, (const char *)kv->value);
        } else if (kv->value_type == 5 || kv->value_type == 6) {
            double dv = 0;
            if (kv->value_type == 5) dv = (double)*(float *)kv->value;
            else dv = *(double *)kv->value;
            fprintf(out, ", \"value\": %g", dv);
        } else {
            fprintf(out, ", \"value\": %" PRIu64, meta_uint(kv));
        }
        fprintf(out, "}");
        if (i + 1 < d->metadata_count) fprintf(out, ",");
        fprintf(out, "\n");
    }
    fprintf(out, "  ]\n");
    fprintf(out, "}\n");
}

/*------------------------------------------------------------------------------
 * Tensor descriptor enumeration
 *
 * GGUF V3 tensor descriptor layout:
 *   uint64 name_length
 *   char[name_length] name
 *   uint32 dimension_count
 *   uint64[dimension_count] dimensions
 *   uint32 tensor_type
 *   uint64 relative_offset
 *
 * No alignment rounding between descriptors.
 *
 * This enumerates descriptors without loading tensor payloads.
 *----------------------------------------------------------------------------*/

typedef struct {
    char *name;
    uint32_t dimension_count;
    uint64_t *dimensions;
    uint32_t tensor_type;
    uint64_t relative_offset;
    uint64_t element_count;
} GG_Tensor;

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <file.gguf> [output.json]\n", argv[0]);
        return 1;
    }

    const char *path = argv[1];
    const char *out_path = (argc > 2) ? argv[2] : NULL;

    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "Cannot open: %s\n", path);
        return 1;
    }

    ModelDigest d;
    memset(&d, 0, sizeof(d));
    d.path = strdup(path);

    /* File size */
    if (GG_SEEK(f, 0, SEEK_END) != 0) { fclose(f); fprintf(stderr, "seek fail\n"); return 1; }
    d.file_size = (uint64_t)GG_TELL(f);
    if (GG_SEEK(f, 0, SEEK_SET) != 0) { fclose(f); fprintf(stderr, "seek fail\n"); return 1; }

    /* Header */
    if (!parse_header(f, &d.header)) {
        fclose(f);
        fprintf(stderr, "Not a valid GGUF file: %s\n", path);
        return 1;
    }

    /* Metadata */
    if (!parse_metadata(f, &d)) {
        fclose(f);
        fprintf(stderr, "Metadata parse error: %s\n", d.error ? d.error : "unknown");
        return 1;
    }

    /* Extract fields */
    extract_fields(&d);
    d.parse_ok = 1;

    /* Tensor descriptor enumeration */
    uint64_t tensor_index = 0;
    uint64_t tensor_bytes_total = 0;
    uint64_t overflow_rejects = 0, oob_tensors = 0, overlap_pairs = 0;
    uint64_t unknown_types = 0, max_tensor_end = 0;
    TensorSpan *spans = d.header.tensor_count ? calloc(d.header.tensor_count, sizeof(*spans)) : NULL;
    if (d.header.tensor_count && !spans) { fclose(f); fprintf(stderr, "tensor span allocation failed\n"); return 1; }
    while (tensor_index < d.header.tensor_count) {
        uint64_t name_len;
        if (fread(&name_len, 1, 8, f) != 8) break;
        if (name_len == 0 || name_len > 4096) break;

        char *tname = calloc(1, name_len + 1);
        if (!tname) break;
        if (fread(tname, 1, name_len, f) != name_len) { free(tname); break; }

        uint32_t dim_count;
        if (fread(&dim_count, 1, 4, f) != 4) { free(tname); break; }
        if (dim_count == 0 || dim_count > 4) { free(tname); break; }

        uint64_t element_count = 1;
        uint64_t shape0 = 0;
        int dim_ok = 1;
        for (uint32_t i = 0; i < dim_count; i++) {
            uint64_t dim;
            if (fread(&dim, 1, 8, f) != 8) { dim_ok = 0; break; }
            if (dim == 0) { dim_ok = 0; break; }
            if (i == 0) shape0 = dim;
            if (element_count > UINT64_MAX / dim) { dim_ok = 0; break; }
            element_count *= dim;
        }
        if (!dim_ok) { free(tname); break; }

        uint32_t tensor_type;
        if (fread(&tensor_type, 1, 4, f) != 4) { free(tname); break; }

        uint64_t rel_offset;
        if (fread(&rel_offset, 1, 8, f) != 8) { free(tname); break; }

        /* Quantized block-aware storage calculation */
        uint64_t blk_elems = gg_block_elements(tensor_type);
        uint64_t blk_bytes = gg_block_bytes(tensor_type);
        if (blk_elems == 0 || blk_bytes == 0) { unknown_types++; free(tname); break; }
        if (shape0 % blk_elems != 0) { overflow_rejects++; free(tname); break; }
        if (element_count % blk_elems != 0) { overflow_rejects++; free(tname); break; }
        uint64_t num_blocks = element_count / blk_elems;
        if (num_blocks > UINT64_MAX / blk_bytes) { overflow_rejects++; free(tname); break; }
        uint64_t tensor_bytes = num_blocks * blk_bytes;

        if (rel_offset > d.file_size || tensor_bytes > d.file_size - rel_offset) {
            oob_tensors++; free(tname); break;
        }
        uint64_t end = rel_offset + tensor_bytes;
        for (uint64_t j = 0; j < tensor_index; ++j)
            if (rel_offset < spans[j].end && spans[j].off < end) overlap_pairs++;
        spans[tensor_index].off = rel_offset;
        spans[tensor_index].end = end;
        if (end > max_tensor_end) max_tensor_end = end;

        tensor_bytes_total += tensor_bytes;
        tensor_index++;
        free(tname);
    }

    if (tensor_index != d.header.tensor_count) {
        fprintf(stderr, "Tensor descriptor validation failed: parsed=%" PRIu64 " expected=%" PRIu64
                " (overflow=%" PRIu64 " oob=%" PRIu64 " unknown=%" PRIu64 ")\n",
                tensor_index, d.header.tensor_count, overflow_rejects, oob_tensors, unknown_types);
        free(spans);
        fclose(f);
        return 2;
    }

    printf("  tensor_descriptors_parsed=%" PRIu64 "\n", tensor_index);
    printf("  tensor_payload_bytes_total=%" PRIu64 "\n", tensor_bytes_total);
    printf("  tensor_table_end_offset=%" PRIu64 "\n", (uint64_t)GG_TELL(f));
    printf("  max_tensor_end=%" PRIu64 "\n", max_tensor_end);
    printf("  slack_bytes=%" PRIu64 "\n", max_tensor_end <= d.file_size ? d.file_size - max_tensor_end : 0);
    printf("  overflow_rejects=%" PRIu64 " oob_tensors=%" PRIu64 " overlap_pairs=%" PRIu64 " unknown_types=%" PRIu64 "\n",
           overflow_rejects, oob_tensors, overlap_pairs, unknown_types);

    fclose(f);
    free(spans);

    /* Output */
    if (out_path) {
        FILE *out = fopen(out_path, "w");
        if (!out) { fprintf(stderr, "Cannot write: %s\n", out_path); return 1; }
        write_manifest(&d, out);
        fclose(out);
        printf("Wrote: %s\n", out_path);
    } else {
        write_manifest(&d, stdout);
    }

    /* Summary */
    printf("Digest: %s\n", path);
    printf("  architecture=%s vocab=%u layers=%u heads=%u size=%" PRIu64 "\n",
           d.architecture ? d.architecture : "unknown",
           d.vocab_size, d.num_layers, d.num_heads, d.file_size);

    /* Cleanup */
    free(d.path);
    free(d.architecture);
    for (uint64_t i = 0; i < d.metadata_count; i++) {
        free(d.metadata[i].key);
        free(d.metadata[i].value);
    }
    free(d.metadata);
    free(d.error);

    return d.parse_ok ? 0 : 1;
}
