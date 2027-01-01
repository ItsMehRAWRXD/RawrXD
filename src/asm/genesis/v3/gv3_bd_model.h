/* BD05 model intelligence: GGUF metadata, architecture, and tokenizer
   extraction. Kernel32 only, no CRT.

   Header and tensor-table parse only. Tensor payloads are never ingested.
   Reading GGUF weights is not acquired model intelligence.

   Behavioral extraction is recorded only when separately validated
   evidence is supplied. Metadata presence is not behavioral evidence.

   Fail closed:
     Null path or record -> GV3_BD_INVALID
     Missing file or I/O error -> GV3_BD_IO
     Bad magic, truncated KV/table, illegal type -> GV3_BD_CORRUPT
     Unsupported GGUF version -> GV3_BD_UNSUPPORTED
*/
#ifndef GV3_BD_MODEL_H
#define GV3_BD_MODEL_H
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

typedef unsigned long long gv3_bd_u64;
typedef long long gv3_bd_i64;
typedef unsigned int gv3_bd_u32;
typedef unsigned short gv3_bd_u16;
typedef unsigned char gv3_bd_u8;

enum {
    GV3_BD_OK = 1,
    GV3_BD_INVALID = -1,
    GV3_BD_IO = -2,
    GV3_BD_CORRUPT = -3,
    GV3_BD_UNSUPPORTED = -4,
    GV3_BD_CAPACITY = -5
};

enum {
    GV3_BD_PATH = 260,
    GV3_BD_ARCH = 48,
    GV3_BD_NAME = 96,
    GV3_BD_TOK = 48,
    GV3_BD_QUANT = 24,
    GV3_BD_TMPL = 128,
    GV3_BD_TENSOR_KEEP = 16,
    GV3_BD_BEHAVIOR_NOT_RUN = 0,
    GV3_BD_BEHAVIOR_VALIDATED = 1
};

typedef struct {
    char name[GV3_BD_NAME];
    gv3_bd_u32 nd;
    gv3_bd_u32 typ;
    gv3_bd_u64 ne[8];
    gv3_bd_u64 offset;
} Gv3BdTensor;

typedef struct {
    wchar_t path[GV3_BD_PATH];
    gv3_bd_u64 bytes;
    gv3_bd_u64 table_end;
    gv3_bd_u64 data_offset;
    gv3_bd_u32 version;
    gv3_bd_u32 tensors;
    gv3_bd_u32 kv;
    gv3_bd_u32 alignment;
    gv3_bd_u32 layers;
    gv3_bd_u32 heads;
    gv3_bd_u32 kv_heads;
    gv3_bd_u32 embd;
    gv3_bd_u32 ctx;
    gv3_bd_u32 vocab;
    gv3_bd_u32 ffn;
    gv3_bd_u32 experts;
    gv3_bd_u32 file_type;
    gv3_bd_u32 bos_id;
    gv3_bd_u32 eos_id;
    gv3_bd_u32 unk_id;
    gv3_bd_u32 pad_id;
    gv3_bd_u32 add_bos;
    gv3_bd_u32 add_eos;
    gv3_bd_u32 has_bos;
    gv3_bd_u32 has_eos;
    gv3_bd_u32 has_unk;
    gv3_bd_u32 has_pad;
    gv3_bd_u32 has_add_bos;
    gv3_bd_u32 has_add_eos;
    gv3_bd_u32 token_count;
    gv3_bd_u32 merge_count;
    gv3_bd_u32 token_type_count;
    gv3_bd_u32 tokenizer_model_type;
    gv3_bd_u32 header_only;
    gv3_bd_u32 weights_loaded;
    gv3_bd_u32 intelligence_acquired;
    gv3_bd_u32 metadata_extracted;
    gv3_bd_u32 architecture_extracted;
    gv3_bd_u32 tokenizer_extracted;
    gv3_bd_u32 table_parsed;
    gv3_bd_u32 kept;
    gv3_bd_u32 behavioral_evidence;
    char architecture[GV3_BD_ARCH];
    char model_name[GV3_BD_NAME];
    char tokenizer[GV3_BD_TOK];
    char tokenizer_pre[GV3_BD_TOK];
    char quant[GV3_BD_QUANT];
    char chat_template[GV3_BD_TMPL];
    Gv3BdTensor tensor[GV3_BD_TENSOR_KEEP];
} Gv3BdModel;

typedef struct {
    gv3_bd_u32 independently_validated;
    gv3_bd_u32 observed_layers;
    gv3_bd_u32 observed_heads;
    char source[GV3_BD_NAME];
} Gv3BdBehaviorEvidence;

int gv3_bd_model_extract(const wchar_t *path, Gv3BdModel *out);
int gv3_bd_model_apply_behavior(Gv3BdModel *m, const Gv3BdBehaviorEvidence *ev);
gv3_bd_u32 gv3_bd_model_receipt(const Gv3BdModel *m, char *out, gv3_bd_u32 cap);
const char *gv3_bd_ggml_type(gv3_bd_u32 type);
const char *gv3_bd_file_type_name(gv3_bd_u32 file_type);

#endif
