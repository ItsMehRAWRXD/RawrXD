#pragma once
#include <stdint.h>

// C ABI for fabric_model.asm and fabric_tokenizer.asm.
#ifdef __cplusplus
extern "C" {
#endif

typedef struct FabricStr {
    const char* ptr;
    uint64_t len;
} FabricStr;

typedef struct FabricShard {
    FabricStr path;
    uint64_t fabric_id, logical_base, size, version, tensor_count, kv_count, alignment, data_offset;
} FabricShard;

typedef struct FabricTensor {
    FabricStr name;
    uint32_t type, ndims;
    uint64_t dims[4];
    uint64_t shard, file_offset, logical, bytes;
} FabricTensor;

typedef struct FabricMeta {
    FabricStr key;
    uint32_t type, elem_type;
    double number;
    FabricStr text;
    uint64_t count;
    // FabricStr[count] for string arrays, double[count] otherwise.
    const void* array;
} FabricMeta;

typedef struct FabricModel {
    const FabricShard* shards;
    uint64_t shard_count;
    const FabricTensor* tensors;
    uint64_t tensor_count;
    const FabricMeta* meta;
    uint64_t meta_count;
} FabricModel;

typedef int64_t (*FabricModelMapper)(void* ctx, const char* path, uint64_t len);

// Opens a GGUF file and its sibling shards in an initialized FabricSpace.
FabricModel* FabricModelOpen(const char* path, FabricModelMapper mapper, void* ctx, uint32_t* error);
void FabricModelClose(FabricModel* model);
const FabricTensor* FabricModelFindTensor(const FabricModel* model, const char* name, uint64_t len);
const FabricMeta* FabricModelFindMeta(const FabricModel* model, const char* key, uint64_t len);
double FabricModelNum(const FabricModel* model, const char* key, double fallback);

typedef struct FabricTokenizer FabricTokenizer;
typedef struct FabricTokenizerInfoBlock {
    uint64_t vocab_size;
    const char* pre;
    int32_t bos, eos;
} FabricTokenizerInfoBlock;

// The tokenizer borrows strings from the model, which must outlive it.
FabricTokenizer* FabricTokenizerLoad(const FabricModel* model, uint32_t* error);
void FabricTokenizerFree(FabricTokenizer* tok);
// out must hold len + 1 entries. Returns the token count or UINT64_MAX.
uint64_t FabricTokenizerEncode(const FabricTokenizer* tok, const char* text, uint64_t len, int32_t* out);
// Returns the decoded length. A buffer of FabricTokenizerDecode(tok, id, 0, 0) bytes is enough.
uint64_t FabricTokenizerDecode(const FabricTokenizer* tok, int32_t id, char* dst, uint64_t cap);
int FabricTokenizerIsStop(const FabricTokenizer* tok, int32_t id);
void FabricTokenizerInfo(const FabricTokenizer* tok, FabricTokenizerInfoBlock* info);

#ifdef __cplusplus
}
static_assert(sizeof(FabricShard) == 80);
static_assert(sizeof(FabricTensor) == 88);
static_assert(sizeof(FabricMeta) == 64);
#endif
