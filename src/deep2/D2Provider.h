#pragma once
#include <cstdint>

extern "C" {
enum D2_PROVIDER_STATUS : int32_t {
    D2_PROVIDER_OK = 0,
    D2_PROVIDER_INVALID = -1,
    D2_PROVIDER_NOT_FOUND = -2,
    D2_PROVIDER_BOUNDS = -3,
    D2_PROVIDER_UNSUPPORTED = -4
};
enum D2_PROVIDER_CAPABILITY : uint64_t {
    D2_PROVIDER_CAP_METADATA = 1ull << 0,
    D2_PROVIDER_CAP_TENSORS = 1ull << 1,
    D2_PROVIDER_CAP_BOUNDED_MAP = 1ull << 2,
    D2_PROVIDER_CAP_TOKENIZER = 1ull << 3,
    D2_PROVIDER_CAP_VALIDATE = 1ull << 4
};
struct D2_TENSOR_DESC {
    uint32_t struct_size;
    uint32_t type;
    uint32_t dimension_count;
    uint32_t reserved;
    uint64_t dimensions[4];
    uint64_t byte_length;
};
struct D2_TENSOR_VIEW {
    const void* data;
    uint64_t byte_length;
    uint64_t lifetime_token;
};
typedef void (*D2_CLOSE_FN)(uint64_t context);
typedef int32_t (*D2_METADATA_FN)(uint64_t context, const char* key, void* out, uint64_t out_bytes);
typedef uint64_t (*D2_COUNT_FN)(uint64_t context);
typedef int32_t (*D2_FIND_FN)(uint64_t context, const char* name, uint64_t* out_index);
typedef int32_t (*D2_DESC_FN)(uint64_t context, uint64_t index, D2_TENSOR_DESC* out_desc);
typedef int32_t (*D2_MAP_FN)(uint64_t context, uint64_t index, uint64_t byte_offset, uint64_t byte_count, D2_TENSOR_VIEW* out_view);
typedef int32_t (*D2_UNMAP_FN)(uint64_t context, D2_TENSOR_VIEW* view);
typedef int32_t (*D2_TOKENIZER_FN)(uint64_t context, void* out, uint64_t out_bytes);
typedef int32_t (*D2_VALIDATE_FN)(uint64_t context);
struct D2_PROVIDER {
    uint32_t abi_version;
    uint32_t struct_size;
    uint64_t capabilities;
    uint64_t context;
    D2_CLOSE_FN close_fn;
    D2_METADATA_FN metadata_fn;
    D2_COUNT_FN tensor_count_fn;
    D2_FIND_FN tensor_find_fn;
    D2_DESC_FN tensor_desc_fn;
    D2_MAP_FN tensor_map_fn;
    D2_UNMAP_FN tensor_unmap_fn;
    D2_TOKENIZER_FN tokenizer_fn;
    D2_VALIDATE_FN validate_fn;
    uint64_t reserved;
};
}
static_assert(sizeof(D2_PROVIDER) == 104, "D2_PROVIDER ABI must remain 104 bytes");
