#pragma once
// C ABI for the X1111 reversible weight transforms in x1111_re02.asm.
// Source and destination buffers must not overlap.
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum { X1111_OK = 0, X1111_E_NULL = 1, X1111_E_CAPACITY = 2 };
enum { X1111_Q4K_BYTES = 144, X1111_Q6K_BYTES = 210 };

typedef int (*X1111BlockKernel)(const void* src, void* dst, uint64_t capacity);

// Q4_K split layout: [0,16) metadata, [16,80) low nibbles, [80,144) high nibbles.
// Split byte 16+i holds the low nibbles of source bytes 16+2i and 17+2i.
int X1111_Q4K_Split(const void* src, void* dst, uint64_t capacity);
int X1111_Q4K_Join(const void* src, void* dst, uint64_t capacity);
int X1111_Q4K_NibbleSplit(const void* src, void* dst, uint64_t capacity);
int X1111_Q4K_NibbleJoin(const void* src, void* dst, uint64_t capacity);

// Q6_K split layout: [0,18) metadata, [18,210) the original 192 weight bytes.
int X1111_Q6K_Split(const void* src, void* dst, uint64_t capacity);
int X1111_Q6K_Join(const void* src, void* dst, uint64_t capacity);

// Q6_K plane layout: plane p at [32p,32p+32), bit i is bit p of weight i.
// Metadata stays at [192,210).
int X1111_Q6K_PlaneSplit(const void* src, void* dst, uint64_t capacity);
int X1111_Q6K_PlaneJoin(const void* src, void* dst, uint64_t capacity);
int X1111_Q6K_PlaneSplitFast(const void* src, void* dst, uint64_t capacity);
int X1111_Q6K_PlaneJoinFast(const void* src, void* dst, uint64_t capacity);

// Runs a block kernel over consecutive blocks.
int X1111_BatchApply(X1111BlockKernel kernel, const void* src, void* dst, uint64_t blocks,
                     uint64_t blockBytes, uint64_t capacity);

int X1111_F32_Split(uint32_t bits, uint32_t* sign, uint32_t* exponent, uint32_t* fraction);
uint32_t X1111_F32_Join(uint32_t sign, uint32_t exponent, uint32_t fraction);
int X1111_F32_StreamSplit(const uint32_t* src, uint64_t count, uint8_t* sign, uint8_t* exponent,
                          uint32_t* fraction);
int X1111_F32_StreamJoin(const uint8_t* sign, const uint8_t* exponent, const uint32_t* fraction,
                         uint64_t count, uint32_t* dst);

// Same-size F32 layout, four planes of `count` bytes: exponent, mantissa[7:0],
// mantissa[15:8], and (sign << 7) | mantissa[22:16].
int X1111_F32_PlaneSplit(const void* src, void* dst, uint64_t count, uint64_t capacity);
int X1111_F32_PlaneJoin(const void* src, void* dst, uint64_t count, uint64_t capacity);

// Byte j of block i moves to j*blocks+i. The inverse takes the same arguments.
int X1111_Q4K_Transpose(const void* src, void* dst, uint64_t blocks, uint64_t blockBytes);
int X1111_Q4K_Untranspose(const void* src, void* dst, uint64_t blocks, uint64_t blockBytes);
int X1111_Q6K_Transpose(const void* src, void* dst, uint64_t blocks, uint64_t blockBytes);
int X1111_Q6K_Untranspose(const void* src, void* dst, uint64_t blocks, uint64_t blockBytes);
int X1111_Turbo_Transpose(const void* src, void* dst, uint64_t blocks, uint64_t blockBytes);
int X1111_Turbo_Untranspose(const void* src, void* dst, uint64_t blocks, uint64_t blockBytes);
int x1111_transpose_blocks(const void* src, void* dst, uint64_t blocks, uint64_t blockBytes);

// Highest SIMD level available (1 SSE2, 2 AVX2, 3 AVX-512F). Informational only.
int X1111_Turbo_GetMode(void);
int X1111_Turbo_Copy(const void* src, void* dst, uint64_t count);

#ifdef __cplusplus
}
#endif
