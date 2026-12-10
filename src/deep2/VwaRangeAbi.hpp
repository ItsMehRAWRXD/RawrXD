#pragma once
#include <cstdint>
#include <stddef.h>

// VWA range ABI.
// Deliberately does NOT mirror VirtualTensorDesc's binary layout.
// Populate this only from an already-audited RMV mount.
//
// No STL. No CRT dependency. Fixed offsets for x64 MASM.
//
// dataAbsOffset:
//   absolute file offset of the first byte of this tensor's data.
//
// tensorByteSize:
//   exact physical tensor payload bytes.
//
// blockBytes:
//   physical bytes per quant block, obtained from the existing certified
//   quant implementation. Do not invent a second GGML type table.
//
// shardId:
//   existing RMV/shard identity.
//
// mountGeneration:
//   existing RMV generation/epoch if available. Zero is permitted when the
//   current mount implementation does not expose one.

extern "C" {

struct VwaMountedPhysical {
    std::uint64_t dataAbsOffset;      // +00
    std::uint64_t tensorByteSize;     // +08
    std::uint32_t blockBytes;         // +16
    std::uint32_t flags;              // +20
    std::uint32_t shardId;            // +24
    std::uint32_t reserved0;          // +28
    std::uint64_t mountGeneration;    // +32
};

struct VwaBlockRange {
    std::uint64_t firstBlock;         // +00
    std::uint64_t blockCount;         // +08
};

struct VwaPhysicalRange {
    std::uint64_t absoluteFileOffset; // +00
    std::uint64_t byteCount;          // +08
    std::uint64_t tensorRelOffset;    // +16
    std::uint64_t firstBlock;         // +24
    std::uint64_t blockCount;         // +32
    std::uint64_t mountGeneration;    // +40
    std::uint32_t shardId;            // +48
    std::uint32_t flags;              // +52
};

struct VwaIoBuffer {
    void*            data;               // +00
    std::uint64_t capacity;           // +08
    std::uint64_t bytesWritten;       // +16
    std::uint32_t win32Error;         // +24
    std::uint32_t reserved0;          // +28
};

enum : std::uint32_t {
    VWA_OK                 = 0,
    VWA_E_NULL             = 1,
    VWA_E_NOT_FILE_BACKED  = 2,
    VWA_E_BAD_GEOMETRY     = 3,
    VWA_E_EMPTY_REQUEST    = 4,
    VWA_E_INTEGER_OVERFLOW = 5,
    VWA_E_OUT_OF_RANGE     = 6,
    VWA_E_BUFFER_TOO_SMALL = 7,
    VWA_E_SEEK_FAILED      = 8,
    VWA_E_READ_FAILED      = 9,
    VWA_E_SHORT_READ       = 10,
    VWA_E_BAD_HANDLE       = 11,
    VWA_E_NOT_OVERLAPPED   = 12,
    VWA_E_TIMEOUT          = 13,
    VWA_E_MISMATCH         = 14
};

enum : std::uint32_t {
    VWA_PHYS_FILE_BACKED = 0x00000001u
};

// Pure resolver. No I/O. No residency. No tensor lookup.
std::uint32_t VwaResolveBlocks(
    const VwaMountedPhysical* mounted,
    const VwaBlockRange* requested,
    VwaPhysicalRange* resolved);

// POC/direct fulfillment.
// Uses SetFilePointerEx + synchronous ReadFile on an ALREADY OPEN handle.
// The handle must be dedicated to this request or externally serialized.
std::uint32_t VwaFulfillExactSync(
    void* shardHandle,
    const VwaPhysicalRange* range,
    VwaIoBuffer* destination);

} // extern "C"

// ABI drift is fatal: MASM uses these exact offsets.
static_assert(sizeof(VwaMountedPhysical) == 40, "VwaMountedPhysical ABI drift");
static_assert(sizeof(VwaBlockRange)      == 16, "VwaBlockRange ABI drift");
static_assert(sizeof(VwaPhysicalRange)   == 56, "VwaPhysicalRange ABI drift");
static_assert(sizeof(VwaIoBuffer)        == 32, "VwaIoBuffer ABI drift");

static_assert(offsetof(VwaMountedPhysical, dataAbsOffset)   == 0);
static_assert(offsetof(VwaMountedPhysical, tensorByteSize)  == 8);
static_assert(offsetof(VwaMountedPhysical, blockBytes)      == 16);
static_assert(offsetof(VwaMountedPhysical, flags)           == 20);
static_assert(offsetof(VwaMountedPhysical, shardId)         == 24);
static_assert(offsetof(VwaMountedPhysical, mountGeneration) == 32);

static_assert(offsetof(VwaPhysicalRange, absoluteFileOffset) == 0);
static_assert(offsetof(VwaPhysicalRange, byteCount)          == 8);
static_assert(offsetof(VwaPhysicalRange, tensorRelOffset)    == 16);
static_assert(offsetof(VwaPhysicalRange, firstBlock)         == 24);
static_assert(offsetof(VwaPhysicalRange, blockCount)         == 32);
static_assert(offsetof(VwaPhysicalRange, mountGeneration)    == 40);
static_assert(offsetof(VwaPhysicalRange, shardId)            == 48);
static_assert(offsetof(VwaPhysicalRange, flags)              == 52);
