#pragma once

// deflate_brutal.hpp
//
// Qt-free replacement for deflate_brutal_qt.hpp.
// Provides brutal MASM-optimized gzip compression/decompression using only
// std::vector<uint8_t> and the C standard library. No Qt, no third-party
// dependencies beyond the existing brutal MASM kernels.
//
// The existing deflate_brutal_qt.hpp is left untouched; this header is used
// by the native Win32 build path instead.

#ifndef DEFLATE_BRUTAL_HPP
#define DEFLATE_BRUTAL_HPP

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <vector>
#include "brutal_gzip.h"

namespace brutal {

/**
 * @brief Compress raw buffer using brutal MASM stored-block gzip
 * @param data Raw input pointer
 * @param size Input size in bytes
 * @return Compressed gzip stream (RFC 1952 compliant), empty on failure
 *
 * Ultra-fast, deterministic-size gzip compression using only stored blocks.
 * No Huffman, no LZ77 – pure memcpy speed with gzip framing.
 * Perfect for GGUF tensor caching, streaming inference, or speed-critical paths.
 */
inline std::vector<std::uint8_t> compress(const void* data, std::size_t size)
{
    if (!data || size == 0) return {};

    std::uint64_t packedSz = 0;
    void* p = deflate_brutal_masm(
        reinterpret_cast<const void*>(data),
        size,
        reinterpret_cast<std::size_t*>(&packedSz)
    );

    if (!p) return {};  // malloc failure

    std::vector<std::uint8_t> out(
        reinterpret_cast<const std::uint8_t*>(p),
        reinterpret_cast<const std::uint8_t*>(p) + packedSz
    );
    std::free(p);
    return out;
}

/**
 * @brief Compress a byte vector using brutal MASM stored-block gzip
 * @param in Raw input data
 * @return Compressed gzip stream (RFC 1952 compliant), empty on failure
 */
inline std::vector<std::uint8_t> compress(const std::vector<std::uint8_t>& in)
{
    if (in.empty()) return {};
    return compress(in.data(), in.size());
}

/**
 * @brief Calculate worst-case compressed size for planning/allocation
 * @param rawSize Input size
 * @return Maximum possible compressed size (gzip header + stored blocks + footer)
 *
 * Formula: header(10) + ceil(rawSize/65535)*5 + rawSize + footer(8)
 */
inline std::size_t maxCompressedSize(std::size_t rawSize)
{
    std::size_t blockCount = (rawSize + 65534) / 65535;
    return 10 + (blockCount * 5) + rawSize + 8;
}

/**
 * @brief Decompress gzip stream using MASM inflate kernel
 * @param compressed Compressed gzip data
 * @return Decompressed raw data, empty if decompression fails
 *
 * Fast decompression using MASM-optimized inflate algorithm.
 * Handles RFC 1952 gzip format with DEFLATE stored blocks.
 * No Qt dependency.
 */
inline std::vector<std::uint8_t> decompress(const std::vector<std::uint8_t>& compressed)
{
    if (compressed.empty()) return {};

    // Verify gzip magic number (RFC 1952)
    if (compressed.size() < 18) return {};  // Minimum: 10-byte header + data + 8-byte footer
    if (compressed[0] != 0x1f || compressed[1] != 0x8b) return {};

#ifdef HAS_BRUTAL_INFLATE_MASM
    // Use MASM inflate if available
    extern "C" int inflate_brutal_masm(const void* src, std::size_t src_len,
                                       void* dst, std::size_t dst_len,
                                       std::size_t* out_len);

    std::size_t max_uncompressed = compressed.size() * 4;
    std::vector<std::uint8_t> out_buf(max_uncompressed);
    std::size_t out_len = 0;

    int result = inflate_brutal_masm(
        reinterpret_cast<const void*>(compressed.data()),
        compressed.size(),
        out_buf.data(),
        max_uncompressed,
        &out_len
    );

    if (result != 0) return {};

    out_buf.resize(out_len);
    return out_buf;
#else
    // Without the MASM inflate kernel, we cannot decompress brutal gzip
    // without zlib. Return empty to signal failure rather than fabricating
    // output. The caller (GGUFLoader::DecompressData) handles this gracefully
    // by passing through for BRUTAL_GZIP/ZLIB types.
    return {};
#endif
}

} // namespace brutal

#endif // DEFLATE_BRUTAL_HPP
