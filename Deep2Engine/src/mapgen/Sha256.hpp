#pragma once

// SHA-256.
//
// The receipt of a gate says which code produced it, and that means a
// hash of the sources. The hash has to be a real one: an agent compares
// the hash in a receipt with the hash of the tree it is looking at, and
// decides from that whether the receipt is about the code it has.
//
// The implementation is the standard one and it is here rather than in a
// library because the module has no dependencies and takes none.
//
// The test vectors in the test suite are the ones in the standard, so a
// broken implementation is caught rather than trusted.

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace kartgib {

class Sha256 {
public:
    Sha256() { Reset(); }

    void Reset() {
        m_state[0] = 0x6a09e667u;
        m_state[1] = 0xbb67ae85u;
        m_state[2] = 0x3c6ef372u;
        m_state[3] = 0xa54ff53au;
        m_state[4] = 0x510e527fu;
        m_state[5] = 0x9b05688cu;
        m_state[6] = 0x1f83d9abu;
        m_state[7] = 0x5be0cd19u;
        m_length = 0;
        m_buffered = 0;
    }

    void Update(const void* data, size_t size) {
        const uint8_t* bytes = static_cast<const uint8_t*>(data);
        m_length += static_cast<uint64_t>(size) * 8ULL;
        while (size > 0) {
            const size_t take = std::min(size, sizeof(m_buffer) - m_buffered);
            std::memcpy(m_buffer + m_buffered, bytes, take);
            m_buffered += take;
            bytes += take;
            size -= take;
            if (m_buffered == sizeof(m_buffer)) {
                Transform(m_buffer);
                m_buffered = 0;
            }
        }
    }

    void Update(const std::string& text) { Update(text.data(), text.size()); }

    // The hash, in the hex form the receipts use.
    std::string Hex() {
        uint8_t digest[32];
        Final(digest);
        static const char* hex = "0123456789abcdef";
        std::string out;
        out.reserve(64);
        for (int i = 0; i < 32; ++i) {
            out.push_back(hex[digest[i] >> 4]);
            out.push_back(hex[digest[i] & 0x0F]);
        }
        return out;
    }

    static std::string HexOf(const std::string& text) {
        Sha256 hash;
        hash.Update(text);
        return hash.Hex();
    }

private:
    static uint32_t RotateRight(uint32_t value, uint32_t bits) {
        return (value >> bits) | (value << (32 - bits));
    }

    void Transform(const uint8_t* block) {
        static const uint32_t k[64] = {
            0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
            0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
            0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
            0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
            0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
            0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
            0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
            0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
            0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
            0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
            0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};

        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(block[i * 4]) << 24) |
                   (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
                   static_cast<uint32_t>(block[i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            const uint32_t s0 = RotateRight(w[i - 15], 7) ^ RotateRight(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = RotateRight(w[i - 2], 17) ^ RotateRight(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = m_state[0], b = m_state[1], c = m_state[2], d = m_state[3];
        uint32_t e = m_state[4], f = m_state[5], g = m_state[6], h = m_state[7];
        for (int i = 0; i < 64; ++i) {
            const uint32_t s1 = RotateRight(e, 6) ^ RotateRight(e, 11) ^ RotateRight(e, 25);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t temp1 = h + s1 + ch + k[i] + w[i];
            const uint32_t s0 = RotateRight(a, 2) ^ RotateRight(a, 13) ^ RotateRight(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t temp2 = s0 + maj;
            h = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }
        m_state[0] += a; m_state[1] += b; m_state[2] += c; m_state[3] += d;
        m_state[4] += e; m_state[5] += f; m_state[6] += g; m_state[7] += h;
    }

    void Final(uint8_t digest[32]) {
        const uint64_t length = m_length;
        uint8_t pad = 0x80;
        Update(&pad, 1);
        m_length = length;   // the padding is not part of the length
        pad = 0x00;
        while (m_buffered != 56) {
            Update(&pad, 1);
            m_length = length;
        }
        uint8_t tail[8];
        for (int i = 0; i < 8; ++i) tail[i] = static_cast<uint8_t>((length >> (56 - i * 8)) & 0xFF);
        Update(tail, 8);

        for (int i = 0; i < 8; ++i) {
            digest[i * 4] = static_cast<uint8_t>((m_state[i] >> 24) & 0xFF);
            digest[i * 4 + 1] = static_cast<uint8_t>((m_state[i] >> 16) & 0xFF);
            digest[i * 4 + 2] = static_cast<uint8_t>((m_state[i] >> 8) & 0xFF);
            digest[i * 4 + 3] = static_cast<uint8_t>(m_state[i] & 0xFF);
        }
    }

    uint32_t m_state[8];
    uint64_t m_length = 0;
    uint8_t m_buffer[64];
    size_t m_buffered = 0;
};

} // namespace kartgib
