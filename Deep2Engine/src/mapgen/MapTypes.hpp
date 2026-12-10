#pragma once

// The primitives the map packer is written in.
//
// Nothing here comes from outside the module. The packer is a deterministic
// program: a seed and a recipe in, a map out. That means the arithmetic
// has to be exactly repeatable, so the parts that are compared or hashed
// are integers, and the parts that are geometry are floats that are only
// ever compared against each other.
//
// ---------------------------------------------------------------------------
// The random numbers
// ---------------------------------------------------------------------------
//
// Every random decision in the packer comes from one generator, and every
// generator is seeded from the map's seed and the purpose of the draw. So
// the same seed gives the same map, and two different parts of the packer
// cannot disturb each other's sequence. A draw for a piece type never
// changes the numbers a later draw for a coordinate sees.
//
// The generator is SplitMix64: a counter-based mixer with a period of 2^64
// and no state to get out of step. It is not the fastest generator there
// is, and it does not need to be. A map is a few thousand draws.

#include <cmath>
#include <cstdint>
#include <string>
#include <vector>

namespace kartgib {

// ---------------------------------------------------------------------------
// The vectors
// ---------------------------------------------------------------------------

struct Vec2 {
    double x = 0.0;
    double y = 0.0;
};

struct Vec3 {
    double x = 0.0;
    double y = 0.0;   // up
    double z = 0.0;
};

inline Vec3 operator+(const Vec3& a, const Vec3& b) { return {a.x + b.x, a.y + b.y, a.z + b.z}; }
inline Vec3 operator-(const Vec3& a, const Vec3& b) { return {a.x - b.x, a.y - b.y, a.z - b.z}; }
inline Vec3 operator*(const Vec3& a, double s) { return {a.x * s, a.y * s, a.z * s}; }
inline double Dot(const Vec3& a, const Vec3& b) { return a.x * b.x + a.y * b.y + a.z * b.z; }
inline double Length(const Vec3& a) { return std::sqrt(Dot(a, a)); }
inline Vec3 Normalize(const Vec3& a) {
    const double length = Length(a);
    if (length <= 1e-9) return {0.0, 0.0, 0.0};
    return {a.x / length, a.y / length, a.z / length};
}

// An axis-aligned box.
struct Aabb {
    Vec3 min{1e30, 1e30, 1e30};
    Vec3 max{-1e30, -1e30, -1e30};

    void Extend(const Vec3& point) {
        min.x = std::min(min.x, point.x);
        min.y = std::min(min.y, point.y);
        min.z = std::min(min.z, point.z);
        max.x = std::max(max.x, point.x);
        max.y = std::max(max.y, point.y);
        max.z = std::max(max.z, point.z);
    }
    bool Valid() const { return min.x <= max.x; }
    Vec3 Center() const { return {(min.x + max.x) * 0.5, (min.y + max.y) * 0.5, (min.z + max.z) * 0.5}; }
    Vec3 Extent() const { return {(max.x - min.x) * 0.5, (max.y - min.y) * 0.5, (max.z - min.z) * 0.5}; }
};

// ---------------------------------------------------------------------------
// The random numbers
// ---------------------------------------------------------------------------

// A deterministic generator.
//
// The seed is mixed with a purpose, so that two parts of the packer can
// draw from the same map seed without stepping on each other.
class Rng {
public:
    explicit Rng(uint64_t seed, uint64_t purpose = 0) : m_state(seed ^ (purpose * 0x9E3779B97F4A7C15ULL)) {
        // The state is advanced past zero, because zero is a fixed point
        // of the mixer and a generator that starts there is a generator
        // that has already lost its first draw.
        Next();
    }

    uint64_t Next() {
        m_state += 0x9E3779B97F4A7C15ULL;
        uint64_t z = m_state;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }

    // A number in [0, 1).
    double NextUnit() { return static_cast<double>(Next() >> 11) * (1.0 / 9007199254740992.0); }

    // A number in [low, high).
    double NextRange(double low, double high) { return low + NextUnit() * (high - low); }

    // A number in [0, count).
    uint32_t NextIndex(uint32_t count) {
        if (count == 0) return 0;
        return static_cast<uint32_t>(Next() % count);
    }

    bool NextChance(double probability) { return NextUnit() < probability; }

    // A number in [-1, 1).
    double NextSigned() { return NextUnit() * 2.0 - 1.0; }

private:
    uint64_t m_state = 0;
};

// ---------------------------------------------------------------------------
// The hashes
// ---------------------------------------------------------------------------

// FNV-1a over bytes.
//
// The map hash is taken over the integer form of the map, so a map that is
// the same map has the same hash on every machine and every build.
inline uint64_t HashBytes(const void* data, size_t size, uint64_t seed = 0xCBF29CE484222325ULL) {
    const uint8_t* bytes = static_cast<const uint8_t*>(data);
    uint64_t hash = seed;
    for (size_t i = 0; i < size; ++i) {
        hash ^= bytes[i];
        hash *= 0x100000001B3ULL;
    }
    return hash;
}

inline uint64_t HashMix(uint64_t hash, uint64_t value) {
    uint8_t bytes[8];
    for (int i = 0; i < 8; ++i) bytes[i] = static_cast<uint8_t>((value >> (i * 8)) & 0xFF);
    return HashBytes(bytes, sizeof(bytes), hash);
}

// A coordinate, rounded to a grid.
//
// The hash of a map is taken over the coordinates on this grid, so a map
// that is the same map to the centimetre is the same map, and a map that
// moved is a different map.
inline int64_t Quantize(double value, double grid = 64.0) {
    return static_cast<int64_t>(std::llround(value * grid));
}

inline uint64_t HashPoint(uint64_t hash, const Vec3& point) {
    hash = HashMix(hash, static_cast<uint64_t>(Quantize(point.x)));
    hash = HashMix(hash, static_cast<uint64_t>(Quantize(point.y)));
    hash = HashMix(hash, static_cast<uint64_t>(Quantize(point.z)));
    return hash;
}

} // namespace kartgib
