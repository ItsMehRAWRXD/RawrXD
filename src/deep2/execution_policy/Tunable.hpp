// ============================================================================
// Tunable.hpp — authority-aware setting cell for ExecutionPolicy
// Session > Model > Global > AutoDetect; lower authority cannot overwrite higher.
// ============================================================================
#pragma once

#include <cstdint>
#include <string>
#include <optional>

namespace Deep2 {
namespace Exec {

enum class SettingAuthority : uint8_t {
    AutoDetect = 0,
    AutoPlanner,
    RuntimeLearned,
    UserOverride,
    UserLocked,
    Session
};

enum class SettingMutability : uint8_t {
    Immediate = 0,
    TokenBoundary,
    SequenceBoundary,
    ModelReload
};

enum class UiMode : uint8_t {
    Auto = 0,
    Guided,
    Expert
};

// Authority ranking (P0): Session must NOT outrank user locks. The raw enum
// order (Session=5 > UserLocked=4) previously let session deltas loosen
// user-locked caps; rank explicitly instead of comparing enum values.
inline int AuthorityRank(SettingAuthority a) {
    switch (a) {
        case SettingAuthority::AutoDetect:      return 0;
        case SettingAuthority::AutoPlanner:     return 1;
        case SettingAuthority::RuntimeLearned:  return 2;
        case SettingAuthority::Session:         return 3;
        case SettingAuthority::UserOverride:    return 4;
        case SettingAuthority::UserLocked:      return 5;
    }
    return 0;
}

inline bool AuthorityOutranks(SettingAuthority a, SettingAuthority b) {
    return AuthorityRank(a) > AuthorityRank(b);
}

template <typename T>
struct Tunable {
    T value{};
    SettingAuthority authority = SettingAuthority::AutoDetect;
    SettingMutability mutability = SettingMutability::Immediate;
    bool present = false;

    // Apply only if callerAuthority outranks (or equals and allowed) current.
    bool trySet(const T& v, SettingAuthority caller,
                SettingMutability mut = SettingMutability::Immediate) {
        if (present && AuthorityOutranks(authority, caller))
            return false;
        if (present && authority == SettingAuthority::UserLocked &&
            caller != SettingAuthority::UserLocked)
            return false;   // user locks are authoritative (P0)
        value = v;
        authority = caller;
        mutability = mut;
        present = true;
        return true;
    }

    void force(const T& v, SettingAuthority auth, SettingMutability mut) {
        value = v;
        authority = auth;
        mutability = mut;
        present = true;
    }
};

inline constexpr uint64_t KB = 1024ULL;
inline constexpr uint64_t MB = 1024ULL * KB;
inline constexpr uint64_t GB = 1024ULL * MB;

struct Bytes {
    uint64_t n = 0;
    static Bytes Of(uint64_t v) { return Bytes{v}; }
    static Bytes GiB(double g) { return Bytes{static_cast<uint64_t>(g * GB)}; }
    static Bytes MiB(double m) { return Bytes{static_cast<uint64_t>(m * MB)}; }
};

} // namespace Exec
} // namespace Deep2
