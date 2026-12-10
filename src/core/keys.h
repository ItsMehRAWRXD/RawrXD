#pragma once

// Engine-owned input vocabulary.
//
// Gameplay and track code never see a platform virtual-key code. The platform
// layer (platform/win32) translates native key codes into these semantic keys,
// and the input settings surface binds semantic actions to them.

#include <cstdint>

namespace kartgib {

enum class Key : uint16_t {
    Unknown = 0,

    // Driving
    Forward,
    Reverse,
    Left,
    Right,
    Drift,
    Boost,
    Jump,

    // Combat
    Fire,
    LookBack,

    // Meta
    Pause,
    Respawn,
    DebugToggle,
    FullscreenToggle,
    Reset,

    Count
};

inline constexpr uint16_t KeyCount = static_cast<uint16_t>(Key::Count);

enum class MouseButton : uint8_t {
    Left = 0,
    Right,
    Middle,
    Count
};

inline constexpr uint16_t MouseButtonCount = static_cast<uint16_t>(MouseButton::Count);

// Human-readable name, for the settings UI and diagnostics.
inline const char* KeyName(Key key) {
    switch (key) {
        case Key::Unknown:        return "Unknown";
        case Key::Forward:        return "Forward";
        case Key::Reverse:        return "Reverse";
        case Key::Left:           return "Left";
        case Key::Right:          return "Right";
        case Key::Drift:          return "Drift";
        case Key::Boost:          return "Boost";
        case Key::Jump:           return "Jump";
        case Key::Fire:           return "Fire";
        case Key::LookBack:       return "LookBack";
        case Key::Pause:          return "Pause";
        case Key::Respawn:        return "Respawn";
        case Key::DebugToggle:    return "DebugToggle";
        case Key::FullscreenToggle: return "FullscreenToggle";
        case Key::Reset:          return "Reset";
        case Key::Count:          break;
    }
    return "Unknown";
}

} // namespace kartgib
