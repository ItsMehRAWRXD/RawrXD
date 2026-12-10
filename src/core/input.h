#pragma once

// Platform-agnostic input state.
//
// The platform layer (platform/win32) translates native events into the
// semantic keys declared in core/keys.h and pushes them in here. This header
// knows nothing about Win32, Vulkan, or virtual-key codes.

#include "core/keys.h"
#include "core/kmath.hpp"

#include <array>
#include <string>
#include <unordered_map>

namespace kartgib {

class InputSystem {
public:
    InputSystem() = default;
    ~InputSystem() = default;

    // ---------------------------------------------------------------------
    // Event ingestion (called by the platform layer)
    // ---------------------------------------------------------------------
    void OnKeyDown(Key key);
    void OnKeyUp(Key key);
    void OnMouseDown(MouseButton button);
    void OnMouseUp(MouseButton button);
    void OnMouseMove(double x, double y);
    void OnScroll(double x, double y);

    // ---------------------------------------------------------------------
    // Per-frame advance
    // ---------------------------------------------------------------------
    void Update();
    void Shutdown();

    // ---------------------------------------------------------------------
    // Queries
    // ---------------------------------------------------------------------
    bool IsKeyDown(Key key) const;
    bool IsKeyPressed(Key key) const;    // went down this frame
    bool IsKeyReleased(Key key) const;   // went up this frame

    bool IsMouseDown(MouseButton button) const;
    bool IsMousePressed(MouseButton button) const;
    bool IsMouseReleased(MouseButton button) const;

    Vec2 GetMousePosition() const { return mouse_pos_; }
    Vec2 GetMouseDelta() const { return cursor_locked_ ? mouse_delta_ : Vec2(); }
    float GetScrollDelta() const { return scroll_delta_; }

    // The platform layer owns the cursor; it reads this to apply the mode.
    void SetCursorMode(bool locked) { cursor_locked_ = locked; }
    bool IsCursorLocked() const { return cursor_locked_; }

    // ---------------------------------------------------------------------
    // Action mapping
    // ---------------------------------------------------------------------
    struct MappedInput {
        float move_x = 0.0f;   // -1 left .. +1 right
        float move_y = 0.0f;   // -1 back  .. +1 forward
        float look_x = 0.0f;   // aim yaw delta
        float look_y = 0.0f;   // aim pitch delta
        bool jump = false;
        bool boost = false;
        bool drift = false;
        bool fire = false;
        bool look_back = false;
        bool pause = false;
        bool respawn = false;
    };

    MappedInput GetMappedInput() const;

    // Bind a semantic action to an engine key. Used by the settings surface
    // and by the default bindings established at startup.
    void BindAction(const std::string& action, Key key);
    void BindActionToMouse(const std::string& action, MouseButton button);
    void ResetDefaultBindings();

private:
    enum class BindingType : uint8_t { None, Key, Mouse };

    struct Binding {
        BindingType type = BindingType::None;
        Key key = Key::Unknown;
        MouseButton mouse = MouseButton::Left;
    };

    float KeyAxis(Key key) const;
    bool KeyHeld(Key key) const;

    std::array<bool, KeyCount> keys_down_{};
    std::array<bool, KeyCount> keys_prev_{};
    std::array<bool, MouseButtonCount> mouse_down_{};
    std::array<bool, MouseButtonCount> mouse_prev_{};

    Vec2 mouse_pos_;
    Vec2 mouse_prev_pos_;
    Vec2 mouse_delta_;
    float scroll_delta_ = 0.0f;
    bool cursor_locked_ = false;

    std::unordered_map<std::string, Binding> bindings_;
};

} // namespace kartgib
