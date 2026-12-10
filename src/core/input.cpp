#include "core/input.h"

namespace kartgib {

// ============================================================================
// Event ingestion
// ============================================================================

void InputSystem::OnKeyDown(Key key) {
    const uint16_t i = static_cast<uint16_t>(key);
    if (i < KeyCount) keys_down_[i] = true;
}

void InputSystem::OnKeyUp(Key key) {
    const uint16_t i = static_cast<uint16_t>(key);
    if (i < KeyCount) keys_down_[i] = false;
}

void InputSystem::OnMouseDown(MouseButton button) {
    const uint16_t i = static_cast<uint16_t>(button);
    if (i < MouseButtonCount) mouse_down_[i] = true;
}

void InputSystem::OnMouseUp(MouseButton button) {
    const uint16_t i = static_cast<uint16_t>(button);
    if (i < MouseButtonCount) mouse_down_[i] = false;
}

void InputSystem::OnMouseMove(double x, double y) {
    mouse_prev_pos_ = mouse_pos_;
    mouse_pos_ = Vec2(static_cast<float>(x), static_cast<float>(y));
    mouse_delta_ = mouse_pos_ - mouse_prev_pos_;
}

void InputSystem::OnScroll(double /*x*/, double y) {
    scroll_delta_ = static_cast<float>(y);
}

// ============================================================================
// Per-frame advance
// ============================================================================

void InputSystem::Update() {
    keys_prev_ = keys_down_;
    mouse_prev_ = mouse_down_;
    mouse_prev_pos_ = mouse_pos_;
    scroll_delta_ = 0.0f;
}

void InputSystem::Shutdown() {
    keys_down_.fill(false);
    keys_prev_.fill(false);
    mouse_down_.fill(false);
    mouse_prev_.fill(false);
    mouse_delta_ = Vec2();
    scroll_delta_ = 0.0f;
}

// ============================================================================
// Queries
// ============================================================================

bool InputSystem::IsKeyDown(Key key) const {
    const uint16_t i = static_cast<uint16_t>(key);
    return i < KeyCount && keys_down_[i];
}

bool InputSystem::IsKeyPressed(Key key) const {
    const uint16_t i = static_cast<uint16_t>(key);
    return i < KeyCount && keys_down_[i] && !keys_prev_[i];
}

bool InputSystem::IsKeyReleased(Key key) const {
    const uint16_t i = static_cast<uint16_t>(key);
    return i < KeyCount && !keys_down_[i] && keys_prev_[i];
}

bool InputSystem::IsMouseDown(MouseButton button) const {
    const uint16_t i = static_cast<uint16_t>(button);
    return i < MouseButtonCount && mouse_down_[i];
}

bool InputSystem::IsMousePressed(MouseButton button) const {
    const uint16_t i = static_cast<uint16_t>(button);
    return i < MouseButtonCount && mouse_down_[i] && !mouse_prev_[i];
}

bool InputSystem::IsMouseReleased(MouseButton button) const {
    const uint16_t i = static_cast<uint16_t>(button);
    return i < MouseButtonCount && !mouse_down_[i] && mouse_prev_[i];
}

// ============================================================================
// Action mapping
// ============================================================================

void InputSystem::BindAction(const std::string& action, Key key) {
    Binding b;
    b.type = BindingType::Key;
    b.key = key;
    bindings_[action] = b;
}

void InputSystem::BindActionToMouse(const std::string& action, MouseButton button) {
    Binding b;
    b.type = BindingType::Mouse;
    b.mouse = button;
    bindings_[action] = b;
}

void InputSystem::ResetDefaultBindings() {
    bindings_.clear();

    BindAction("forward", Key::Forward);
    BindAction("backward", Key::Reverse);
    BindAction("left", Key::Left);
    BindAction("right", Key::Right);
    BindAction("drift", Key::Drift);
    BindAction("boost", Key::Boost);
    BindAction("jump", Key::Jump);
    BindAction("fire", Key::Fire);
    BindAction("look_back", Key::LookBack);
    BindAction("pause", Key::Pause);
    BindAction("respawn", Key::Respawn);
    BindAction("debug", Key::DebugToggle);
    BindAction("fullscreen", Key::FullscreenToggle);

    BindActionToMouse("fire_alt", MouseButton::Right);
}

bool InputSystem::KeyHeld(Key key) const { return IsKeyDown(key); }

float InputSystem::KeyAxis(Key key) const { return IsKeyDown(key) ? 1.0f : 0.0f; }

InputSystem::MappedInput InputSystem::GetMappedInput() const {
    MappedInput out;

    auto lookup = [this](const char* action) -> const Binding* {
        auto it = bindings_.find(action);
        return (it == bindings_.end()) ? nullptr : &it->second;
    };

    auto axis = [&](const char* positive, const char* negative) -> float {
        const Binding* p = lookup(positive);
        const Binding* n = lookup(negative);
        float v = 0.0f;
        if (p) {
            if (p->type == BindingType::Key) v += KeyHeld(p->key) ? 1.0f : 0.0f;
            else if (p->type == BindingType::Mouse) v += IsMouseDown(p->mouse) ? 1.0f : 0.0f;
        }
        if (n) {
            if (n->type == BindingType::Key) v -= KeyHeld(n->key) ? 1.0f : 0.0f;
            else if (n->type == BindingType::Mouse) v -= IsMouseDown(n->mouse) ? 1.0f : 0.0f;
        }
        return v;
    };

    auto held = [&](const char* action) -> bool {
        const Binding* b = lookup(action);
        if (!b) return false;
        if (b->type == BindingType::Key) return KeyHeld(b->key);
        if (b->type == BindingType::Mouse) return IsMouseDown(b->mouse);
        return false;
    };

    out.move_x = axis("right", "left");
    out.move_y = axis("forward", "backward");
    out.jump = held("jump");
    out.boost = held("boost");
    out.drift = held("drift");
    out.fire = held("fire");
    out.look_back = held("look_back");
    out.pause = held("pause");
    out.respawn = held("respawn");

    return out;
}

} // namespace kartgib
