#pragma once

// Platform-agnostic window interface.
//
// The gameplay and renderer layers never see HWND. The platform layer creates
// the native window and hands back an opaque handle; only the Win32/Vulkan
// boundary casts that handle to the native type.

#include "core/input.h"

#include <cstdint>
#include <string>

namespace kartgib {

// Opaque native window handle. The cast to HWND happens exactly once, in the
// platform layer.
struct NativeWindowHandle {
    void* value = nullptr;

    bool IsValid() const { return value != nullptr; }
};

class Window {
public:
    Window() = default;
    virtual ~Window() = default;

    Window(const Window&) = delete;
    Window& operator=(const Window&) = delete;

    virtual bool Create(const std::string& title, uint32_t width, uint32_t height,
                        bool fullscreen) = 0;
    virtual void Destroy() = 0;

    // Pumps the native event queue into the input sink.
    virtual void PollEvents() = 0;

    virtual void SetTitle(const std::string& title) = 0;
    virtual void ToggleFullscreen() = 0;

    virtual bool ShouldClose() const = 0;
    virtual bool IsMinimized() const = 0;

    virtual uint32_t GetWidth() const = 0;
    virtual uint32_t GetHeight() const = 0;
    virtual float GetAspectRatio() const = 0;

    virtual NativeWindowHandle GetHandle() const = 0;

    // The input sink receives translated semantic events.
    virtual void SetInputSink(InputSystem* input) = 0;

    // Applies the input system's cursor mode to the native cursor.
    virtual void ApplyCursorMode(bool locked) = 0;
};

} // namespace kartgib
