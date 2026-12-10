#pragma once

// Win32 platform layer. This is the only place in the project that includes
// <windows.h> for windowing and input purposes.

#include "core/window.h"

#include <windows.h>

#include <string>

namespace kartgib {

class Win32Window final : public Window {
public:
    Win32Window() = default;
    ~Win32Window() override;

    bool Create(const std::string& title, uint32_t width, uint32_t height,
                bool fullscreen) override;
    void Destroy() override;

    void PollEvents() override;

    void SetTitle(const std::string& title) override;
    void ToggleFullscreen() override;

    bool ShouldClose() const override { return should_close_; }
    bool IsMinimized() const override { return minimized_; }

    uint32_t GetWidth() const override { return width_; }
    uint32_t GetHeight() const override { return height_; }
    float GetAspectRatio() const override {
        return height_ > 0 ? static_cast<float>(width_) / static_cast<float>(height_) : 1.0f;
    }

    NativeWindowHandle GetHandle() const override {
        NativeWindowHandle h;
        h.value = hwnd_;
        return h;
    }

    void SetInputSink(InputSystem* input) override { input_ = input; }
    void ApplyCursorMode(bool locked) override;

private:
    static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam);

    // Translates a Win32 virtual-key code into an engine semantic key.
    static Key TranslateKey(int vkey);

    HWND hwnd_ = nullptr;
    InputSystem* input_ = nullptr;
    uint32_t width_ = 0;
    uint32_t height_ = 0;
    bool fullscreen_ = false;
    bool minimized_ = false;
    bool should_close_ = false;
    bool class_registered_ = false;
};

} // namespace kartgib
