// KartGib - Arcade Kart Racer with Instagib Combat
//
// Application entry point. This is the only place that knows about the
// concrete platform (Win32) and the concrete renderer (Vulkan) at the same
// time; everything below the entry point depends on abstractions.

#include "core/input.h"
#include "core/kmath.hpp"
#include "core/log.h"
#include "core/window.h"
#include "gameplay/world.h"
#include "platform/win32/win32_window.h"
#include "renderer/renderer.h"
#include "renderer/vulkan_renderer.h"

#include <chrono>
#include <cstdio>

int main(int argc, char* argv[]) {
    // --validate turns on Vulkan validation layers and debug logging.
    // --frames N runs for N frames and exits (used by the render gate).
    bool validate = false;
    int frame_limit = 0;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--validate") {
            validate = true;
        } else if (arg == "--frames" && i + 1 < argc) {
            frame_limit = std::atoi(argv[++i]);
        }
    }

    kartgib::Log::Init(validate ? kartgib::LogLevel::Debug : kartgib::LogLevel::Info);
    KG_INFO("========================================");
    KG_INFO("KartGib - Arcade Kart Racer with Instagib Combat");
    KG_INFO("========================================");

    // ---------------------------------------------------------------------
    // Platform layer
    // ---------------------------------------------------------------------
    kartgib::InputSystem input;
    input.ResetDefaultBindings();

    kartgib::Win32Window window;
    if (!window.Create("KartGib", 1920, 1080, false)) {
        KG_ERROR("Failed to create the window");
        return -1;
    }
    window.SetInputSink(&input);
    window.ApplyCursorMode(true);

    // ---------------------------------------------------------------------
    // Renderer backend
    // ---------------------------------------------------------------------
    kartgib::VulkanRenderer renderer;
    kartgib::VulkanRenderer::Config renderer_config;
    renderer_config.validation_layers = validate;
    renderer_config.present_mode = VK_PRESENT_MODE_FIFO_KHR;

    if (!renderer.Initialize(window.GetHandle(), renderer_config)) {
        KG_ERROR("Failed to initialize the renderer");
        window.Destroy();
        return -1;
    }

    // ---------------------------------------------------------------------
    // Gameplay
    // ---------------------------------------------------------------------
    kartgib::GameWorld world;
    if (!world.Initialize(&renderer, &input)) {
        KG_ERROR("Failed to initialize the game world");
        renderer.Shutdown();
        window.Destroy();
        return -1;
    }

    world.StartRace();

    // ---------------------------------------------------------------------
    // Main loop
    // ---------------------------------------------------------------------
    KG_INFO("Starting main loop");

    bool running = true;
    auto last_frame = std::chrono::high_resolution_clock::now();
    float total_time = 0.0f;
    uint64_t frame_count = 0;
    float stats_timer = 0.0f;
    constexpr float kFixedDt = 1.0f / 60.0f;
    float accumulator = 0.0f;

    while (running && !window.ShouldClose()) {
        if (frame_limit > 0 && static_cast<int>(frame_count) >= frame_limit) break;

        const auto now = std::chrono::high_resolution_clock::now();
        float dt = std::chrono::duration<float>(now - last_frame).count();
        last_frame = now;
        total_time += dt;
        ++frame_count;

        dt = (dt > 0.1f) ? 0.1f : dt;

        window.PollEvents();
        input.Update();

        // Global keys
        if (input.IsKeyPressed(kartgib::Key::Pause)) running = false;
        if (input.IsKeyPressed(kartgib::Key::FullscreenToggle)) window.ToggleFullscreen();
        if (input.IsKeyPressed(kartgib::Key::DebugToggle)) world.ToggleDebugDraw();

        world.HandleInput(&input, dt);

        // Fixed-step simulation
        accumulator += dt;
        while (accumulator >= kFixedDt) {
            world.Update(kFixedDt);
            accumulator -= kFixedDt;
        }

        renderer.BeginFrame();
        world.Render(&renderer);
        renderer.EndFrame();

        stats_timer += dt;
        if (stats_timer >= 1.0f) {
            const auto stats = renderer.GetFrameStats();
            const auto& dbg = world.GetDebugCounters();
            KG_INFO("FPS: {:.1f} | draws: {} | tris: {} | instances: {} | visible segs: {} | CPU: {:.2f}ms",
                    1.0f / dt, stats.draw_calls, stats.triangles, stats.instances,
                    dbg.visible_track_segments, stats.cpu_time_ms);
            stats_timer = 0.0f;
        }
    }

    KG_INFO("Main loop ended after {} frames ({:.2f}s)", frame_count, total_time);

    world.Shutdown();
    renderer.Shutdown();
    input.Shutdown();
    window.Destroy();

    KG_INFO("Shutdown complete");
    return 0;
}
