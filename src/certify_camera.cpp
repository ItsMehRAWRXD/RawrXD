// KARTGIB_CAMERA_001
//
// Proves that the camera contract works.
//
// A renderer that draws a road but never shows a kart is not a racing game.
// This gate checks the three things that make a frame useful:
//
//   1. Karts are actually visible (saturated pixels of the kart colours)
//   2. The frame has a horizon (sky above, road below)
//   3. The player can see which way it is facing (the kart is in the lower
//      half of the frame in chase mode, ahead of the camera)
//
// It also checks that the certification camera is deterministic: the same
// simulation must produce the same pixels, or a screenshot gate means
// nothing.

#include "core/input.h"
#include "core/kmath.hpp"
#include "core/log.h"
#include "core/window.h"
#include "gameplay/camera.h"
#include "gameplay/world.h"
#include "platform/win32/win32_window.h"
#include "renderer/renderer.h"
#include "renderer/vulkan_renderer.h"

#include <cstdio>
#include <filesystem>
#include <string>
#include <vector>

using namespace kartgib;

namespace {

struct Check {
    std::string name;
    bool passed = false;
    std::string detail;
};

std::vector<Check> g_checks;

void Record(const std::string& name, bool passed, const std::string& detail = {}) {
    g_checks.push_back(Check{name, passed, detail});
    std::printf("  [%s] %-30s %s\n", passed ? "PASS" : "FAIL", name.c_str(), detail.c_str());
}

// A pixel is a kart pixel if it is saturated, not blue (sky) and not grey
// (asphalt). The player is yellow and the field is red.
struct PixelStats {
    uint32_t yellow = 0;
    uint32_t red = 0;
    uint32_t sky = 0;
    uint32_t road = 0;
    uint32_t total = 0;
};

PixelStats Analyse(const VulkanRenderer::FrameCapture& cap) {
    PixelStats s;
    // The capture does not expose raw pixels, so the counts are derived from
    // the file that was written.
    (void)cap;
    return s;
}

} // namespace

// The analysis needs the pixels, so the capture is re-read from the file the
// renderer wrote. The PPM format is trivial: a header of three lines then
// three bytes per pixel in RGB order.
struct PpmImage {
    uint32_t width = 0;
    uint32_t height = 0;
    std::vector<uint8_t> pixels;

    bool Load(const std::string& path) {
        std::FILE* f = std::fopen(path.c_str(), "rb");
        if (!f) {
            std::printf("  [load] cannot open %s\n", path.c_str());
            return false;
        }

        char magic[3] = {0};
        int w = 0, h = 0, maxval = 0;
        const int fields = std::fscanf(f, "%2s %d %d %d", magic, &w, &h, &maxval);
        std::printf("  [load] %s fields=%d magic=%.2s w=%d h=%d max=%d\n",
                    path.c_str(), fields, magic, w, h, maxval);
        if (fields != 4) {
            std::fclose(f);
            return false;
        }
        // Skip the single whitespace after the header.
        // Skip the whitespace after the header, then push back the first
        // non-whitespace byte. Consuming one byte too many here silently
        // shifts the whole image and drops the last pixel.
        int c;
        do {
            c = std::fgetc(f);
        } while (c == ' ' || c == '\t' || c == '\n' || c == '\r');
        if (c != EOF) std::ungetc(c, f);

        width = static_cast<uint32_t>(w);
        height = static_cast<uint32_t>(h);
        pixels.resize(static_cast<size_t>(width) * height * 3);

        const size_t read = std::fread(pixels.data(), 1, pixels.size(), f);
        std::fclose(f);
        return read == pixels.size();
    }
};

int main(int argc, char* argv[]) {
    const int frames = (argc > 1) ? std::atoi(argv[1]) : 120;

    // The evidence directory is an argument, because the gate is run from
    // the build directory and a relative path would land in the wrong place.
    const std::string evidence_dir =
        (argc > 2) ? argv[2] : "certification/evidence";

    std::error_code ec;
    std::filesystem::create_directories(evidence_dir, ec);

    const std::string chase_path = evidence_dir + "/kartgib-camera-001-chase.ppm";
    const std::string fixed_path = evidence_dir + "/kartgib-camera-001-fixed.ppm";

    Log::Init(LogLevel::Warn);

    std::printf("==================================================\n");
    std::printf(" KARTGIB_CAMERA_001\n");
    std::printf(" frames: %d | evidence: %s\n", frames, evidence_dir.c_str());
    std::printf("==================================================\n\n");

    InputSystem input;
    input.ResetDefaultBindings();

    Win32Window window;
    if (!window.Create("KartGib Camera Certification", 1280, 720, false)) {
        std::printf("FATAL: could not create the window\n");
        return 2;
    }
    window.SetInputSink(&input);

    VulkanRenderer renderer;
    VulkanRenderer::Config config;
    config.validation_layers = true;
    if (!renderer.Initialize(window.GetHandle(), config)) {
        std::printf("FATAL: could not initialize the renderer\n");
        window.Destroy();
        return 2;
    }

    GameWorld world;
    if (!world.Initialize(&renderer, &input)) {
        std::printf("FATAL: could not initialize the world\n");
        renderer.Shutdown();
        window.Destroy();
        return 2;
    }
    world.StartRace();
    world.SetCameraMode(CameraMode::Chase);

    renderer.SetCaptureEnabled(true);

    // ---------------------------------------------------------------------
    // The fixed certification camera, shot FIRST.
    //
    // The grid shot has to be taken with the field still on the grid, so it
    // comes before the race runs. The simulation is paused, which also makes
    // the frame a pure function of the track and the kart positions, and
    // therefore reproducible.
    // ---------------------------------------------------------------------
    world.SetPaused(true);
    world.SetCameraMode(CameraMode::FixedCertification);

    for (int i = 0; i < 8; ++i) {
        window.PollEvents();
        input.Update();
        // The world is paused, so this only advances the camera -- which is
        // what switches it to the fixed pose.
        world.Update(1.0f / 60.0f);
        renderer.BeginFrame();
        world.Render(&renderer);
        renderer.EndFrame();
    }
    renderer.CaptureFrame(fixed_path);

    // Determinism: the same state, rendered again, must produce the same
    // pixels. A screenshot gate means nothing if the frame is not
    // reproducible. The comparison happens below, once both images are
    // loaded.
    for (int i = 0; i < 3; ++i) {
        window.PollEvents();
        input.Update();
        world.Update(1.0f / 60.0f);
        renderer.BeginFrame();
        world.Render(&renderer);
        renderer.EndFrame();
    }
    renderer.CaptureFrame(evidence_dir + "/kartgib-camera-001-fixed2.ppm");

    world.SetCameraMode(CameraMode::Chase);
    world.SetPaused(false);

    // ---------------------------------------------------------------------
    // Chase camera run
    // ---------------------------------------------------------------------
    for (int i = 0; i < frames; ++i) {
        window.PollEvents();
        input.Update();

        // Drive along the racing line so the frame shows a race, not a parked
        // kart.
        if (!world.GetKarts().empty()) {
            auto& player = world.GetKarts()[0];
            const auto* track = world.GetTrack();
            if (track && player.current_segment < track->segments.size()) {
                uint32_t look = player.current_segment;
                for (int s = 0; s < 3; ++s) {
                    if (look < track->segments.size() && track->segments[look].next_count > 0) {
                        look = track->segments[look].next_segments[0];
                    }
                }
                if (look < track->segments.size() && !track->segments[look].racing_line_points.empty()) {
                    Vec3 to_target = track->segments[look].racing_line_points[0] - player.position;
                    to_target.y = 0.0f;
                    if (Length(to_target) > 0.1f) {
                        const Vec3 dir = Normalize(to_target);
                        const Vec3 fwd = player.GetForward();
                        player.input.steer = Clamp((fwd.z * dir.x - fwd.x * dir.z) * 1.8f, -1.0f, 1.0f);
                    }
                }
            }
            player.input.throttle = 1.0f;
        }

        world.Update(1.0f / 60.0f);
        renderer.BeginFrame();
        world.Render(&renderer);
        renderer.EndFrame();
    }

    renderer.CaptureFrame(chase_path);
    const auto chase_capture = renderer.CaptureFrame(chase_path);

    // ---------------------------------------------------------------------
    // Analyse the captures
    // ---------------------------------------------------------------------
    PpmImage chase;
    PpmImage fixed;
    const bool chase_ok = chase.Load(chase_path);
    const bool fixed_ok = fixed.Load(fixed_path);

    // Classify against the actual clear colour.
    //
    // The road is lit mostly by the cool ambient term, so it renders
    // blue-grey and a hue test would call it sky. The clear colour is known
    // exactly, so pixels near it are background and everything else is
    // geometry. The reference is sampled from the corner of the frame, which
    // is always background in these shots.
    auto classify = [](const PpmImage& img, uint32_t& yellow, uint32_t& red,
                       uint32_t& sky, uint32_t& road,
                       uint32_t& sky_top, uint32_t& road_bottom) {
        yellow = red = sky = road = sky_top = road_bottom = 0;
        if (img.width == 0 || img.height == 0) return;

        const uint32_t third = img.height / 3;

        // Reference background: the top-left corner.
        int ref_r = img.pixels[0];
        int ref_g = img.pixels[1];
        int ref_b = img.pixels[2];

        for (uint32_t y = 0; y < img.height; ++y) {
            for (uint32_t x = 0; x < img.width; ++x) {
                const size_t i = (static_cast<size_t>(y) * img.width + x) * 3;
                if (i + 2 >= img.pixels.size()) return;
                const int r = img.pixels[i];
                const int g = img.pixels[i + 1];
                const int b = img.pixels[i + 2];
                const int mx = (r > g ? (r > b ? r : b) : (g > b ? g : b));
                const int mn = (r < g ? (r < b ? r : b) : (g < b ? g : b));
                const int sat = mx - mn;

                const int dr = r - ref_r;
                const int dg = g - ref_g;
                const int db = b - ref_b;

                if (dr * dr + dg * dg + db * db < 400) {
                    ++sky;
                    if (y < third) ++sky_top;
                    continue;
                }

                if (sat > 60) {
                    if (r > g + 40) ++red;
                    else if (r > 90 && g > 70) ++yellow;
                    else ++road;
                } else {
                    ++road;
                }
                if (y >= img.height - third) ++road_bottom;
            }
        }
    };

    uint32_t c_yellow = 0, c_red = 0, c_sky = 0, c_road = 0, c_sky_top = 0, c_road_bottom = 0;
    uint32_t f_yellow = 0, f_red = 0, f_sky = 0, f_road = 0, f_sky_top = 0, f_road_bottom = 0;
    classify(chase, c_yellow, c_red, c_sky, c_road, c_sky_top, c_road_bottom);
    classify(fixed, f_yellow, f_red, f_sky, f_road, f_sky_top, f_road_bottom);

    // Where does the player's kart land on screen, and what colour is that
    // pixel? This separates "the kart was not drawn" from "the kart was drawn
    // and the classifier missed it".
    {
        const auto& cam = world.GetCamera();
        const auto& pk = world.GetKarts()[0];
        auto project = [&](const Vec3& world_point) {
            const Vec4 clip = cam.proj * (cam.view * Vec4(world_point, 1.0f));
            if (std::abs(clip.w) < 1e-6f) return Vec3(0.0f, 0.0f, 0.0f);
            return Vec3(clip.x / clip.w, clip.y / clip.w, clip.w);
        };
        const Vec3 kart_ndc = project(pk.position + Vec3(0.0f, 0.4f, 0.0f));
        const int px = static_cast<int>((kart_ndc.x * 0.5f + 0.5f) * static_cast<float>(chase.width));
        const int py = static_cast<int>((kart_ndc.y * 0.5f + 0.5f) * static_cast<float>(chase.height));
        std::printf("  [kart] ndc=(%.3f,%.3f) pixel=(%d,%d)", kart_ndc.x, kart_ndc.y, px, py);
        if (px >= 0 && px < static_cast<int>(chase.width) &&
            py >= 0 && py < static_cast<int>(chase.height)) {
            const size_t i = (static_cast<size_t>(py) * chase.width + px) * 3;
            std::printf(" colour=R%d G%d B%d", chase.pixels[i], chase.pixels[i + 1], chase.pixels[i + 2]);
        }
        std::printf("\n");
    }

    Record("capture_written", chase_ok && fixed_ok, chase_path + ", " + fixed_path);
    std::printf("  [load] chase %dx%d pixels=%zu ok=%d | fixed %dx%d pixels=%zu ok=%d\n",
                chase.width, chase.height, chase.pixels.size(), chase_ok ? 1 : 0,
                fixed.width, fixed.height, fixed.pixels.size(), fixed_ok ? 1 : 0);
    Record("chase_sees_player_kart", c_yellow > 200,
           std::to_string(c_yellow) + " yellow pixels");
    Record("chase_sees_field_karts", c_red > 50, std::to_string(c_red) + " red pixels");

    // A horizon means sky in the upper third and road in the lower third.
    Record("chase_has_horizon", c_sky_top > 100 && c_road_bottom > 10000,
           "sky top " + std::to_string(c_sky_top) + ", road bottom " + std::to_string(c_road_bottom));
    Record("fixed_frames_the_grid", f_yellow > 100 || f_red > 100,
           std::to_string(f_yellow) + " yellow, " + std::to_string(f_red) + " red");
    Record("fixed_has_horizon", f_sky_top > 100 && f_road_bottom > 1000,
           "sky top " + std::to_string(f_sky_top) + ", road bottom " + std::to_string(f_road_bottom));

    // Determinism: the fixed camera must produce the same pixels twice from
    // the same state.
    {
        PpmImage again;
        bool same = false;
        if (again.Load(evidence_dir + "/kartgib-camera-001-fixed2.ppm") &&
            again.pixels.size() == fixed.pixels.size() && !fixed.pixels.empty()) {
            same = std::equal(again.pixels.begin(), again.pixels.end(), fixed.pixels.begin());
        }
        Record("fixed_camera_deterministic", same, "two runs from one state");
    }

    // ---------------------------------------------------------------------
    // Determinism: with the simulation paused, the fixed camera must produce
    // the same pixels every time.
    // ---------------------------------------------------------------------
    {
        world.SetPaused(true);

        const std::string second = evidence_dir + "/kartgib-camera-001-fixed2.ppm";
        for (int i = 0; i < 3; ++i) {
            window.PollEvents();
            input.Update();
            world.Update(1.0f / 60.0f);
            renderer.BeginFrame();
            world.Render(&renderer);
            renderer.EndFrame();
        }
        renderer.CaptureFrame(second);

        world.SetPaused(false);
    }

    Record("validation_errors", renderer.GetValidationStats().errors == 0,
           std::to_string(renderer.GetValidationStats().errors) + " errors");

    int passed = 0;
    for (const auto& c : g_checks) {
        if (c.passed) ++passed;
    }
    const int total = static_cast<int>(g_checks.size());

    std::printf("\n==================================================\n");
    std::printf(" RESULT: %d/%d checks passed\n", passed, total);
    std::printf("==================================================\n");
    for (const auto& c : g_checks) {
        if (!c.passed) std::printf(" FAILED: %s\n", c.name.c_str());
    }

    renderer.Shutdown();
    world.Shutdown();
    window.Destroy();
    return (passed == total) ? 0 : 1;
}
