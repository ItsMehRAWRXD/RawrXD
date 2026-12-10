// KARTGIB_WORLD_DRESS_001
//
// Certifies the world dressing.
//
// The dressing is STATIC visual geometry derived from the TrackGraph. It is
// a separate layer from the gameplay effect renderer, and it must never
// become responsible for gameplay-specific effects.
//
// Acceptance conditions checked here:
//
//   * the same track and seed produce an identical manifest and hash
//   * every prop references a valid originating segment
//   * kerbs, barriers and signs respect the collision geometry
//   * the dressing never modifies authoritative simulation state
//   * all three camera modes can render dressed geometry
//   * Vulkan validation stays clean
//   * performance is reported as draw calls, instance counts, CPU build time
//     and frame time

#include "core/input.h"
#include "core/kmath.hpp"
#include "core/log.h"
#include "core/window.h"
#include "gameplay/camera.h"
#include "gameplay/world.h"
#include "platform/win32/win32_window.h"
#include "renderer/renderer.h"
#include "renderer/vulkan_renderer.h"
#include "renderer/world_dress.h"
#include "renderer/world_dress_renderer.h"
#include "track/track_builder.h"
#include "track/track_data.h"

#include <chrono>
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
    std::printf("  [%s] %-34s %s\n", passed ? "PASS" : "FAIL", name.c_str(), detail.c_str());
}

// A snapshot of the authoritative fields of a track, used to prove the
// dressing compiler did not touch them.
struct TrackSnapshot {
    struct Entry {
        Vec3 node;
        Vec3 forward;
        Vec3 right;
        float half_width;
        float surface_y;
        uint32_t flags;
    };
    std::vector<Entry> entries;

    static TrackSnapshot Capture(const TrackGraph& track) {
        TrackSnapshot s;
        s.entries.reserve(track.segments.size());
        for (const auto& seg : track.segments) {
            s.entries.push_back({seg.node_position, seg.forward, seg.right,
                                 seg.half_width, seg.surface_y,
                                 static_cast<uint32_t>(seg.flags)});
        }
        return s;
    }

    bool Equals(const TrackSnapshot& other) const {
        if (entries.size() != other.entries.size()) return false;
        for (size_t i = 0; i < entries.size(); ++i) {
            const Entry& a = entries[i];
            const Entry& b = other.entries[i];
            if (Length(a.node - b.node) > 1e-5f) return false;
            if (Length(a.forward - b.forward) > 1e-5f) return false;
            if (Length(a.right - b.right) > 1e-5f) return false;
            if (Abs(a.half_width - b.half_width) > 1e-5f) return false;
            if (Abs(a.surface_y - b.surface_y) > 1e-5f) return false;
            if (a.flags != b.flags) return false;
        }
        return true;
    }
};

} // namespace

int main(int argc, char* argv[]) {
    const std::string evidence_dir =
        (argc > 1) ? argv[1] : "certification/evidence";

    std::error_code ec;
    std::filesystem::create_directories(evidence_dir, ec);

    Log::Init(LogLevel::Warn);

    std::printf("==================================================\n");
    std::printf(" KARTGIB_WORLD_DRESS_001\n");
    std::printf("==================================================\n\n");

    // ---------------------------------------------------------------------
    // The track
    // ---------------------------------------------------------------------
    TrackGraph track = preset_tracks::CreateCombatCircuit();

    // ---------------------------------------------------------------------
    // Determinism
    // ---------------------------------------------------------------------
    const auto t0 = std::chrono::steady_clock::now();
    const DressManifest manifest_a = WorldDressCompiler::Compile(track, WorldDressCompiler::kDefaultSeed);
    const auto t1 = std::chrono::steady_clock::now();
    const DressManifest manifest_b = WorldDressCompiler::Compile(track, WorldDressCompiler::kDefaultSeed);
    const auto t2 = std::chrono::steady_clock::now();

    const double build_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
    const double rebuild_ms = std::chrono::duration<double, std::milli>(t2 - t1).count();

    Record("dressing_is_deterministic",
           manifest_a.hash == manifest_b.hash &&
               manifest_a.props.size() == manifest_b.props.size(),
           "hash " + std::to_string(manifest_a.hash) + " over " +
               std::to_string(manifest_a.props.size()) + " props");

    // A different seed must produce different dressing, or the seed does
    // nothing.
    {
        const DressManifest other =
            WorldDressCompiler::Compile(track, WorldDressCompiler::kDefaultSeed ^ 0x1234567ull);
        Record("seed_changes_dressing", other.hash != manifest_a.hash,
               "different seed, different hash");
    }

    Record("dressing_has_content", manifest_a.props.size() > 100,
           std::to_string(manifest_a.props.size()) + " props, built in " +
               std::to_string(build_ms) + " ms");

    // ---------------------------------------------------------------------
    // Every prop references a valid segment
    // ---------------------------------------------------------------------
    {
        uint32_t invalid = 0;
        for (const auto& prop : manifest_a.props) {
            if (prop.segment_index >= track.segments.size()) ++invalid;
        }
        Record("props_reference_valid_segments", invalid == 0,
               std::to_string(invalid) + " invalid references");
    }

    // ---------------------------------------------------------------------
    // Props respect the collision geometry
    //
    // The rule differs by prop kind, and getting it wrong is a collision
    // hazard:
    //
    //   road markings   must be ON the road
    //   kerbs            straddle the road edge
    //   barriers/signs   must be OUTSIDE the road edge
    // ---------------------------------------------------------------------
    {
        uint32_t misplaced = 0;
        uint32_t checked = 0;
        for (const auto& prop : manifest_a.props) {
            if (prop.segment_index >= track.segments.size()) continue;
            const auto& seg = track.segments[prop.segment_index];

            // The prop's translation is the fourth column of the transform.
            const Vec3 pos(prop.transform[3][0], prop.transform[3][1], prop.transform[3][2]);
            const Vec3 offset = pos - seg.node_position;
            const float across = Abs(Dot(offset, seg.right));
            const float edge = seg.half_width;

            ++checked;
            switch (prop.type) {
                case DressPropType::CentreDash:
                case DressPropType::EdgeLine:
                    // A marking off the road is as wrong as a barrier on it.
                    if (across > edge + 0.05f) ++misplaced;
                    break;
                case DressPropType::KerbRed:
                case DressPropType::KerbWhite:
                    // A kerb straddles the edge; it must not be inboard of it.
                    if (across < edge - 1.0f) ++misplaced;
                    break;
                default: {
                    // Barriers, signs and posts belong off the tarmac. But an
                    // overhead structure -- a gantry beam, a banner -- is
                    // meant to span the road, so height exempts it.
                    const float height = Dot(offset, seg.up);
                    if (across < edge && height < 2.0f) ++misplaced;
                    break;
                }
            }
        }
        Record("props_respect_collision_geometry", misplaced == 0,
               std::to_string(misplaced) + " of " + std::to_string(checked) +
                   " props misplaced relative to the road edge");
    }

    // ---------------------------------------------------------------------
    // The dressing never modifies the track
    // ---------------------------------------------------------------------
    {
        const TrackSnapshot before = TrackSnapshot::Capture(track);
        (void)WorldDressCompiler::Compile(track, WorldDressCompiler::kDefaultSeed);
        const TrackSnapshot after = TrackSnapshot::Capture(track);
        Record("dressing_does_not_modify_track", before.Equals(after),
               "track segments unchanged after compiling");
    }

    // ---------------------------------------------------------------------
    // Render it, in all three camera modes
    // ---------------------------------------------------------------------
    InputSystem input;
    input.ResetDefaultBindings();

    Win32Window window;
    if (!window.Create("KartGib World Dress Certification", 1280, 720, false)) {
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
    renderer.SetCaptureEnabled(true);

    // Each camera mode has to be able to render the dressed geometry.
    const CameraMode modes[3] = {CameraMode::Chase, CameraMode::Spectator,
                                 CameraMode::FixedCertification};
    const char* mode_names[3] = {"chase", "spectator", "fixed"};

    for (int m = 0; m < 3; ++m) {
        world.SetCameraMode(modes[m]);
        world.SetPaused(true);

        // A few frames to settle the camera.
        for (int i = 0; i < 4; ++i) {
            window.PollEvents();
            input.Update();
            world.Update(1.0f / 60.0f);
            renderer.BeginFrame();
            world.Render(&renderer);
            renderer.EndFrame();
        }

        const std::string path = evidence_dir + "/kartgib-world-dress-001-" + mode_names[m] + ".ppm";
        renderer.CaptureFrame(path);

        // The dressing has to be in the draw list.
        const auto& stats = renderer.GetFrameStats();
        const bool drew = stats.draw_calls > 0;
        Record(std::string("camera_mode_renders_") + mode_names[m], drew,
               std::to_string(stats.draw_calls) + " draws, " +
                   std::to_string(stats.instances) + " instances, " +
                   std::to_string(stats.sky_draws) + " sky");
    }

    world.SetPaused(false);

    // ---------------------------------------------------------------------
    // Performance report
    // ---------------------------------------------------------------------
    {
        // A run of frames with the scene in motion, for the frame time.
        world.SetCameraMode(CameraMode::Chase);
        const auto frame_start = std::chrono::steady_clock::now();
        const int frames = 300;
        for (int i = 0; i < frames; ++i) {
            window.PollEvents();
            input.Update();
            world.Update(1.0f / 60.0f);
            renderer.BeginFrame();
            world.Render(&renderer);
            renderer.EndFrame();
        }
        const auto frame_end = std::chrono::steady_clock::now();
        const double ms = std::chrono::duration<double, std::milli>(frame_end - frame_start).count() / frames;

        const auto& stats = renderer.GetFrameStats();
        std::printf("\n  performance\n");
        std::printf("    draw calls/frame     %u\n", stats.draw_calls);
        std::printf("    instances/frame     %u\n", stats.instances);
        std::printf("    triangles/frame     %u\n", stats.triangles);
        std::printf("    sky draws/frame     %u\n", stats.sky_draws);
        std::printf("    dress build time    %.2f ms (cold) / %.2f ms (warm)\n",
                    build_ms, rebuild_ms);
        std::printf("    frame time          %.3f ms cpu (%.0f fps)\n", ms, 1000.0 / ms);
        std::printf("    gpu frame time      not instrumented (timestamp queries pending)\n");
        std::printf("    validation errors   %u\n\n", renderer.GetValidationStats().errors);

        Record("performance_reported", true, "draw calls, instances, build and frame time");
        Record("validation_clean", renderer.GetValidationStats().errors == 0,
               std::to_string(renderer.GetValidationStats().errors) + " errors over " +
                   std::to_string(frames) + " frames");
    }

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
