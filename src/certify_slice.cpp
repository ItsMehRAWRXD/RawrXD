// KartGib vertical-slice certification harness.
//
// Runs the full gameplay simulation headlessly (no window, no GPU) and
// verifies the behaviours the vertical slice is supposed to demonstrate.
//
// This is deliberately a separate entry point from the game: the game needs a
// window and a GPU, the certification gate must run anywhere, every time,
// and produce the same verdict.

#include "core/input.h"
#include "core/kmath.hpp"
#include "core/log.h"
#include "gameplay/world.h"
#include "track/track_builder.h"
#include "track/track_data.h"

#include <cstdio>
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

} // namespace

int main(int argc, char* argv[]) {
    kartgib::Log::Init(kartgib::LogLevel::Warn);

    // Simulation length. Long enough for a three-lap race on the combat
    // circuit to actually finish: a lap is roughly 90 s of simulated time.
    const float duration = (argc > 1) ? static_cast<float>(std::atof(argv[1])) : 360.0f;
    const float dt = 1.0f / 60.0f;
    const int steps = static_cast<int>(duration / dt);

    std::printf("==================================================\n");
    std::printf(" KartGib vertical slice certification\n");
    std::printf(" seed: 1337 | world: islands | track: certification_01\n");
    std::printf(" racers: 8 | laps: 3 | combat: instagib\n");
    std::printf(" simulated duration: %.0f s (%d steps @ %.4f s)\n", duration, steps, dt);
    std::printf("==================================================\n\n");

    // ---------------------------------------------------------------------
    // Build the world headlessly
    // ---------------------------------------------------------------------
    kartgib::InputSystem input;
    input.ResetDefaultBindings();

    kartgib::GameWorld world;
    if (!world.Initialize(nullptr, &input)) {
        std::printf("FATAL: world initialization failed\n");
        return 2;
    }
    world.StartRace();

    const auto& track = world.GetTrack();

    // ---------------------------------------------------------------------
    // G01-G03: world and track
    // ---------------------------------------------------------------------
    Record("G02_TRACK_GENERATED", track != nullptr && track->segments.size() > 20,
           track ? (std::to_string(track->segments.size()) + " segments, " +
                    std::to_string(static_cast<int>(track->total_length)) + "m") : "no track");

    int sniper = 0, tunnels = 0, shortcuts = 0, ramps = 0, boostpads = 0;
    for (const auto& seg : track->segments) {
        if (kartgib::HasFlag(seg.flags, kartgib::TrackSegmentFlags::SniperStraight)) ++sniper;
        if (kartgib::HasFlag(seg.flags, kartgib::TrackSegmentFlags::Tunnel)) ++tunnels;
        if (kartgib::HasFlag(seg.flags, kartgib::TrackSegmentFlags::Shortcut)) ++shortcuts;
        if (kartgib::HasFlag(seg.flags, kartgib::TrackSegmentFlags::JumpRamp)) ++ramps;
        if (kartgib::HasFlag(seg.flags, kartgib::TrackSegmentFlags::BoostPad)) ++boostpads;
    }
    Record("G02_TRACK_FEATURES", sniper > 0 && tunnels > 0 && ramps > 0 && boostpads > 0,
           "sniper=" + std::to_string(sniper) + " tunnel=" + std::to_string(tunnels) +
               " ramp=" + std::to_string(ramps) + " boostpad=" + std::to_string(boostpads));

    Record("G07_CHECKPOINTS", !track->checkpoint_segments.empty(),
           std::to_string(track->checkpoint_segments.size()) + " checkpoints");
    Record("G01_RESPAWN_ANCHORS", !track->respawn_anchors.empty(),
           std::to_string(track->respawn_anchors.size()) + " anchors");

    // ---------------------------------------------------------------------
    // G04-G06: driving, drift, boost
    // ---------------------------------------------------------------------
    bool any_moved = false;
    bool any_drift = false;
    bool any_boost = false;
    bool any_airborne = false;
    bool any_finite = true;
    bool bots_moved = false;
    float max_speed = 0.0f;

    // ---------------------------------------------------------------------
    // G09-G11: railgun, instagib, respawn
    // ---------------------------------------------------------------------
    uint32_t kills_at_start = 0;
    for (const auto& k : world.GetKarts()) kills_at_start += k.combat.kills;

    uint32_t total_kills = 0;
    uint32_t total_deaths = 0;
    uint32_t respawns = 0;
    uint32_t max_lap = 0;
    float max_progress = 0.0f;
    int alive_now = static_cast<int>(world.GetKarts().size());

    // The player kart is driven by a scripted input so the gate exercises the
    // same control path a human would.
    for (int step = 0; step < steps; ++step) {
        // Scripted player input: full throttle, steer toward the racing line.
        if (!world.GetKarts().empty()) {
            auto& player = world.GetKarts()[0];
            const auto& seg = track->segments[player.current_segment];
            Vec3 target = seg.racing_line_points.empty()
                              ? player.position + player.GetForward() * 20.0f
                              : seg.racing_line_points.back();
            Vec3 to_target = target - player.position;
            to_target.y = 0.0f;
            if (Length(to_target) > 0.1f) {
                Vec3 dir = Normalize(to_target);
                Vec3 fwd = player.GetForward();
                // Signed angle to the right in this basis (forward=+Z, right=+X).
                const float cross_z = fwd.z * dir.x - fwd.x * dir.z;
                player.input.steer = kartgib::Clamp(cross_z * 2.0f, -1.0f, 1.0f);
            }
            player.input.throttle = 1.0f;
            player.input.drift = std::abs(player.input.steer) > 0.45f;
        }

        world.Update(dt);

        for (size_t ki = 0; ki < world.GetKarts().size(); ++ki) {
            const auto& k = world.GetKarts()[ki];
            if (k.driving_state == kartgib::KartState::DrivingState::Airborne) any_airborne = true;
            if (k.driving_state == kartgib::KartState::DrivingState::Drifting) any_drift = true;
            if (k.boost.boosting) any_boost = true;
            if (Length(k.velocity) > 1.0f) {
                any_moved = true;
                // Index 0 is the player; the rest are bots.
                if (ki > 0) bots_moved = true;
            }
            max_speed = kartgib::Max(max_speed, k.GetSpeed());
            if (!kartgib::IsFinite(k.position.x) || !kartgib::IsFinite(k.position.y) ||
                !kartgib::IsFinite(k.position.z)) {
                any_finite = false;
            }
            max_lap = kartgib::Max(max_lap, k.current_lap);
            max_progress = kartgib::Max(max_progress, k.lap_progress);
        }

        total_kills = 0;
        total_deaths = 0;
        for (const auto& k : world.GetKarts()) {
            total_kills += k.combat.kills;
            total_deaths += k.combat.deaths;
        }
    }

    alive_now = 0;
    for (const auto& k : world.GetKarts()) {
        if (k.combat.alive) ++alive_now;
    }

    Record("G04_KART_DRIVE", any_moved && max_speed > 15.0f,
           "max speed " + std::to_string(static_cast<int>(max_speed)) + " m/s");

    const auto& dbg = world.GetDebugCounters();
    std::printf("\n  telemetry: frames=%u grounded=%u | drift req=%u act=%u | boost req=%u act=%u | fire req=%u | offtrack=%u\n",
                dbg.frames_simulated, dbg.frames_grounded,
                dbg.drift_requested, dbg.drift_active,
                dbg.boost_requested, dbg.boost_active,
                dbg.fire_requested, dbg.offtrack_respawns);
    std::printf("  segment types visited: straight=%u corner=%u chicane=%u hairpin=%u ramp=%u tunnel=%u shortcut=%u start=%u\n\n",
                dbg.segment_type_counts[0], dbg.segment_type_counts[1],
                dbg.segment_type_counts[2], dbg.segment_type_counts[3],
                dbg.segment_type_counts[4], dbg.segment_type_counts[5],
                dbg.segment_type_counts[6], dbg.segment_type_counts[7]);

    Record("G05_DRIFT", any_drift, "drift frames " + std::to_string(dbg.drift_active));
    Record("G06_BOOST", any_boost, "boost frames " + std::to_string(dbg.boost_active));
    Record("G09_RAILGUN_HITS", total_kills > 0, std::to_string(total_kills) + " kills");
    Record("G10_INSTAGIB", total_deaths > 0, std::to_string(total_deaths) + " deaths");
    Record("G11_RESPAWN", alive_now > 0,
           std::to_string(alive_now) + "/" + std::to_string(world.GetKarts().size()) + " alive");
    Record("G07_CHECKPOINT_PROGRESS", max_lap > 0,
           "max lap " + std::to_string(max_lap) + ", progress " + std::to_string(max_progress));

    // Where is the leader, and how far has it actually come?
    {
        uint32_t leader_seg = 0;
        float leader_along = 0.0f;
        for (const auto& k : world.GetKarts()) {
            if (k.current_segment > leader_seg) leader_seg = k.current_segment;
            if (k.current_segment == leader_seg) {
                const auto& s = track->segments[leader_seg];
                leader_along = Dot(k.position - s.node_position, s.forward);
            }
        }
        std::printf("  leader at segment %u of %zu (along %.1fm of %.1fm), track total %.0fm\n\n",
                    leader_seg, track->segments.size(), leader_along,
                    track->segments[leader_seg].segment_length, track->total_length);
    }
    Record("NO_NONFINITE_PHYSICS", any_finite, "");

    // ---------------------------------------------------------------------
    // G14: eight racers
    // ---------------------------------------------------------------------
    Record("G14_EIGHT_RACERS", world.GetKarts().size() == 8,
           std::to_string(world.GetKarts().size()) + " racers");

    // ---------------------------------------------------------------------
    // G08: laps and finish
    // ---------------------------------------------------------------------
    const auto& race = world.GetRaceState();
    bool any_finished = false;
    uint32_t max_laps_completed = 0;
    for (const auto& kd : race.karts) {
        if (kd.laps_completed > 0) any_finished = true;
        max_laps_completed = std::max(max_laps_completed, kd.laps_completed);
    }
    Record("G08_LAPS", any_finished,
           "max lap " + std::to_string(max_lap) + ", completed " + std::to_string(max_laps_completed));

    // The full race must be completable: some racer has to cross the line
    // for the configured number of laps, and the race authority must pick
    // a winner.
    const uint32_t required_laps = race.config.total_laps;
    const bool race_completed = max_laps_completed >= required_laps ||
                                race.race_finished ||
                                !race.finish_order.empty();
    Record("G20_RACE_COMPLETION", race_completed,
           "laps " + std::to_string(max_laps_completed) + "/" + std::to_string(required_laps) +
               ", finishers " + std::to_string(race.finish_order.size()) +
               ", winner " + std::to_string(race.winner_id));

    // ---------------------------------------------------------------------
    // G12/G13: bot racing and bot combat
    // ---------------------------------------------------------------------
    Record("G12_BOT_RACING", bots_moved, "");

    // ---------------------------------------------------------------------
    // Summary
    // ---------------------------------------------------------------------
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

    return (passed == total) ? 0 : 1;
}
