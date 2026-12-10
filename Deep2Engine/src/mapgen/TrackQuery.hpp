#pragma once

// The gameplay pass.
//
// The question a normal procedural racing generator asks is whether the
// road connects. The question KartGib asks is whether the road produces
// good fights.
//
// So the packer measures the things a fight needs, and the ones that stop
// a fight from happening, and it uses those measurements to choose between
// the maps it made.
//
// ---------------------------------------------------------------------------
// The measurements
// ---------------------------------------------------------------------------
//
// Every measurement is a number in [0, 1]. The ones that are good for a
// fight are positive. The ones that spoil one are penalties, and they are
// subtracted.
//
//   continuity        the main line is closed and everything is reachable
//   alternate routes  how many ways there are to the same corner
//   overtaking        the places where a pass can be made
//   drift sequences   the places where a kart can hold a slide
//   jumps             the places where a kart can be sent into the air
//   sightlines        the long and the cross-track ones, for the railgun
//   recovery          the places where a kart that has been hit can recover
//   respawn anchors   the places a kart can come back to safely
//
//   spawn camping     how much of the track the start can see
//   sniper corridors  the long straights that are seen from above
//   dead ends         the places the road goes nowhere
//   impossible jumps  the jumps that cannot be landed
//   overlap          the places two pieces of road are in the same space
//
// ---------------------------------------------------------------------------
// The line of sight
// ---------------------------------------------------------------------------
//
// A map is made of road, so the things that block a sightline are the
// things that cover the road: a tunnel, a structure, and the ground
// between two points that are at very different heights. A railgun sight
// line that passes through a tunnel is not a sight line, and a kart on a
// road below a ridge cannot be seen from the road above the ridge.

#include "MapRecipe.hpp"
#include "TrackGraph.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace kartgib {

// What the packer measured about a map.
struct GameplayMetrics {
    // The good things.
    float continuity = 0.0f;
    float alternateRoutes = 0.0f;
    float overtaking = 0.0f;
    float driftSequences = 0.0f;
    float jumpOpportunities = 0.0f;
    float longSightlines = 0.0f;
    float crossTrackSightlines = 0.0f;
    float recoveryAreas = 0.0f;
    float respawnAnchors = 0.0f;

    // The bad things.
    float spawnCamping = 0.0f;
    float sniperCorridors = 0.0f;
    float deadEnds = 0.0f;
    float impossibleJumps = 0.0f;
    float overlapping = 0.0f;

    // The measurements that are not good or bad on their own.
    float difficulty = 0.0f;
    float combat = 0.0f;
    float verticality = 0.0f;

    // How much of the lap is flat out and how much of it asks something
    // of the driver.
    float fastFraction = 0.0f;
    float technicalFraction = 0.0f;

    // The fight score: the sum of the good things less the bad ones,
    // squashed into [0, 1].
    float score = 0.0f;

    // The score of a map, with the weights spelled out.
    static constexpr float kWeightContinuity = 1.6f;
    static constexpr float kWeightAlternateRoutes = 1.1f;
    static constexpr float kWeightOvertaking = 1.0f;
    static constexpr float kWeightDrift = 0.7f;
    static constexpr float kWeightJumps = 0.8f;
    static constexpr float kWeightLongSightlines = 1.2f;
    static constexpr float kWeightCrossSightlines = 0.9f;
    static constexpr float kWeightRecovery = 0.6f;
    static constexpr float kWeightRespawn = 0.7f;
    static constexpr float kWeightSpawnCamping = 1.3f;
    static constexpr float kWeightSniperCorridors = 1.0f;
    static constexpr float kWeightDeadEnds = 1.5f;
    static constexpr float kWeightImpossibleJumps = 1.4f;
    static constexpr float kWeightOverlap = 1.8f;
};

// Measure a map.
GameplayMetrics EvaluateGameplay(const TrackGraph& graph, const MapRecipe& recipe);

// The one line summary of a measurement, for a log or a report.
std::string SummarizeMetrics(const GameplayMetrics& metrics);

} // namespace kartgib
