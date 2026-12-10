#pragma once

// The objectives, and the policies over them.
//
// ---------------------------------------------------------------------------
// Measurements and policies
// ---------------------------------------------------------------------------
//
// A measurement is a fact about a map. It is read off the map and it does
// not depend on what anybody wants: the sightline score of a map is the
// same whatever kind of map it is meant to be.
//
// A policy is a choice about which measurements matter. It is a set of
// weights over the objectives, and there is one policy for each kind of
// map. The same generator, the same seed and the same map can score well
// under one policy and badly under another, and that is the point: a map
// that is the best technical circuit is not the best railgun arena, and
// a fitness that cannot tell them apart cannot choose.
//
// So the map keeps its measurements and the policy is applied to them
// afterwards. Nothing is thrown away, and the manifest says which of the
// two a number is.
//
// ---------------------------------------------------------------------------
// The objectives
// ---------------------------------------------------------------------------
//
//   race_flow         the lap flows: it is closed, it is continuous, and
//                     it can be driven without stopping
//   overtaking        the places where a pass can be made
//   combat            the places where a fight can happen
//   route_diversity   the number of ways round, and how different they are
//   spawn_safety      how far the grid is from being shot at
//   sightlines        the long and the cross-track ones
//   verticality       how much the lap climbs
//   technical         how much of the lap asks something of the driver
//   speed             how much of the lap is flat out
//
// Every one is in [0, 1].
//
// ---------------------------------------------------------------------------
// The selection
// ---------------------------------------------------------------------------
//
// Two ways of choosing which maps to keep.
//
//   WEIGHTED   the maps with the best score under the policy
//   PARETO     the maps that nothing else is better than
//
// The Pareto front is the set of maps where making one thing better made
// another thing worse. A front is kept when the policy is a choice
// between kinds of map rather than a ranking within one kind, and it is
// reported as the whole set of trade-offs rather than one number.

#include "MapRecipe.hpp"
#include "TrackQuery.hpp"

#include <cstdint>
#include <string>

namespace kartgib {

// The objectives of a map, and the measurements that come with them.
struct FitnessVector {
    // The objectives.
    float raceFlow = 0.0f;
    float overtaking = 0.0f;
    float combat = 0.0f;
    float routeDiversity = 0.0f;
    float spawnSafety = 0.0f;
    float sightlines = 0.0f;
    float verticality = 0.0f;
    float technical = 0.0f;
    float speed = 0.0f;

    // The measurements that are not objectives but are worth keeping.
    float difficulty = 0.0f;
    float spawnExposure = 0.0f;
    float deadEnds = 0.0f;
    float impossibleJumps = 0.0f;
    float selfOverlap = 0.0f;

    // The names of the objectives, in the order they are written in the
    // manifest.
    static const char* const kObjectiveNames[9];
    static constexpr size_t kObjectiveCount = 9;

    // The value of one objective by name.
    float ByName(const std::string& name) const;

    // The value of one objective by name, set.
    void Set(const std::string& name, float value);
};

// The kind of map a policy is for.
enum class FitnessProfile : uint8_t {
    CombatRace = 0,
    Technical = 1,
    HighSpeed = 2,
    Instagib = 3,
    HundredPlayer = 4,
    Tactical = 5,
    Count
};

const char* FitnessProfileName(FitnessProfile profile);
bool ParseFitnessProfile(const std::string& text, FitnessProfile& out);

// The weights of a policy.
//
// The weights say what a kind of map is for. They are a choice, and they
// are written down here so that the choice is visible.
struct ProfileWeights {
    float raceFlow = 0.0f;
    float overtaking = 0.0f;
    float combat = 0.0f;
    float routeDiversity = 0.0f;
    float spawnSafety = 0.0f;
    float sightlines = 0.0f;
    float verticality = 0.0f;
    float technical = 0.0f;
    float speed = 0.0f;
};

const ProfileWeights& Weights(FitnessProfile profile);

// The score of a map under a policy.
float WeightedFitness(const FitnessVector& fitness, const ProfileWeights& weights);

// The score of a map under a named policy.
float WeightedFitness(const FitnessVector& fitness, FitnessProfile profile);

// The measurements of a map, as a fitness vector.
FitnessVector MeasureFitness(const GameplayMetrics& metrics);

// How a map is chosen out of a population.
enum class SelectionKind : uint8_t {
    Weighted = 0,
    Pareto = 1,
    MapElites = 2,
};

const char* SelectionKindName(SelectionKind kind);
bool ParseSelectionKind(const std::string& text, SelectionKind& out);

// Whether one map is better than another on every objective.
//
// This is the definition of dominance: no objective is worse and at least
// one is better.
bool Dominates(const FitnessVector& a, const FitnessVector& b);

// The Pareto front of a population: the maps that nothing else beats.
//
// The front is returned in the order the population was given.
std::vector<uint32_t> ParetoFront(const std::vector<FitnessVector>& population);

} // namespace kartgib
