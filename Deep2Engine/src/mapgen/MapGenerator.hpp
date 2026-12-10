#pragma once

// The map packer.
//
// A recipe in, a map out. The map is the racing topology: the ring, the
// alternate routes, the jumps, the tunnels, the arenas. The scenery is
// packed around it afterwards, by the world generator, and the scenery
// never changes the topology.
//
// ---------------------------------------------------------------------------
// How the map is made
// ---------------------------------------------------------------------------
//
// The main line is a closed ring. It is closed by construction: the shape
// of the ring is a function of the angle around it, so the last point is
// the first point and there is no closure to solve and no way for the
// generator to produce a ring with a gap in it.
//
// The shape is a sum of harmonics on the radius. A ring with no harmonics
// is a circle, which is a bad race. A ring with two or three harmonics is
// a circuit with a long side, a tight side, and a hairpin somewhere, and
// which of those it is depends on the seed.
//
// The pieces are then named from the shape. A piece is a label for the
// geometry: the road that turns through forty degrees is a corner, and the
// road that goes up four metres over thirty metres is a ramp. The naming
// is not decorative, because the gameplay pass reads the names: a jump is
// a place a kart can be sent into the air, and a tunnel is a place that
// breaks a sight line.
//
// The alternate routes are the chords of the ring. A chord that is short
// enough to be a shortcut and far enough from the rest of the track to be
// worth taking becomes an edge. That is what turns a circuit into a map
// with a second way round, and a second way round is where the fights
// come from.

#include "Fitness.hpp"
#include "MapRecipe.hpp"
#include "Repulsion.hpp"
#include "TrackGraph.hpp"
#include "TrackQuery.hpp"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace kartgib {

// A map that was packed.
struct GeneratedMap {
    TrackGraph graph;
    GameplayMetrics metrics;
    MapManifest manifest;

    // The measurements of the map, as a fitness vector.
    FitnessVector fitness;

    // What the repulsive packer did, when it ran.
    RepulsionReport repulsion;

    bool valid = false;
    std::string whyNot;   // why the map was not accepted, when it was not
    uint32_t attempts = 0; // how many shapes were tried
};

// Pack a map from a recipe.
//
// The map is validated before it is returned: the ring has to be closed,
// everything has to be reachable, no piece may be a dead end, and no two
// pieces of road may be in the same space. A shape that fails is not
// returned; another shape is tried, with the same seed and a different
// attempt number, so that the result is still a function of the seed.
//
// The policy is which kind of map is wanted. It does not change the map:
// the same seed makes the same map under every policy. It changes the
// score that is written into the manifest, and the score is the only
// thing a policy touches.
GeneratedMap PackMap(const MapRecipe& recipe, FitnessProfile profile = FitnessProfile::CombatRace);

// The name of a mutation, and what it does to a recipe.
//
// A mutation is a change to the knobs of a recipe. The map that comes out
// of a mutated recipe is a different map, and it is still reproducible.
enum class MutationKind : uint8_t {
    Shortcut = 0,
    Arena,
    Elevation,
    Sightline,
    Biome,
    Count
};

const char* MutationKindName(MutationKind kind);
bool ParseMutationKind(const std::string& text, MutationKind& out);

// The child of a recipe.
//
// The child seed decides the change, so the same parent and the same
// child seed always make the same child.
MapRecipe MutateRecipe(const MapRecipe& parent, uint64_t childSeed, MutationKind kind);

// The child of a recipe, with the mutation chosen by the child seed.
MapRecipe MutateRecipe(const MapRecipe& parent, uint64_t childSeed);

// The result of a search.
struct EvolutionResult {
    // The maps that were kept, best first.
    std::vector<GeneratedMap> kept;
    // Every candidate that was packed.
    uint32_t candidates = 0;
    uint32_t generations = 0;
    // The best score that was found, under the policy.
    float bestScore = 0.0f;
    // The policy the search was run under, and how the maps were chosen.
    FitnessProfile profile = FitnessProfile::CombatRace;
    SelectionKind selection = SelectionKind::Weighted;
    // The Pareto front of the last generation, when the selection was
    // Pareto. It is the set of maps where making one thing better made
    // another thing worse.
    std::vector<uint32_t> paretoFront;
    // The archive, when the selection was the archive. It is here so
    // that a caller can read the coverage, the diversity and the elites
    // of the run without running it again.
    std::shared_ptr<class MapElitesArchive> archive;
};

// Pack many maps and keep the best.
//
// The search is deterministic: the candidates are made in a fixed order
// from the root seed, and the ones that are kept are the ones with the
// best scores. There is no model in the loop and no service behind it.
//
// The policy says what a good map is, and the selection says how the
// good maps are chosen. The policy can be changed without changing the
// generator: the same seed makes the same map under every policy.
//
// The three selections answer three different questions and all three
// are kept:
//
//   WEIGHTED   which map is the best map
//   PARETO     which maps are the trade-offs
//   MAP_ELITES which maps are the best at each behaviour
//
// The first two are the controls for the third: the archive is only
// better than the best map if it finds a best map and more besides.
EvolutionResult EvolveMaps(const MapRecipe& root, uint32_t candidateCount, uint32_t keepCount,
                            uint32_t generations, FitnessProfile profile = FitnessProfile::CombatRace,
                            SelectionKind selection = SelectionKind::Weighted);

// The spread of the objectives over a run of seeds.
//
// This is the measurement that says which objectives are worth using as
// a behaviour space. An objective that does not move when the seed
// changes cannot tell one kind of map from another, and a behaviour space
// built out of such an objective is a line with everything on it.
struct ObjectiveSpread {
    float minimum[FitnessVector::kObjectiveCount] = {0.0f};
    float maximum[FitnessVector::kObjectiveCount] = {0.0f};
    float mean[FitnessVector::kObjectiveCount] = {0.0f};
    uint32_t maps = 0;
};

// Measure the spread over a number of seeds.
ObjectiveSpread MeasureSpread(uint32_t seedCount, FitnessProfile profile);

} // namespace kartgib
