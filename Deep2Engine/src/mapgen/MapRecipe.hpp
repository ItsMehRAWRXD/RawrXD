#pragma once

// The recipe.
//
// A recipe is everything that is needed to make a map and nothing that is
// made by making it. Two maps made from the same recipe are the same map,
// which is what makes a seed a seed.
//
// The recipe is also the thing that is stored. A map is not stored; the
// recipe is stored, and the map is expanded from it when it is loaded. That
// is the whole point of the packer: a few kilobytes of recipe instead of
// megabytes of map.

#include "MapTypes.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace kartgib {

// The biome the map is dressed in.
//
// The biome does not change the racing line. It changes the scenery that
// is packed around it, and it weights the pieces that suit it.
enum class Biome : uint8_t {
    Gothic = 0,
    Tropical = 1,
    Volcanic = 2,
    Frozen = 3,
    Desert = 4,
    Swamp = 5,
};

const char* BiomeName(Biome biome);
bool ParseBiome(const std::string& text, Biome& out);

// The family of track the recipe asks for.
//
// The family is a set of weights over the pieces, and a set of bounds on
// the shape of the loop. It is what makes a combat circuit different from
// a sprint circuit, and what makes the two reproducible from a seed.
enum class TrackRecipe : uint8_t {
    SprintCircuit = 0,
    CombatCircuit = 1,
    TechnicalGauntlet = 2,
    AerialRun = 3,
    CavernLoop = 4,
};

const char* TrackRecipeName(TrackRecipe recipe);
bool ParseTrackRecipe(const std::string& text, TrackRecipe& out);

// The family of world the scenery is packed into.
enum class WorldRecipe : uint8_t {
    Islands = 0,
    Highlands = 1,
    Caverns = 2,
    Badlands = 3,
};

const char* WorldRecipeName(WorldRecipe recipe);
bool ParseWorldRecipe(const std::string& text, WorldRecipe& out);

// The recipe of one map.
//
// The numbers are the knobs the generator turns. They are all in [0, 1]
// except the seed, the segment count and the race settings.
struct MapRecipe {
    uint64_t seed = 0;

    Biome biome = Biome::Gothic;
    uint16_t targetSegments = 24;

    float verticality = 0.5f;    // how much the track climbs
    float openness = 0.5f;       // how wide the track is and how much sky it has
    float shortcutRate = 0.2f;   // how many alternate routes the map has
    float tunnelRate = 0.1f;     // how much of the track is covered
    float jumpRate = 0.15f;      // how many jumps the map has
    float combatRate = 0.5f;     // how much of the map is built for fighting
    float structureRate = 0.4f;  // how many landmarks the map has

    uint8_t laps = 3;
    uint8_t racers = 8;

    // Whether the shape is packed by the repulsive optimizer.
    //
    // The optimizer is a property of the generator and not of the map,
    // and the recipe says which generator made the map, because the two
    // make different maps from the same seed.
    bool repulsion = false;

    TrackRecipe trackRecipe = TrackRecipe::CombatCircuit;
    WorldRecipe worldRecipe = WorldRecipe::Highlands;

    // The version of the generator that made the map. A map that was made
    // by another version of the generator is not the same map, and the
    // version is in the manifest so that this is visible.
    uint16_t generator = 1;

    // Clamp every knob into its range. A recipe that came from a file is
    // not trusted.
    void Sanitize();
};

// The manifest of a packed map.
//
// This is what is stored. The recipe is in it, the numbers the packer
// measured are in it, and the hashes of the parts are in it.
//
// The manifest has two versions.
//
//   v1   the racing topology. The recipe, the numbers of the first
//        measurement pass, and the hashes.
//   v2   the same, and the measurements of the map are written as
//        measurements, and the policy that scored it is written as a
//        policy.
//
// The difference matters because a measurement and a policy are not the
// same kind of thing. The sightline score of a map is a fact about the
// map. The fight score is a choice about what a fight is worth, made by
// a weighting that a person wrote. A reader that cannot tell them apart
// will eventually treat a weighting as a measurement, and a future
// author — or an autonomous agent — will read a number that does not
// mean what it looks like it means.
//
// So v1 files are still read, and a v1 file is still a good file: it is a
// map, it is reproducible, and it has a hash.

struct MapManifest {
    static constexpr uint16_t kFormatVersion = 2;   // what this build writes
    static constexpr uint16_t kOldestVersion = 1;    // what this build reads

    MapRecipe recipe;

    // The measurements.
    //
    // The named objectives, in the order they are written.
    std::vector<std::pair<std::string, float>> measurements;

    // The policy.
    std::string profile = "COMBAT_RACE";
    std::string selection = "WEIGHTED";
    float fightScore = 0.0f;

    float difficulty = 0.0f;
    float combat = 0.0f;
    float verticality = 0.0f;

    uint64_t trackHash = 0;
    uint64_t worldHash = 0;

    // The manifest as text, in the KGMP form.
    std::string Serialize() const;

    // The manifest from text. Returns false and says why when the text is
    // not a manifest this build can read.
    static bool Parse(const std::string& text, MapManifest& out, std::string& whyNot);

    // The file name a map of this seed is stored under.
    std::string SuggestedFileName() const;

    // The value of a measurement by name.
    float Measurement(const std::string& name) const;
};

} // namespace kartgib
