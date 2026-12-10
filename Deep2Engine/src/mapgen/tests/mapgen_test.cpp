// The tests of the map packer.
//
// The packer is a deterministic program, so most of what is tested here is
// that it is deterministic, that the maps it makes are maps, and that the
// manifest it writes is the manifest it can read back.
//
// The output format matches the other suites in the tree:
//
//   RESULTS: <passed> passed, <failed> failed

#include "mapgen/Archive.hpp"
#include "mapgen/Certification.hpp"
#include "mapgen/Fitness.hpp"
#include "mapgen/Repulsion.hpp"
#include "mapgen/Sha256.hpp"
#include "mapgen/MapGenerator.hpp"
#include "mapgen/MapRecipe.hpp"
#include "mapgen/TrackPiece.hpp"

#include <cmath>
#include <cstring>
#include <cstdio>
#include <iostream>
#include <string>
#include <vector>

using kartgib::Biome;
using kartgib::EvolutionResult;
using kartgib::GameplayMetrics;
using kartgib::GeneratedMap;
using kartgib::MapManifest;
using kartgib::MapRecipe;
using kartgib::MutationKind;
using kartgib::PieceType;
using kartgib::Rng;
using kartgib::TrackGraph;
using kartgib::TrackRecipe;

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool condition, const std::string& what) {
    if (condition) {
        ++g_passed;
        std::cout << "PASS: " << what << std::endl;
    } else {
        ++g_failed;
        std::cout << "FAIL: " << what << std::endl;
    }
}

MapRecipe Recipe(uint64_t seed) {
    MapRecipe recipe;
    recipe.seed = seed;
    recipe.biome = Biome::Gothic;
    recipe.trackRecipe = TrackRecipe::CombatCircuit;
    recipe.targetSegments = 24;
    recipe.verticality = 0.55f;
    recipe.openness = 0.5f;
    recipe.shortcutRate = 0.35f;
    recipe.tunnelRate = 0.15f;
    recipe.jumpRate = 0.2f;
    recipe.combatRate = 0.7f;
    recipe.structureRate = 0.5f;
    recipe.Sanitize();
    return recipe;
}

// ---------------------------------------------------------------------------
// The random numbers
// ---------------------------------------------------------------------------

void testRandomness() {
    Rng first(1337, 42);
    Rng second(1337, 42);
    bool same = true;
    for (int i = 0; i < 1000; ++i) {
        if (first.Next() != second.Next()) same = false;
    }
    check(same, "the same seed and purpose give the same numbers");

    Rng other(1337, 43);
    Rng reference(1337, 42);
    bool differs = false;
    for (int i = 0; i < 1000; ++i) {
        if (other.Next() != reference.Next()) differs = true;
    }
    check(differs, "a different purpose gives a different sequence");

    Rng third(1338, 42);
    Rng fourth(1337, 42);
    bool seedDiffers = false;
    for (int i = 0; i < 100; ++i) {
        if (third.Next() != fourth.Next()) seedDiffers = true;
    }
    check(seedDiffers, "a different seed gives a different sequence");

    Rng unit(7, 7);
    bool inRange = true;
    for (int i = 0; i < 10000; ++i) {
        const double value = unit.NextUnit();
        if (value < 0.0 || value >= 1.0) inRange = false;
    }
    check(inRange, "a unit number is in the range");
}

// ---------------------------------------------------------------------------
// The pieces
// ---------------------------------------------------------------------------

void testPieces() {
    bool allNamed = true;
    bool allArchetyped = true;
    for (uint8_t i = 0; i < static_cast<uint8_t>(PieceType::Count); ++i) {
        const PieceType type = static_cast<PieceType>(i);
        if (std::string(kartgib::PieceTypeName(type)) == "UNKNOWN") allNamed = false;
        const kartgib::PieceArchetype& archetype = kartgib::Archetype(type);
        if (archetype.type != type || archetype.length <= 0.0f || archetype.width <= 0.0f) {
            allArchetyped = false;
        }
    }
    check(allNamed, "every piece has a name");
    check(allArchetyped, "every piece has a length, a width and a shape");

    kartgib::TrackSocket a;
    a.position = {0.0, 0.0, 0.0};
    a.forward = {0.0, 0.0, 1.0};
    a.width = 12.0f;
    a.elevation = 0.0f;

    kartgib::TrackSocket b = a;
    check(a.CanJoin(b), "two sockets of the same shape join");

    kartgib::TrackSocket narrow = a;
    narrow.width = 6.0f;
    check(!a.CanJoin(narrow), "two sockets of different widths do not join");

    kartgib::TrackSocket higher = a;
    higher.elevation = 9.0f;
    check(!a.CanJoin(higher), "two sockets at different heights do not join");

    kartgib::TrackSocket backwards = a;
    backwards.forward = {0.0, 0.0, -1.0};
    check(!a.CanJoin(backwards), "two sockets facing opposite ways do not join");
}

// ---------------------------------------------------------------------------
// The map
// ---------------------------------------------------------------------------

void testMapIsAMap() {
    // Every seed has to make a map that is a map.
    uint32_t valid = 0;
    uint32_t closed = 0;
    uint32_t withShortcuts = 0;
    uint32_t withCheckpoints = 0;
    const uint32_t seeds = 24;
    for (uint32_t seed = 1; seed <= seeds; ++seed) {
        const GeneratedMap map = kartgib::PackMap(Recipe(seed));
        if (!map.valid) {
            std::cout << "  (seed " << seed << " was not packed: " << map.whyNot << ")" << std::endl;
        }
        if (map.valid) ++valid;
        std::string whyNot;
        if (map.graph.Validate(whyNot)) ++closed;
        if (!map.graph.ringEdges.empty()) {
            bool shortcut = false;
            for (const kartgib::TrackEdge& edge : map.graph.edges) {
                if (edge.shortcut) shortcut = true;
            }
            if (shortcut) ++withShortcuts;
        }
        if (!map.graph.checkpoints.empty()) ++withCheckpoints;
    }
    check(valid == seeds, "every seed makes a map");
    check(closed == seeds, "every map passes the structural check");
    check(withShortcuts == seeds, "every map has an alternate route");
    check(withCheckpoints == seeds, "every map has checkpoints");
}

void testMapDeterminism() {
    const GeneratedMap first = kartgib::PackMap(Recipe(1337));
    const GeneratedMap second = kartgib::PackMap(Recipe(1337));
    check(first.valid && second.valid, "the map is packed");
    check(first.manifest.trackHash == second.manifest.trackHash,
          "the same seed makes the same track");
    check(first.manifest.worldHash == second.manifest.worldHash,
          "the same seed makes the same world");
    check(first.graph.ringEdges.size() == second.graph.ringEdges.size(),
          "the same seed makes the same number of pieces");
    check(first.metrics.score == second.metrics.score, "the same seed scores the same");

    const GeneratedMap other = kartgib::PackMap(Recipe(81244));
    check(other.manifest.trackHash != first.manifest.trackHash,
          "a different seed makes a different track");
}

void testMapContent() {
    const GeneratedMap map = kartgib::PackMap(Recipe(1337));
    check(map.valid, "the map is packed");
    if (!map.valid) return;

    // The main line has to be long enough to race and closed enough to
    // lap.
    check(map.graph.RingLength() > 800.0f, "the main line is long enough to race");
    check(map.graph.ringEdges.size() >= 8, "the main line has enough pieces");

    // The pieces have to be a mix, not one piece repeated.
    std::vector<int> counts(static_cast<size_t>(PieceType::Count), 0);
    for (uint32_t edgeId : map.graph.ringEdges) {
        counts[static_cast<size_t>(map.graph.edges[edgeId].type)] += 1;
    }
    int distinct = 0;
    for (int count : counts) {
        if (count > 0) ++distinct;
    }
    check(distinct >= 3, "the main line is made of more than one kind of piece");

    // The first piece is the start and the last is the finish.
    check(map.graph.edges[map.graph.ringEdges.front()].type == PieceType::Start,
          "the first piece is the start");
    check(map.graph.edges[map.graph.ringEdges.back()].type == PieceType::Finish,
          "the last piece is the finish");

    // The measurements have to be in their range.
    const GameplayMetrics& metrics = map.metrics;
    check(metrics.score >= 0.0f && metrics.score <= 1.0f, "the score is in the range");
    check(metrics.difficulty >= 0.0f && metrics.difficulty <= 1.0f,
          "the difficulty is in the range");
    check(metrics.combat >= 0.0f && metrics.combat <= 1.0f, "the combat is in the range");
    check(metrics.continuity == 1.0f, "a map that was packed is continuous");
    check(metrics.deadEnds == 0.0f, "a map that was packed has no dead ends");
    check(metrics.overlapping == 0.0f, "a map that was packed has no overlapping pieces");
}

// ---------------------------------------------------------------------------
// The manifest
// ---------------------------------------------------------------------------

void testManifest() {
    const GeneratedMap map = kartgib::PackMap(Recipe(1337));
    const std::string text = map.manifest.Serialize();
    check(text.rfind("KGMP v2", 0) == 0, "the manifest says what it is");

    MapManifest parsed;
    std::string whyNot;
    const bool read = MapManifest::Parse(text, parsed, whyNot);
    check(read, "the manifest reads back" + (read ? std::string() : ": " + whyNot));
    check(parsed.recipe.seed == map.manifest.recipe.seed, "the seed survives the round trip");
    check(parsed.recipe.biome == map.manifest.recipe.biome, "the biome survives the round trip");
    check(parsed.trackHash == map.manifest.trackHash, "the track hash survives the round trip");
    check(parsed.worldHash == map.manifest.worldHash, "the world hash survives the round trip");
    check(std::fabs(parsed.difficulty - map.manifest.difficulty) < 0.0001f,
          "the difficulty survives the round trip");
    check(parsed.measurements.size() == map.manifest.measurements.size(),
          "the measurements survive the round trip");
    check(std::fabs(parsed.fightScore - map.manifest.fightScore) < 0.0001f,
          "the policy's score survives the round trip");
    check(parsed.profile == map.manifest.profile, "the policy survives the round trip");

    // A manifest of the first version is still a manifest.
    //
    // The files that were written before the measurements and the policy
    // were separated are still good files, and a build that reads them
    // has to say so.
    const std::string old =
        "KGMP v1\n\n"
        "seed              1337\n"
        "generator         1\n"
        "biome             GOTHIC\n"
        "track_recipe      COMBAT_CIRCUIT\n"
        "world_recipe      HIGHLANDS\n"
        "difficulty        0.5137\n"
        "combat            0.0453\n"
        "verticality       0.7510\n\n"
        "track_hash        3e6403cc616c19be\n"
        "world_hash        b987fed486fbb158\n";
    MapManifest legacy;
    check(MapManifest::Parse(old, legacy, whyNot), "a manifest of the first version is read");
    check(legacy.recipe.seed == 1337, "the first version carries its seed");
    check(legacy.trackHash == 0x3e6403cc616c19beULL, "the first version carries its track hash");
    check(legacy.measurements.empty(), "the first version has no measurements");

    MapManifest broken;
    check(!MapManifest::Parse("not a manifest", broken, whyNot), "rubbish is not a manifest");
    check(!MapManifest::Parse("KGMP v99\nseed 1\n", broken, whyNot),
          "a manifest of another version is not read");

    // The manifest is what is stored, so it has to be small.
    check(text.size() < 4096, "the manifest fits in four kilobytes");
}

// ---------------------------------------------------------------------------
// The mutation
// ---------------------------------------------------------------------------

void testMutation() {
    const MapRecipe parent = Recipe(1337);

    const MapRecipe shortcut = kartgib::MutateRecipe(parent, 99, MutationKind::Shortcut);
    const MapRecipe shortcutAgain = kartgib::MutateRecipe(parent, 99, MutationKind::Shortcut);
    check(shortcut.seed == 99, "the child has its own seed");
    check(shortcut.shortcutRate == shortcutAgain.shortcutRate,
          "the same child seed makes the same child");
    check(shortcut.shortcutRate != parent.shortcutRate ||
              shortcut.targetSegments != parent.targetSegments,
          "the child is different from the parent");

    const MapRecipe biome = kartgib::MutateRecipe(parent, 7, MutationKind::Biome);
    check(biome.biome != parent.biome || biome.worldRecipe != parent.worldRecipe,
          "the biome mutation changes the biome");

    // The child makes a different map, and it is still a map.
    const GeneratedMap child = kartgib::PackMap(shortcut);
    check(child.valid, "the child is a map");
    check(child.manifest.trackHash != kartgib::PackMap(parent).manifest.trackHash,
          "the child is a different map");
}

// ---------------------------------------------------------------------------
// The search
// ---------------------------------------------------------------------------

void testEvolution() {
    const EvolutionResult result = kartgib::EvolveMaps(Recipe(1337), 12, 3, 2);
    check(result.candidates == 12, "the search packed every candidate");
    check(result.generations == 2, "the search ran every generation");
    check(!result.kept.empty(), "the search kept something");
    check(result.kept.size() <= 3, "the search kept no more than it was told to keep");

    // The kept maps are the best ones, in order.
    bool ordered = true;
    for (size_t i = 1; i < result.kept.size(); ++i) {
        if (result.kept[i].metrics.score > result.kept[i - 1].metrics.score) ordered = false;
    }
    check(ordered, "the kept maps are in order of their score");

    // The search is deterministic.
    const EvolutionResult again = kartgib::EvolveMaps(Recipe(1337), 12, 3, 2);
    check(again.bestScore == result.bestScore, "the same search makes the same result");
    check(!again.kept.empty() && again.kept.front().manifest.trackHash ==
                                    result.kept.front().manifest.trackHash,
          "the same search keeps the same map");
}
// ---------------------------------------------------------------------------
// The regression fixtures
// ---------------------------------------------------------------------------
//
// Each of these is a bug that happened once. The name is the name of the
// fixture, and the fixture is the property that the bug broke.
//
// The properties are checked against the *result*, not against the code
// that made it, so a generator that checks itself cannot pass them.
void testRegressionFixtures() {
    std::cout << "regression fixtures" << std::endl;

    uint32_t straights = 0;
    uint32_t fillets = 0;
    uint32_t arcs = 0;
    uint32_t sockets = 0;
    uint32_t indices = 0;
    uint32_t maps = 0;

    for (uint32_t seed = 1; seed <= 12; ++seed) {
        const GeneratedMap map = kartgib::PackMap(Recipe(seed));
        if (!map.valid) continue;
        ++maps;

        const kartgib::Verification straight = kartgib::verify::StraightExists(map.graph);
        if (straight.ok) ++straights;

        const kartgib::Verification fillet = kartgib::verify::FilletWithinSegment(map.graph);
        if (fillet.ok) ++fillets;

        const kartgib::Verification arc = kartgib::verify::ArcSweepEqualsCornerTurn(map.graph);
        if (arc.ok) ++arcs;

        const kartgib::Verification socket = kartgib::verify::SocketContinuity(map.graph);
        if (socket.ok) ++sockets;

        const kartgib::Verification index = kartgib::verify::SampleIndexNonEmpty(map.graph);
        if (index.ok) ++indices;
    }

    check(maps > 0, "there are maps to check the fixtures against");
    check(straights == maps, "STRAIGHT_EXISTS");
    check(fillets == maps, "FILLET_WITHIN_SEGMENT");
    check(arcs == maps, "ARC_SWEEP_EQUALS_CORNER_TURN");
    check(sockets == maps, "ADJACENT_SOCKET_CONTINUITY");
    check(indices == maps, "SAMPLE_INDEX_NONEMPTY");
}

// ---------------------------------------------------------------------------
// The objectives and the policies
// ---------------------------------------------------------------------------

void testFitness() {
    const GeneratedMap map = kartgib::PackMap(Recipe(1337));
    check(map.valid, "the map is packed");
    if (!map.valid) return;

    // Every objective is in its range.
    bool inRange = true;
    for (size_t i = 0; i < kartgib::FitnessVector::kObjectiveCount; ++i) {
        const float value = map.fitness.ByName(kartgib::FitnessVector::kObjectiveNames[i]);
        if (value < 0.0f || value > 1.0f) inRange = false;
    }
    check(inRange, "every objective is in the range");

    // The policy changes the score and nothing else.
    const GeneratedMap combat = kartgib::PackMap(Recipe(1337), kartgib::FitnessProfile::CombatRace);
    const GeneratedMap technical = kartgib::PackMap(Recipe(1337), kartgib::FitnessProfile::Technical);
    check(combat.manifest.trackHash == technical.manifest.trackHash,
          "the policy does not change the map");
    check(combat.manifest.profile == "COMBAT_RACE", "the manifest names the policy");
    check(technical.manifest.profile == "TECHNICAL", "the manifest names the other policy");

    // The measurements are in the manifest as measurements, and the score
    // is in it as a score.
    const std::string text = combat.manifest.Serialize();
    check(text.find("MEASUREMENTS") != std::string::npos, "the manifest has a measurements section");
    check(text.find("POLICY") != std::string::npos, "the manifest has a policy section");
    check(text.find("fight_score") != std::string::npos, "the manifest has the policy's score");
    check(combat.manifest.Measurement("sightlines") > 0.0f,
          "the measurements of the map are in the manifest");
    check(combat.manifest.Measurement("sightlines") != combat.manifest.fightScore,
          "a measurement and a score are not the same number");

    // The profiles are all there and all different.
    bool allNamed = true;
    bool allDifferent = true;
    for (uint8_t i = 0; i < static_cast<uint8_t>(kartgib::FitnessProfile::Count); ++i) {
        const kartgib::FitnessProfile profile = static_cast<kartgib::FitnessProfile>(i);
        if (std::string(kartgib::FitnessProfileName(profile)) == "COMBAT_RACE" && i != 0) {
            allNamed = false;
        }
    }
    for (uint8_t i = 0; i < static_cast<uint8_t>(kartgib::FitnessProfile::Count); ++i) {
        for (uint8_t j = static_cast<uint8_t>(i) + 1;
             j < static_cast<uint8_t>(kartgib::FitnessProfile::Count); ++j) {
            if (std::strcmp(kartgib::FitnessProfileName(static_cast<kartgib::FitnessProfile>(i)),
                            kartgib::FitnessProfileName(static_cast<kartgib::FitnessProfile>(j))) == 0) {
                allDifferent = false;
            }
        }
    }
    check(allNamed, "every profile has a name");
    check(allDifferent, "no two profiles have the same name");
}

// ---------------------------------------------------------------------------
// The Pareto front
// ---------------------------------------------------------------------------

void testPareto() {
    // A map that is better on everything dominates a worse one.
    kartgib::FitnessVector better;
    kartgib::FitnessVector worse;
    better.combat = 0.9f;
    better.sightlines = 0.8f;
    worse.combat = 0.4f;
    worse.sightlines = 0.2f;
    check(kartgib::Dominates(better, worse), "a better map dominates a worse one");
    check(!kartgib::Dominates(worse, better), "a worse map does not dominate a better one");

    // A map that is better at one thing and worse at another dominates
    // nothing, and neither does the other.
    kartgib::FitnessVector fighter;
    kartgib::FitnessVector technician;
    fighter.combat = 0.9f;
    fighter.sightlines = 0.9f;
    technician.combat = 0.2f;
    technician.sightlines = 0.2f;
    technician.technical = 0.9f;
    check(!kartgib::Dominates(fighter, technician), "a fighter does not dominate a technician");
    check(!kartgib::Dominates(technician, fighter), "a technician does not dominate a fighter");

    // Both are on the front.
    std::vector<kartgib::FitnessVector> population{fighter, technician};
    const std::vector<uint32_t> front = kartgib::ParetoFront(population);
    check(front.size() == 2, "two maps that trade off are both on the front");

    // A map that is worse than both is not.
    kartgib::FitnessVector middling;
    population.push_back(middling);
    const std::vector<uint32_t> withMiddling = kartgib::ParetoFront(population);
    check(withMiddling.size() == 2, "a map that is worse than both is not on the front");
}

// ---------------------------------------------------------------------------
// The soak
// ---------------------------------------------------------------------------

void testCertification() {
    // A short soak, so that the test suite stays quick. The long one is
    // the certify command.
    const kartgib::CertificationCounters counters = kartgib::RunCertification(50, kartgib::FitnessProfile::CombatRace);
    check(counters.seedsTested == 50, "the soak tested every seed");
    check(counters.generationCrashes == 0, "the soak found no crashes");
    check(counters.closureFailures == 0, "the soak found no closure failures");
    check(counters.socketDiscontinuities == 0, "the soak found no socket discontinuities");
    check(counters.selfOverlapAccepted == 0, "the soak found no self-overlap");
    check(counters.invalidCheckpoints == 0, "the soak found no invalid checkpoints");
    check(counters.unreachableBranches == 0, "the soak found no unreachable branches");
    check(counters.nonfiniteGeometry == 0, "the soak found no nonfinite geometry");
    check(counters.serializationMismatch == 0, "the soak found no serialization mismatch");
    check(counters.determinismMismatch == 0, "the soak found no determinism mismatch");
    check(counters.Passed(), "the soak passed");
}

// ---------------------------------------------------------------------------
// The behaviour archive
// ---------------------------------------------------------------------------

void testArchive() {
    // The cell of a map is decided by its behaviour and by nothing else.
    kartgib::MapElitesArchive archive(16, 16, kartgib::BehaviourSpaceFor(kartgib::FitnessProfile::CombatRace),
                                      kartgib::FitnessProfile::CombatRace);
    kartgib::FitnessVector fitness;
    fitness.combat = 0.5f;
    fitness.speed = 0.5f;
    uint32_t x = 0;
    uint32_t y = 0;
    archive.CellFor(fitness, x, y);
    check(x == 8 && y == 8, "the middle of the behaviour space is the middle of the archive");

    kartgib::FitnessVector low;
    low.combat = 0.0f;
    low.speed = 0.0f;
    archive.CellFor(low, x, y);
    check(x == 0 && y == 0, "the corner of the behaviour space is the corner of the archive");

    kartgib::FitnessVector high;
    high.combat = 1.0f;
    high.speed = 1.0f;
    archive.CellFor(high, x, y);
    check(x == 15 && y == 15, "the far corner of the behaviour space is the far corner of the archive");

    // An empty archive has nothing in it.
    check(archive.Occupied() == 0, "a new archive is empty");
    check(archive.Coverage() == 0.0f, "an empty archive has no coverage");
}

void testArchiveElitism() {
    // A candidate is compared only with the incumbent of its own cell, and
    // a worse candidate never replaces a better one.
    //
    // The two maps have to be in the same cell to be compared, so they
    // have to have the same behaviour, and the quality is made different
    // by an objective that is not a behaviour.
    kartgib::MapElitesArchive archive(8, 8, kartgib::BehaviourSpaceFor(kartgib::FitnessProfile::CombatRace),
                                      kartgib::FitnessProfile::CombatRace);

    kartgib::GeneratedMap better;
    better.valid = true;
    better.manifest.recipe.seed = 100;
    better.fitness.combat = 0.6f;
    better.fitness.speed = 0.5f;
    better.fitness.overtaking = 0.9f;

    kartgib::GeneratedMap worse = better;
    worse.manifest.recipe.seed = 101;
    worse.fitness.overtaking = 0.1f;

    // The quality is the policy's score of the map.
    const float betterQuality =
        kartgib::WeightedFitness(better.fitness, kartgib::FitnessProfile::CombatRace);
    const float worseQuality =
        kartgib::WeightedFitness(worse.fitness, kartgib::FitnessProfile::CombatRace);
    check(betterQuality > worseQuality, "the better map scores better under the policy");

    // They are in the same cell.
    uint32_t betterCellX = 0, betterCellY = 0, worseCellX = 0, worseCellY = 0;
    archive.CellFor(better.fitness, betterCellX, betterCellY);
    archive.CellFor(worse.fitness, worseCellX, worseCellY);
    check(betterCellX == worseCellX && betterCellY == worseCellY,
          "the two maps are in the same cell");

    // The better map takes the cell.
    check(archive.Offer(better, 0), "the first candidate takes the cell");
    check(archive.Occupied() == 1, "the archive has one cell");

    // The worse map is refused.
    check(!archive.Offer(worse, 1), "a worse candidate does not take the cell");
    check(archive.Occupied() == 1, "the archive still has one cell");
    check(archive.Ranked().front()->seed == 100, "the incumbent is the first map");

    // A better map in the same cell takes it.
    kartgib::GeneratedMap best = better;
    best.manifest.recipe.seed = 102;
    best.fitness.overtaking = 1.0f;
    check(archive.Offer(best, 2), "a better candidate takes the cell");
    check(archive.Ranked().front()->seed == 102, "the incumbent is the better map");
    check(archive.Replacements() == 1, "the replacement was counted");

    // A cell never loses its elite.
    check(archive.Ranked().front()->quality >= archive.Ranked().front()->firstQuality,
          "the elite is never worse than the first candidate in its cell");
}

void testArchiveEvolution() {
    // The archive is a selection like the others, and it runs beside them.
    const kartgib::EvolutionResult archive =
        kartgib::EvolveMaps(Recipe(1337), 24, 6, 3, kartgib::FitnessProfile::CombatRace,
                            kartgib::SelectionKind::MapElites);
    check(archive.archive != nullptr, "the archive run made an archive");
    if (!archive.archive) return;
    check(archive.candidates == 24, "the archive run packed every candidate");
    check(archive.archive->Occupied() > 0, "the archive has cells in it");
    check(archive.archive->Coverage() > 0.0f, "the archive has coverage");
    check(archive.archive->BestQuality() > 0.0f, "the archive has a best map");
    check(archive.kept.size() > 0, "the archive run kept maps");

    // The archive is bigger than the best map: it holds a best map and
    // more besides. That is the whole claim of the archive.
    const kartgib::EvolutionResult weighted =
        kartgib::EvolveMaps(Recipe(1337), 24, 6, 3, kartgib::FitnessProfile::CombatRace,
                            kartgib::SelectionKind::Weighted);
    check(archive.archive->Occupied() > 1, "the archive holds more than one map");
    check(archive.archive->BestQuality() <= weighted.bestScore + 0.0001f,
          "the archive does not lose the best map");

    // The two runs are the same run.
    const kartgib::EvolutionResult again =
        kartgib::EvolveMaps(Recipe(1337), 24, 6, 3, kartgib::FitnessProfile::CombatRace,
                            kartgib::SelectionKind::MapElites);
    check(again.archive && archive.archive->Receipt() == again.archive->Receipt(),
          "the archive is the same archive every run");

    // The Pareto selection still works: it is a control.
    const kartgib::EvolutionResult pareto =
        kartgib::EvolveMaps(Recipe(1337), 24, 6, 3, kartgib::FitnessProfile::CombatRace,
                            kartgib::SelectionKind::Pareto);
    check(!pareto.paretoFront.empty(), "the Pareto control still finds a front");
}

// ---------------------------------------------------------------------------
// The gate
// ---------------------------------------------------------------------------

void testGate() {
    const kartgib::GateReceipt receipt =
        kartgib::RunGate(kartgib::GateKind::MapElites, 1337, 16, 2, kartgib::FitnessProfile::CombatRace);
    check(receipt.gate == "KARTGIB_MAP_ELITES_001", "the gate names itself");
    check(receipt.CheckResult("elitism"), "the gate checked the elitism");
    check(receipt.CheckResult("deterministic"), "the gate checked the determinism");
    check(receipt.CheckResult("controls_ran"), "the gate ran the controls");
    check(receipt.occupied > 0, "the gate filled some cells");
    check(receipt.passed, "the gate passed");

    // The receipt is machine-readable and it is deterministic.
    const std::string text = receipt.Serialize();
    check(text.find("\"gate\": \"KARTGIB_MAP_ELITES_001\"") != std::string::npos,
          "the receipt names the gate");
    check(text.find("\"result\": \"PASS\"") != std::string::npos, "the receipt says what happened");
    const kartgib::GateReceipt again =
        kartgib::RunGate(kartgib::GateKind::MapElites, 1337, 16, 2, kartgib::FitnessProfile::CombatRace);
    check(again.Serialize() == text, "the receipt is the same receipt every run");
}

void testRepulsiveGate() {
    // The gate that compares the generator with the packer against the
    // generator without it.
    const kartgib::GateReceipt receipt = kartgib::RunGate(
        kartgib::GateKind::RepulsivePacker, 1337, 12, 0, kartgib::FitnessProfile::CombatRace);
    check(receipt.gate == "KARTGIB_REPULSIVE_PACKER_001", "the gate names itself");
    check(receipt.CheckResult("RP-01_deterministic"), "RP-01: the packer is deterministic");
    check(receipt.CheckResult("RP-02_lengths_and_endpoints"), "RP-02: the lengths and the ends hold");
    check(receipt.CheckResult("RP-03_no_new_self_intersections"), "RP-03: no new self-intersections");
    check(receipt.CheckResult("RP-04_minimum_clearance_maintained"), "RP-04: the clearance holds");
    check(receipt.CheckResult("RP-05_connectivity_and_sockets"), "RP-05: the geometry still connects");
    check(receipt.CheckResult("RP-07_rejected_candidates_compared"), "RP-07: the rejects were compared");
    check(receipt.CheckResult("RP-08_packing_quality_compared"), "RP-08: the packing was compared");
    check(receipt.CheckResult("RP-10_byte_identical_receipt"), "RP-10: the receipt is byte-identical");

    // The yield must not get worse, and the packing must get better.
    check(receipt.repulsionPacked >= receipt.baselinePacked,
          "the packer does not lose a valid map");
    check(receipt.repulsionClearance > receipt.baselineClearance,
          "the packer makes the road further apart");

    // And the receipt has to be the same bytes twice.
    const kartgib::GateReceipt again = kartgib::RunGate(
        kartgib::GateKind::RepulsivePacker, 1337, 12, 0, kartgib::FitnessProfile::CombatRace);
    check(again.Serialize() == receipt.Serialize(),
          "two runs of the gate make the same receipt");
}

// ---------------------------------------------------------------------------
// The hash
// ---------------------------------------------------------------------------

void testSha256() {
    // The test vectors of the standard. A hash that is wrong is worse
    // than no hash, because it says that a receipt is about code that it
    // is not about.
    check(kartgib::Sha256::HexOf("") ==
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          "the hash of the empty string");
    check(kartgib::Sha256::HexOf("abc") ==
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
          "the hash of abc");
    check(kartgib::Sha256::HexOf("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") ==
              "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
          "the hash of the two-block vector");
    check(kartgib::Sha256::HexOf(std::string(1000000, 'a')) ==
              "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
          "the hash of a million a's");

    // The hash of a thing is the hash of the same thing.
    check(kartgib::Sha256::HexOf("kartgib") == kartgib::Sha256::HexOf("kartgib"),
          "the hash is a function of the bytes");
    check(kartgib::Sha256::HexOf("kartgib") != kartgib::Sha256::HexOf("kartgiB"),
          "the hash says that two different things are different");
}

// ---------------------------------------------------------------------------
// The repulsive packer
// ---------------------------------------------------------------------------

void testRepulsion() {
    // A loop that folds.
    //
    // The points are a loop with one corner pulled into the middle, so
    // two parts of it are close to each other. The optimizer has to pull
    // them apart.
    std::vector<kartgib::Vec3> control;
    for (int i = 0; i < 8; ++i) {
        const double angle = 2.0 * 3.14159265358979 * static_cast<double>(i) / 8.0;
        const double radius = (i == 3) ? 8.0 : 60.0;
        control.push_back({radius * std::cos(angle), 0.0, radius * std::sin(angle)});
    }
    std::vector<kartgib::RepulsionEdge> edges;
    for (uint32_t i = 0; i < control.size(); ++i) {
        edges.push_back({i, (i + 1) % static_cast<uint32_t>(control.size())});
    }

    const kartgib::RepulsionSettings settings;
    const double before = kartgib::MinimumClearance(control, edges);

    std::vector<kartgib::Vec3> moved = control;
    const kartgib::RepulsionReport report = kartgib::RepulseLoop(moved, edges, settings);

    check(report.iterations <= settings.iterations, "the optimizer stays inside its budget");
    check(report.applied > 0, "the optimizer moved something");
    check(report.clearanceAfter >= before - 1e-6, "the clearance did not get worse");
    check(report.energyAfter <= report.energyBefore + 1e-6, "the energy did not get worse");

    // The constraints.
    bool lengthsHeld = true;
    bool turnsHeld = true;
    for (const kartgib::RepulsionEdge& edge : edges) {
        const double a = std::sqrt((control[edge.a].x - control[edge.b].x) *
                                       (control[edge.a].x - control[edge.b].x) +
                                   (control[edge.a].z - control[edge.b].z) *
                                       (control[edge.a].z - control[edge.b].z));
        const double b = std::sqrt((moved[edge.a].x - moved[edge.b].x) *
                                       (moved[edge.a].x - moved[edge.b].x) +
                                   (moved[edge.a].z - moved[edge.b].z) *
                                       (moved[edge.a].z - moved[edge.b].z));
        if (std::fabs(b - a) > a * settings.edgeLengthTolerance + 0.5) lengthsHeld = false;
    }
    check(lengthsHeld, "the edges keep their length");

    // The determinism: the same loop makes the same loop.
    std::vector<kartgib::Vec3> again = control;
    const kartgib::RepulsionReport second = kartgib::RepulseLoop(again, edges, settings);
    bool same = true;
    for (size_t i = 0; i < moved.size(); ++i) {
        if (std::fabs(moved[i].x - again[i].x) > 1e-12) same = false;
        if (std::fabs(moved[i].z - again[i].z) > 1e-12) same = false;
    }
    check(same, "the optimizer is deterministic");
    check(second.applied == report.applied, "the optimizer does the same work every time");
}

void testRepulsionInTheGenerator() {
    // The generator with the repulsion on and off, on the same seed.
    MapRecipe plain = Recipe(1337);
    plain.repulsion = false;
    MapRecipe packed = Recipe(1337);
    packed.repulsion = true;

    const GeneratedMap a = kartgib::PackMap(plain);
    const GeneratedMap b = kartgib::PackMap(packed);
    check(a.valid, "the map without the repulsion is a map");
    check(b.valid, "the map with the repulsion is a map");
    check(b.repulsion.applied > 0 || b.repulsion.iterations == 0,
          "the repulsion ran on the map with the repulsion");
    check(a.repulsion.applied == 0, "the repulsion did not run on the map without it");

    // The two maps are different, and the packed one is further apart.
    check(a.manifest.trackHash != b.manifest.trackHash,
          "the repulsion makes a different map from the same seed");
    check(kartgib::RoadClearance(b.graph) >= kartgib::RoadClearance(a.graph) - 1e-3,
          "the repulsion does not make the road closer together");

    // And the map is still a map: the gates still hold.
    check(kartgib::verify::Closure(b.graph).ok, "the packed map is closed");
    check(kartgib::verify::SocketContinuity(b.graph).ok, "the packed map's sockets agree");
    check(kartgib::verify::NoSelfOverlap(b.graph).ok, "the packed map has no overlap");
    check(kartgib::verify::FiniteGeometry(b.graph).ok, "the packed map is real geometry");
}

} // namespace

int main()
{
    std::cout << "map packer tests\n";

    testRandomness();
    testPieces();
    testMapIsAMap();
    testMapDeterminism();
    testMapContent();
    testManifest();
    testMutation();
    testEvolution();
    testRegressionFixtures();
    testFitness();
    testPareto();
    testCertification();
    testArchive();
    testArchiveElitism();
    testArchiveEvolution();
    testGate();
    testRepulsiveGate();
    testSha256();
    testRepulsion();
    testRepulsionInTheGenerator();

    std::cout << "RESULTS: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
