#pragma once

// The verifiers, and the soak.
//
// ---------------------------------------------------------------------------
// Why verifiers are separate
// ---------------------------------------------------------------------------
//
// The packer checks its own work. That is necessary, and it is not
// enough: a generator that checks itself with the same code that made
// the thing will agree with itself while being wrong.
//
// So the checks here are written against the *result* and not against the
// code that produced it. They walk the map the way a player would: from
// the start, along the road, and back to the start. They look for the
// things that were actually wrong once, and they are the fixtures that
// stop those things from being wrong again:
//
//   STRAIGHT_EXISTS             a circuit with no straight in it is a
//                               smooth curve, and a smooth curve has no
//                               sightlines
//   FILLET_WITHIN_SEGMENT       a corner whose fillet is longer than the
//                               straight it sits on doubles the road back
//                               over itself
//   ARC_SWEEP_EQUALS_CORNER_TURN a corner that turns one way and then the
//                               other is a chicane where a hairpin was
//                               meant
//   ADJACENT_SOCKET_CONTINUITY  two pieces that meet have to agree about
//                               where they meet and which way the road
//                               goes there
//   SAMPLE_INDEX_NONEMPTY       a spatial index that is empty makes every
//                               measurement zero, and a zero measurement
//                               looks like a real number
//
// ---------------------------------------------------------------------------
// The soak
// ---------------------------------------------------------------------------
//
// The soak packs a great many seeds and checks every one of them against
// every verifier. It is the difference between "procedural generation
// works" and a number.

#include "Fitness.hpp"
#include "MapGenerator.hpp"
#include "MapRecipe.hpp"
#include "TrackGraph.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace kartgib {

// The result of one verification.
struct Verification {
    bool ok = true;
    std::string what;    // what failed, when something failed
};

// The verifiers.
//
// Each one looks at the map and answers a question about it. None of
// them looks at the code that made it.
namespace verify {

// The main line comes back to the start.
Verification Closure(const TrackGraph& graph);

// Two pieces that meet agree about the join.
Verification SocketContinuity(const TrackGraph& graph);

// The lap has a straight in it.
Verification StraightExists(const TrackGraph& graph);

// The corners do not double the road back on itself.
Verification FilletWithinSegment(const TrackGraph& graph);

// A corner turns one way, and turns through no more than it should.
Verification ArcSweepEqualsCornerTurn(const TrackGraph& graph);

// The spatial index finds the samples.
Verification SampleIndexNonEmpty(const TrackGraph& graph);

// Every point of the map is a real point.
Verification FiniteGeometry(const TrackGraph& graph);

// The checkpoints are on the road.
Verification ValidCheckpoints(const TrackGraph& graph);

// Every piece of the map can be reached from the start.
Verification ReachableBranches(const TrackGraph& graph);

// Nothing of the map is in two places at once.
Verification NoSelfOverlap(const TrackGraph& graph);

// The manifest says what the map is.
Verification SerializationRoundTrip(const GeneratedMap& map);

// The same seed makes the same map.
Verification Determinism(const MapRecipe& recipe, FitnessProfile profile);

} // namespace verify

// The counters of a soak.
struct CertificationCounters {
    uint32_t seedsTested = 0;
    uint32_t generationCrashes = 0;
    uint32_t closureFailures = 0;
    uint32_t socketDiscontinuities = 0;
    uint32_t selfOverlapAccepted = 0;
    uint32_t invalidCheckpoints = 0;
    uint32_t unreachableBranches = 0;
    uint32_t nonfiniteGeometry = 0;
    uint32_t serializationMismatch = 0;
    uint32_t determinismMismatch = 0;

    // A map that was thrown away. This is not a failure: the packer
    // rejects a bad shape and tries another one.
    uint32_t rejected = 0;
    uint32_t notPacked = 0;

    // How many maps were packed and kept.
    uint32_t packed = 0;

    // The report, in the form the certification is read in.
    std::string Report(const std::string& title) const;

    // Whether every counter that must be zero is zero.
    bool Passed() const;
};

// Pack many seeds and check every one of them.
//
// The soak is deterministic: the seeds are 1, 2, 3 and so on, and the
// checks are the ones above.
CertificationCounters RunCertification(uint32_t seedCount, FitnessProfile profile);

// The same soak, with the repulsive packer on or off.
CertificationCounters RunCertificationWithRepulsion(uint32_t seedCount, FitnessProfile profile,
                                                     bool repulsion);

// ---------------------------------------------------------------------------
// The gates
// ---------------------------------------------------------------------------
//
// A gate is a named certification with a receipt. The receipt is machine
// readable and it is deterministic: it has no timestamp and no wall
// clock, so two runs of the same gate produce the same bytes and an
// agent can diff them.
//
// The gates are run in an order, and each one says what it checked:
//
//   KARTGIB_MAP_ELITES_001   the behaviour archive: its cells, its
//                            elitism, its determinism, and the archive
//                            against the two controls that were already
//                            there
//
// The receipt of a gate is the evidence. A gate that passes without a
// receipt has not run.

enum class GateKind : uint8_t {
    MapElites = 0,
    RepulsivePacker = 1,
    RacingLine = 2,
    Count
};

const char* GateName(GateKind gate);
bool ParseGateName(const std::string& text, GateKind& out);

// The result of a gate.
//
// ---------------------------------------------------------------------------
// The racing line
// ---------------------------------------------------------------------------
//
// The gate runs the four stages of the line, and the experiment that
// says whether the line is worth having.
//
// The two configurations are the same maps, the same bots and the same
// seed. The only difference is the line the bots drive and the fitness
// that scores the map:
//
//   A   the bots drive the centre of the road and the map is scored by
//       the heuristics
//   B   the bots drive the solved line and the map is scored by what the
//       bots measured
//
// The question is not whether the bots are faster. The question is
// whether the extra geometric freedom produces maps that race better and
// differ from one another more.
struct RacingComparison {
    // The bots on the centre of the road, scored by the heuristics.
    double medianLapTimeA = 0.0;
    double meanLapTimeA = 0.0;
    double completionRateA = 0.0;
    uint32_t overtakesA = 0;
    uint32_t collisionsA = 0;
    double combatExposureA = 0.0;
    float archiveCoverageA = 0.0f;
    float archiveQualityA = 0.0f;

    // The bots on the solved line, scored by the measurements.
    double medianLapTimeB = 0.0;
    double meanLapTimeB = 0.0;
    double completionRateB = 0.0;
    uint32_t overtakesB = 0;
    uint32_t collisionsB = 0;
    double combatExposureB = 0.0;
    float archiveCoverageB = 0.0f;
    float archiveQualityB = 0.0f;

    // The cost, which is two costs.
    double offlineMillisPerMap = 0.0;  // the cost of making the map
    double gameplayMillisPerRace = 0.0; // the cost of racing it
};

// The gate that runs the racing line.
GateReceipt RunRacingLineGate(GateReceipt receipt, uint64_t rootSeed, uint32_t maps,
                              FitnessProfile profile);

// The hash of the sources of the module.
//
// The names are the files of the module, and the hash is the SHA-256 of
// the bytes. A file that is not there is not hashed and not listed, so
// that the receipt says what it actually read.
std::vector<std::pair<std::string, std::string>> HashSources(const std::string& directory);

// The result of a gate.
//
// The receipt is machine-readable and it is deterministic: it has no
// timestamp and no wall clock, so two runs of the same gate produce the
// same bytes and an agent can diff them.
struct GateReceipt {
    std::string gate;               // the name of the gate
    uint32_t version = 1;           // the version of the gate
    std::string profile;            // the policy the gate ran under
    uint64_t rootSeed = 0;          // the seed the run started from
    uint32_t candidates = 0;        // how many maps were packed
    uint32_t generations = 0;

    // The archive.
    float coverage = 0.0f;
    float meanQuality = 0.0f;
    float bestQuality = 0.0f;
    float diversity = 0.0f;
    float improvement = 0.0f;
    uint32_t occupied = 0;
    uint32_t cells = 0;
    uint32_t replacements = 0;

    // The controls: the two selections that were already there.
    float weightedBest = 0.0f;
    float paretoBest = 0.0f;
    uint32_t paretoFront = 0;

    // The comparison.
    //
    // A gate that changes the generator says what the generator did
    // before and what it did after, on the same seeds and the same
    // budget, and it says what the change cost.
    uint32_t baselinePacked = 0;
    uint32_t baselineAttempted = 0;
    uint32_t repulsionPacked = 0;
    uint32_t repulsionAttempted = 0;
    float baselineClearance = 0.0f;
    float repulsionClearance = 0.0f;
    float baselineCost = 0.0f;        // the energy evaluations per candidate
    float repulsionCost = 0.0f;
    double baselineMillis = 0.0;      // the wall clock, which is not certified
    double repulsionMillis = 0.0;
    uint32_t rejectedMoves = 0;
    uint32_t appliedMoves = 0;
    double meanDisplacement = 0.0;
    double maxDisplacement = 0.0;
    uint32_t soakSeeds = 0;           // the seeds the geometry soak covered
    uint32_t soakFailures = 0;        // the failures the soak found

    // The hash of every source of the module, so that the receipt says
    // which code produced it.
    std::vector<std::pair<std::string, std::string>> sourceHashes;

    // The racing line comparison, when the gate is the racing line.
    RacingComparison racing;

    // The checks.
    //
    // The checks are named and they are all of them, so that a reader can
    // see which requirement was looked at and what it said.
    std::vector<std::pair<std::string, bool>> checks;

    bool passed = false;

    // The receipt, as text.
    std::string Serialize() const;

    // The check, by name.
    void Check(const std::string& name, bool ok);
    bool CheckResult(const std::string& name) const;
};

// Run a gate.
GateReceipt RunGate(GateKind gate, uint64_t rootSeed, uint32_t candidates, uint32_t generations,
                    FitnessProfile profile, const std::string& sourceDirectory = std::string());

// The gate that compares the generator with the repulsive packer against
// the generator without it, on the same seeds and the same budget.
GateReceipt RunRepulsivePackerGate(GateReceipt receipt, uint64_t rootSeed, uint32_t seeds,
                                    FitnessProfile profile);

// The gate that runs the racing line and the experiment that says whether
// the line is worth having.
GateReceipt RunRacingLineGate(GateReceipt receipt, uint64_t rootSeed, uint32_t maps,
                              FitnessProfile profile);

// The hash of the sources of the module.
//
// The names are the files of the module, and the hash is the SHA-256 of
// the bytes. A file that is not there is not hashed and not listed, so
// that the receipt says what it actually read.
std::vector<std::pair<std::string, std::string>> HashSources(const std::string& directory);

} // namespace kartgib
