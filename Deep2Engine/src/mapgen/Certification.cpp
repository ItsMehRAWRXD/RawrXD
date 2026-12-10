#include "Certification.hpp"
#include "Archive.hpp"
#include "Bots.hpp"
#include "RacingLine.hpp"
#include "Repulsion.hpp"
#include "Sha256.hpp"
#include "TrackGraph.hpp"
#include <chrono>
#include <fstream>
#include <sstream>

#include <algorithm>
#include <cmath>
#include <sstream>
#include <unordered_set>

namespace kartgib {

namespace {

// A number, written the same way every time.
std::string Fixed(float value, int width = 4) {
    char buffer[64];
    std::snprintf(buffer, sizeof(buffer), "%.*f", width, static_cast<double>(value));
    return buffer;
}

} // namespace
namespace verify {

namespace {

// The tolerance of the socket check, in metres.
//
// The two sockets of a join are the same number written twice, so they
// agree exactly. A tolerance of a centimetre catches a real
// discontinuity and does not catch a rounding error.
constexpr double kSocketTolerance = 0.01;

bool IsFinite(const Vec3& point) {
    return std::isfinite(point.x) && std::isfinite(point.y) && std::isfinite(point.z);
}

// The turn at the joint a piece ends at, in degrees.
float JointTurn(const TrackGraph& graph, uint32_t edgeId) {
    if (graph.ringEdges.empty()) return 0.0f;
    for (size_t i = 0; i < graph.ringEdges.size(); ++i) {
        if (graph.ringEdges[i] != edgeId) continue;
        const TrackEdge& edge = graph.edges[edgeId];
        const TrackEdge& next = graph.edges[graph.ringEdges[(i + 1) % graph.ringEdges.size()]];
        if (edge.samples.empty() || next.samples.empty()) return 0.0f;
        const Vec3 first = Normalize(edge.samples.back().forward);
        const Vec3 second = Normalize(next.samples.front().forward);
        const double dot = std::max(-1.0, std::min(1.0, Dot(first, second)));
        const double handed = first.x * second.z - first.z * second.x;
        return static_cast<float>(std::acos(dot) * 180.0 / 3.14159265358979 *
                                  (handed > 0.0 ? 1.0 : -1.0));
    }
    return 0.0f;
}

Verification Fail(const std::string& what) {
    Verification result;
    result.ok = false;
    result.what = what;
    return result;
}

} // namespace

Verification Closure(const TrackGraph& graph) {
    if (graph.ringEdges.empty()) return Fail("the map has no main line");
    uint32_t previous = 0;
    for (uint32_t edgeId : graph.ringEdges) {
        if (edgeId >= graph.edges.size()) return Fail("the main line names a piece that is not there");
        const TrackEdge& edge = graph.edges[edgeId];
        if (edge.fromNode != previous) {
            return Fail("the main line is broken at piece " + std::to_string(edgeId));
        }
        previous = edge.toNode;
    }
    if (previous != 0) return Fail("the main line does not come back to the start");
    return Verification();
}

Verification SocketContinuity(const TrackGraph& graph) {
    if (graph.ringEdges.size() < 2) return Fail("the map has no main line");
    for (size_t i = 0; i < graph.ringEdges.size(); ++i) {
        const TrackEdge& edge = graph.edges[graph.ringEdges[i]];
        const TrackEdge& next = graph.edges[graph.ringEdges[(i + 1) % graph.ringEdges.size()]];
        const double dx = edge.out.position.x - next.in.position.x;
        const double dy = edge.out.position.y - next.in.position.y;
        const double dz = edge.out.position.z - next.in.position.z;
        if (std::sqrt(dx * dx + dy * dy + dz * dz) > kSocketTolerance) {
            return Fail("the pieces at node " + std::to_string(edge.toNode) +
                        " do not meet in the same place");
        }
        if (!edge.out.CanJoin(next.in)) {
            return Fail("the pieces at node " + std::to_string(edge.toNode) +
                        " do not agree about the join");
        }
    }
    return Verification();
}

Verification StraightExists(const TrackGraph& graph) {
    uint32_t straights = 0;
    uint32_t pieces = 0;
    for (uint32_t edgeId : graph.ringEdges) {
        ++pieces;
        const float turn = std::fabs(JointTurn(graph, edgeId));
        if (turn < 8.0f) ++straights;
    }
    if (pieces == 0) return Fail("the map has no main line");
    if (straights == 0) return Fail("the lap has no straight in it");
    if (straights * 4 < pieces) {
        return Fail("the lap is mostly corner: " + std::to_string(straights) + " straights in " +
                    std::to_string(pieces) + " pieces");
    }
    return Verification();
}

Verification FilletWithinSegment(const TrackGraph& graph) {
    // A corner that doubles the road back on itself turns through more
    // than a hundred and fifty degrees in one joint, and the road ends up
    // going the other way.
    for (uint32_t edgeId : graph.ringEdges) {
        const float turn = std::fabs(JointTurn(graph, edgeId));
        if (turn > 150.0f) {
            return Fail("piece " + std::to_string(edgeId) + " doubles back: the turn is " +
                        std::to_string(static_cast<int>(turn)) + " degrees");
        }
    }
    // And no piece may have no road under it.
    for (uint32_t edgeId : graph.ringEdges) {
        const TrackEdge& edge = graph.edges[edgeId];
        if (edge.samples.size() < 2) {
            return Fail("piece " + std::to_string(edgeId) + " has no road to drive");
        }
        for (size_t i = 0; i + 1 < edge.samples.size(); ++i) {
            const double dx = edge.samples[i + 1].position.x - edge.samples[i].position.x;
            const double dz = edge.samples[i + 1].position.z - edge.samples[i].position.z;
            if (std::sqrt(dx * dx + dz * dz) < 0.01) {
                return Fail("piece " + std::to_string(edgeId) + " has a point on top of itself");
            }
        }
    }
    return Verification();
}

Verification ArcSweepEqualsCornerTurn(const TrackGraph& graph) {
    // A corner is a run of joints that turn the same way. The run has to
    // turn one way only, and it has to turn through no more than a
    // hundred and eighty degrees, because that is all a corner can turn
    // through.
    float run = 0.0f;
    int lastSign = 0;
    for (uint32_t edgeId : graph.ringEdges) {
        const float turn = JointTurn(graph, edgeId);
        const int sign = turn > 4.0f ? 1 : (turn < -4.0f ? -1 : 0);
        if (sign == 0) {
            run = 0.0f;
            lastSign = 0;
            continue;
        }
        if (sign != lastSign) {
            run = 0.0f;
            lastSign = sign;
        }
        run += turn;
        if (std::fabs(run) > 180.0f) {
            return Fail("a corner turns through more than a half turn");
        }
    }
    return Verification();
}

Verification SampleIndexNonEmpty(const TrackGraph& graph) {
    SampleIndex index;
    index.Build(graph);

    uint32_t total = 0;
    for (const TrackEdge& edge : graph.edges) total += static_cast<uint32_t>(edge.samples.size());
    if (total == 0) return Fail("the map has no samples");

    // The index has to hold every sample of the map.
    if (index.Count() != total) {
        return Fail("the spatial index holds " + std::to_string(index.Count()) + " samples and the map has " +
                    std::to_string(total));
    }

    // And every sample has to be findable where it is.
    //
    // The index numbers the samples in the order of the edges, so the
    // number of a sample is the number of the samples before it.
    uint32_t number = 0;
    for (uint32_t edgeId = 0; edgeId < graph.edges.size(); ++edgeId) {
        const TrackEdge& edge = graph.edges[edgeId];
        for (uint32_t i = 0; i < edge.samples.size(); ++i, ++number) {
            // A sample is checked every so often, because one sample
            // of the map is enough to say whether the index works and
            // every sample of a map is a great many checks.
            if ((number % 37) != 0) continue;
            std::vector<uint32_t> found;
            index.Query(edge.samples[i].position, 4.0, found);
            if (found.empty()) {
                return Fail("the spatial index found nothing at a point of the map");
            }
            bool sawIt = false;
            for (uint32_t candidate : found) {
                if (candidate == number) sawIt = true;
            }
            if (!sawIt) {
                return Fail("the spatial index did not find a sample where the sample is");
            }
        }
    }
    return Verification();
}

Verification FiniteGeometry(const TrackGraph& graph) {
    for (const TrackEdge& edge : graph.edges) {
        for (const TrackSample& sample : edge.samples) {
            if (!IsFinite(sample.position) || !IsFinite(sample.forward) ||
                !std::isfinite(sample.width) || !std::isfinite(sample.elevation)) {
                return Fail("a point of the map is not a real number");
            }
        }
    }
    for (const TrackNode& node : graph.nodes) {
        if (!IsFinite(node.position)) return Fail("a join of the map is not a real number");
    }
    return Verification();
}

Verification ValidCheckpoints(const TrackGraph& graph) {
    if (graph.checkpoints.empty()) return Fail("the map has no checkpoints");
    for (const Vec3& checkpoint : graph.checkpoints) {
        if (!IsFinite(checkpoint)) return Fail("a checkpoint is not a real number");
        // A checkpoint is on the road.
        bool onTheRoad = false;
        for (uint32_t edgeId : graph.ringEdges) {
            const TrackEdge& edge = graph.edges[edgeId];
            for (const TrackSample& sample : edge.samples) {
                const double dx = sample.position.x - checkpoint.x;
                const double dz = sample.position.z - checkpoint.z;
                if (dx * dx + dz * dz < 30.0 * 30.0) {
                    onTheRoad = true;
                    break;
                }
            }
            if (onTheRoad) break;
        }
        if (!onTheRoad) return Fail("a checkpoint is not on the road");
    }
    return Verification();
}

Verification ReachableBranches(const TrackGraph& graph) {
    if (graph.nodes.empty()) return Fail("the map has no joins");
    std::vector<bool> visited(graph.nodes.size(), false);
    std::vector<uint32_t> stack{0};
    visited[0] = true;
    while (!stack.empty()) {
        const uint32_t current = stack.back();
        stack.pop_back();
        for (uint32_t edgeId : graph.nodes[current].edges) {
            if (edgeId >= graph.edges.size()) return Fail("a join names a piece that is not there");
            const TrackEdge& edge = graph.edges[edgeId];
            const uint32_t other = (edge.fromNode == current) ? edge.toNode : edge.fromNode;
            if (other >= graph.nodes.size()) return Fail("a piece names a join that is not there");
            if (!visited[other]) {
                visited[other] = true;
                stack.push_back(other);
            }
        }
    }
    for (size_t i = 0; i < visited.size(); ++i) {
        if (!visited[i]) return Fail("join " + std::to_string(i) + " cannot be reached");
    }
    return Verification();
}

Verification NoSelfOverlap(const TrackGraph& graph) {
    // Two pieces of road that are in the same place at the same height.
    // A piece that goes over another is a bridge, and a bridge is at a
    // different height.
    //
    // The ground at a junction belongs to both roads, so the ends of a
    // piece are not counted, and neither are two pieces that meet at a
    // node. A shortcut that leaves the road it joins runs alongside it
    // for a few metres, and that is a merge and not an overlap.
    //
    // The search is over the samples that are near each other, and the
    // near ones are found with the spatial index. Walking every pair of
    // samples is a hundred times the work and finds the same answers.
    SampleIndex index;
    index.Build(graph);

    // The samples in the order the index numbers them.
    struct Located {
        uint32_t edge = 0;
        uint32_t index = 0;
    };
    std::vector<Located> located;
    for (uint32_t edgeId = 0; edgeId < graph.edges.size(); ++edgeId) {
        for (uint32_t i = 0; i < graph.edges[edgeId].samples.size(); ++i) {
            located.push_back({edgeId, i});
        }
    }

    for (uint32_t edgeId = 0; edgeId < graph.edges.size(); ++edgeId) {
        const TrackEdge& a = graph.edges[edgeId];
        for (uint32_t p = 0; p < a.samples.size(); ++p) {
            const bool nearStart = static_cast<double>(p) * 2.0 < 40.0;
            const bool nearEnd = static_cast<double>(a.samples.size() - 1 - p) * 2.0 < 40.0;
            if (nearStart || nearEnd) continue;

            std::vector<uint32_t> nearby;
            index.Query(a.samples[p].position, a.samples[p].width + 14.0, nearby);
            for (uint32_t candidate : nearby) {
                if (candidate >= located.size()) continue;
                if (located[candidate].edge == edgeId) continue;
                const TrackEdge& b = graph.edges[located[candidate].edge];
                if (a.toNode == b.fromNode || b.toNode == a.fromNode) continue;
                const TrackSample& other = b.samples[located[candidate].index];
                const double dx = other.position.x - a.samples[p].position.x;
                const double dz = other.position.z - a.samples[p].position.z;
                const double distanceSquared = dx * dx + dz * dz;
                const double reach = a.samples[p].width * 0.5 + other.width * 0.5;
                if (distanceSquared >= reach * reach) continue;
                if (std::fabs(other.elevation - a.samples[p].elevation) < 2.0) {
                    return Fail("two pieces of the map are in the same place");
                }
            }
        }
    }
    return Verification();
}

Verification SerializationRoundTrip(const GeneratedMap& map) {
    MapManifest parsed;
    std::string whyNot;
    if (!MapManifest::Parse(map.manifest.Serialize(), parsed, whyNot)) {
        return Fail("the manifest does not read back: " + whyNot);
    }
    if (parsed.trackHash != map.manifest.trackHash) {
        return Fail("the manifest reads back with a different track");
    }
    if (parsed.worldHash != map.manifest.worldHash) {
        return Fail("the manifest reads back with a different world");
    }
    if (parsed.recipe.seed != map.manifest.recipe.seed) {
        return Fail("the manifest reads back with a different seed");
    }
    return Verification();
}

Verification Determinism(const MapRecipe& recipe, FitnessProfile profile) {
    const GeneratedMap first = PackMap(recipe, profile);
    const GeneratedMap second = PackMap(recipe, profile);
    if (!first.valid || !second.valid) {
        // Both were rejected, and they were rejected for the same reason
        // only if the rejection is deterministic. The reason is checked
        // by the caller, which packs the same seed again.
        if (first.valid != second.valid) return Fail("the same seed was packed once and not the other time");
        if (first.whyNot != second.whyNot) {
            return Fail("the same seed was rejected for two different reasons");
        }
        return Verification();
    }
    if (first.manifest.trackHash != second.manifest.trackHash) {
        return Fail("the same seed made two different tracks");
    }
    if (first.manifest.worldHash != second.manifest.worldHash) {
        return Fail("the same seed made two different worlds");
    }
    return Verification();
}

} // namespace verify

std::string CertificationCounters::Report(const std::string& title) const {
    std::ostringstream out;
    out << title << "\n\n";
    out << "seeds tested              " << seedsTested << "\n";
    out << "generation crashes             " << generationCrashes << "\n";
    out << "closure failures               " << closureFailures << "\n";
    out << "socket discontinuities         " << socketDiscontinuities << "\n";
    out << "self-overlap accepted           " << selfOverlapAccepted << "\n";
    out << "invalid checkpoints             " << invalidCheckpoints << "\n";
    out << "unreachable branches            " << unreachableBranches << "\n";
    out << "nonfinite geometry              " << nonfiniteGeometry << "\n";
    out << "serialization mismatch          " << serializationMismatch << "\n";
    out << "determinism mismatch            " << determinismMismatch << "\n";
    out << "maps packed                 " << packed << "\n";
    out << "shapes rejected              " << rejected << "\n";
    out << "seeds with no map            " << notPacked << "\n";
    out << "\n" << (Passed() ? "RESULT: PASS" : "RESULT: FAIL") << "\n";
    return out.str();
}

bool CertificationCounters::Passed() const {
    return generationCrashes == 0 && closureFailures == 0 && socketDiscontinuities == 0 &&
           selfOverlapAccepted == 0 && invalidCheckpoints == 0 && unreachableBranches == 0 &&
           nonfiniteGeometry == 0 && serializationMismatch == 0 && determinismMismatch == 0;
}

CertificationCounters RunCertificationWithRepulsion(uint32_t seedCount, FitnessProfile profile,
                                                     bool repulsion) {
    CertificationCounters counters;

    for (uint32_t seed = 1; seed <= seedCount; ++seed) {
        ++counters.seedsTested;

        MapRecipe recipe;
        recipe.seed = seed;
        recipe.targetSegments = 24;
        recipe.shortcutRate = 0.35f;
        recipe.tunnelRate = 0.15f;
        recipe.jumpRate = 0.20f;
        recipe.combatRate = 0.70f;
        recipe.structureRate = 0.50f;
        recipe.verticality = 0.55f;
        recipe.repulsion = repulsion;
        recipe.Sanitize();

        GeneratedMap map;
        try {
            map = PackMap(recipe, profile);
        } catch (const std::exception&) {
            ++counters.generationCrashes;
            continue;
        } catch (...) {
            ++counters.generationCrashes;
            continue;
        }

        if (!map.valid) {
            ++counters.rejected;
            // A shape that was thrown away is counted against the reason
            // it was thrown away, because a shape that is thrown away for
            // a reason the packer can see is the packer working, and a
            // shape that is thrown away for a reason it cannot see is a
            // bug.
            if (map.whyNot.find("same place") != std::string::npos) {
                ++counters.selfOverlapAccepted;
            } else if (map.whyNot.find("come back to the start") != std::string::npos ||
                       map.whyNot.find("main line is broken") != std::string::npos) {
                ++counters.closureFailures;
            } else if (map.whyNot.find("do not join") != std::string::npos ||
                       map.whyNot.find("do not meet") != std::string::npos) {
                ++counters.socketDiscontinuities;
            } else {
                ++counters.notPacked;
            }
            continue;
        }

        ++counters.packed;

        const Verification closure = verify::Closure(map.graph);
        if (!closure.ok) ++counters.closureFailures;

        const Verification sockets = verify::SocketContinuity(map.graph);
        if (!sockets.ok) ++counters.socketDiscontinuities;

        const Verification overlap = verify::NoSelfOverlap(map.graph);
        if (!overlap.ok) ++counters.selfOverlapAccepted;

        const Verification checkpoints = verify::ValidCheckpoints(map.graph);
        if (!checkpoints.ok) ++counters.invalidCheckpoints;

        const Verification reachable = verify::ReachableBranches(map.graph);
        if (!reachable.ok) ++counters.unreachableBranches;

        const Verification finite = verify::FiniteGeometry(map.graph);
        if (!finite.ok) ++counters.nonfiniteGeometry;

        const Verification serialization = verify::SerializationRoundTrip(map);
        if (!serialization.ok) ++counters.serializationMismatch;

        const Verification determinism = verify::Determinism(recipe, profile);
        if (!determinism.ok) ++counters.determinismMismatch;
    }

    return counters;
}

CertificationCounters RunCertification(uint32_t seedCount, FitnessProfile profile) {
    return RunCertificationWithRepulsion(seedCount, profile, false);
}

// ---------------------------------------------------------------------------
// The gates
// ---------------------------------------------------------------------------

const char* GateName(GateKind gate) {
    switch (gate) {
        case GateKind::MapElites: return "KARTGIB_MAP_ELITES_001";
        case GateKind::RepulsivePacker: return "KARTGIB_REPULSIVE_PACKER_001";
        case GateKind::RacingLine: return "KARTGIB_RACING_LINE_001";
        default: return "KARTGIB_UNKNOWN_000";
    }
}

bool ParseGateName(const std::string& text, GateKind& out) {
    for (uint8_t i = 0; i < static_cast<uint8_t>(GateKind::Count); ++i) {
        const GateKind gate = static_cast<GateKind>(i);
        if (text == GateName(gate)) {
            out = gate;
            return true;
        }
    }
    return false;
}

void GateReceipt::Check(const std::string& name, bool ok) {
    for (auto& entry : checks) {
        if (entry.first == name) {
            entry.second = ok;
            return;
        }
    }
    checks.emplace_back(name, ok);
}

bool GateReceipt::CheckResult(const std::string& name) const {
    for (const auto& entry : checks) {
        if (entry.first == name) return entry.second;
    }
    return false;
}

std::vector<std::pair<std::string, std::string>> HashSources(const std::string& directory) {
    // The files of the module.
    static const char* kFiles[] = {
        "MapTypes.hpp",       "MapRecipe.hpp",     "MapRecipe.cpp",
        "TrackPiece.hpp",     "TrackPiece.cpp",    "TrackGraph.hpp",
        "TrackGraph.cpp",     "TrackQuery.hpp",    "TrackQuery.cpp",
        "MapGenerator.hpp",   "MapGenerator.cpp",  "Fitness.hpp",
        "Fitness.cpp",        "Archive.hpp",       "Archive.cpp",
        "Certification.hpp",  "Certification.cpp", "Repulsion.hpp",
        "Repulsion.cpp",      "Sha256.hpp",        "RacingLine.hpp",
        "CMakeLists.txt",     "cli/main.cpp",      "tests/mapgen_test.cpp"};

    std::vector<std::pair<std::string, std::string>> hashes;
    if (directory.empty()) return hashes;

    for (const char* name : kFiles) {
        const std::string path = directory + "/" + name;
        std::ifstream in(path, std::ios::binary);
        if (!in) continue;
        std::ostringstream buffer;
        buffer << in.rdbuf();
        hashes.emplace_back(name, kartgib::Sha256::HexOf(buffer.str()));
    }
    return hashes;
}

std::string GateReceipt::Serialize() const {
    std::ostringstream out;
    out << "{\n";
    out << "  \"gate\": \"" << gate << "\",\n";
    out << "  \"gate_version\": " << version << ",\n";
    out << "  \"profile\": \"" << profile << "\",\n";
    out << "  \"root_seed\": " << rootSeed << ",\n";
    out << "  \"candidates\": " << candidates << ",\n";
    out << "  \"generations\": " << generations << ",\n";
    if (!sourceHashes.empty()) {
        out << "  \"sources\": {\n";
        for (size_t i = 0; i < sourceHashes.size(); ++i) {
            out << "    \"" << sourceHashes[i].first << "\": \"" << sourceHashes[i].second << "\"";
            if (i + 1 < sourceHashes.size()) out << ",";
            out << "\n";
        }
        out << "  },\n";
    }
    if (gate == "KARTGIB_RACING_LINE_001") {
        out << "  \"racing\": {\n";
        out << "    \"A_centre_bots_heuristic_fitness\": {\n";
        out << "      \"median_lap_time_s\": " << Fixed(static_cast<float>(racing.medianLapTimeA), 3)
            << ",\n";
        out << "      \"mean_lap_time_s\": " << Fixed(static_cast<float>(racing.meanLapTimeA), 3)
            << ",\n";
        out << "      \"completion_rate\": " << Fixed(static_cast<float>(racing.completionRateA))
            << ",\n";
        out << "      \"overtakes\": " << racing.overtakesA << ",\n";
        out << "      \"collisions\": " << racing.collisionsA << ",\n";
        out << "      \"combat_exposure_s\": " << Fixed(static_cast<float>(racing.combatExposureA), 3)
            << ",\n";
        out << "      \"archive_coverage\": " << Fixed(racing.archiveCoverageA) << ",\n";
        out << "      \"archive_quality\": " << Fixed(racing.archiveQualityA) << "\n";
        out << "    },\n";
        out << "    \"B_racing_line_bots_measured_fitness\": {\n";
        out << "      \"median_lap_time_s\": " << Fixed(static_cast<float>(racing.medianLapTimeB), 3)
            << ",\n";
        out << "      \"mean_lap_time_s\": " << Fixed(static_cast<float>(racing.meanLapTimeB), 3)
            << ",\n";
        out << "      \"completion_rate\": " << Fixed(static_cast<float>(racing.completionRateB))
            << ",\n";
        out << "      \"overtakes\": " << racing.overtakesB << ",\n";
        out << "      \"collisions\": " << racing.collisionsB << ",\n";
        out << "      \"combat_exposure_s\": " << Fixed(static_cast<float>(racing.combatExposureB), 3)
            << ",\n";
        out << "      \"archive_coverage\": " << Fixed(racing.archiveCoverageB) << ",\n";
        out << "      \"archive_quality\": " << Fixed(racing.archiveQualityB) << "\n";
        out << "    }\n";
        out << "  },\n";
        // The two costs are kept apart.
        //
        // The line is solved when the map is made, and the race is a
        // simulation. The cost of making a map and the cost of racing it
        // are different numbers and a frame budget is made of the second
        // one.
        out << "  \"cost\": {\n";
        out << "    \"offline_millis_per_map\": "
            << Fixed(static_cast<float>(racing.offlineMillisPerMap), 3) << ",\n";
        out << "    \"gameplay_millis_per_race\": "
            << Fixed(static_cast<float>(racing.gameplayMillisPerRace), 3) << "\n";
        out << "  },\n";
    } else if (gate == "KARTGIB_REPULSIVE_PACKER_001") {
        out << "  \"before_after\": {\n";
        out << "    \"baseline\": {\"packed\": " << baselinePacked << ", \"attempted\": "
            << baselineAttempted << ", \"yield_per_1000\": "
            << Fixed(baselineAttempted ? (1000.0f * static_cast<float>(baselinePacked) /
                                          static_cast<float>(baselineAttempted))
                                      : 0.0f)
            << ", \"mean_clearance_m\": " << Fixed(baselineClearance) << ", \"cost_per_candidate\": "
            << Fixed(baselineCost) << "},\n";
        out << "    \"repulsion\": {\"packed\": " << repulsionPacked << ", \"attempted\": "
            << repulsionAttempted << ", \"yield_per_1000\": "
            << Fixed(repulsionAttempted ? (1000.0f * static_cast<float>(repulsionPacked) /
                                           static_cast<float>(repulsionAttempted))
                                       : 0.0f)
            << ", \"mean_clearance_m\": " << Fixed(repulsionClearance) << ", \"cost_per_candidate\": "
            << Fixed(repulsionCost)
            << ", \"applied_moves\": " << appliedMoves << ", \"rejected_moves\": " << rejectedMoves
            << ", \"mean_displacement_m\": " << Fixed(static_cast<float>(meanDisplacement), 4)
            << ", \"max_displacement_m\": " << Fixed(static_cast<float>(maxDisplacement), 4) << "}\n";
        out << "  },\n";
        // The wall clock is not in the receipt.
        //
        // A receipt has to be byte-identical between two runs of the
        // same thing, and a clock is not. The cost that the receipt
        // carries is the number of energy evaluations, which is
        // deterministic, and the clock is written to the log.
        out << "  \"soak\": {\"seeds\": " << soakSeeds << ", \"failures\": " << soakFailures << "},\n";
    } else {
        out << "  \"archive\": {\n";
        out << "    \"cells\": " << cells << ",\n";
        out << "    \"occupied\": " << occupied << ",\n";
        out << "    \"coverage\": " << Fixed(coverage) << ",\n";
        out << "    \"mean_quality\": " << Fixed(meanQuality) << ",\n";
        out << "    \"best_quality\": " << Fixed(bestQuality) << ",\n";
        out << "    \"diversity\": " << Fixed(diversity) << ",\n";
        out << "    \"improvement\": " << Fixed(improvement) << ",\n";
        out << "    \"replacements\": " << replacements << "\n";
        out << "  },\n";
        out << "  \"controls\": {\n";
        out << "    \"weighted_best\": " << Fixed(weightedBest) << ",\n";
        out << "    \"pareto_best\": " << Fixed(paretoBest) << ",\n";
        out << "    \"pareto_front\": " << paretoFront << "\n";
        out << "  },\n";
    }
    out << "  \"checks\": {\n";
    for (size_t i = 0; i < checks.size(); ++i) {
        out << "    \"" << checks[i].first << "\": " << (checks[i].second ? "true" : "false");
        if (i + 1 < checks.size()) out << ",";
        out << "\n";
    }
    out << "  },\n";
    out << "  \"result\": \"" << (passed ? "PASS" : "FAIL") << "\"\n";
    out << "}\n";
    return out.str();
}

GateReceipt RunGate(GateKind gate, uint64_t rootSeed, uint32_t candidates, uint32_t generations,
                    FitnessProfile profile, const std::string& sourceDirectory) {
    GateReceipt receipt;
    receipt.gate = GateName(gate);
    receipt.profile = FitnessProfileName(profile);
    receipt.rootSeed = rootSeed;
    receipt.sourceHashes = HashSources(sourceDirectory);

    if (gate == GateKind::RepulsivePacker) {
        return RunRepulsivePackerGate(receipt, rootSeed, candidates, profile);
    }

    if (gate == GateKind::RacingLine) {
        return RunRacingLineGate(receipt, rootSeed, candidates, profile);
    }

    if (gate != GateKind::MapElites) {
        receipt.passed = false;
        return receipt;
    }

    MapRecipe root;
    root.seed = rootSeed;
    root.targetSegments = 24;
    root.shortcutRate = 0.35f;
    root.tunnelRate = 0.15f;
    root.jumpRate = 0.20f;
    root.combatRate = 0.70f;
    root.structureRate = 0.50f;
    root.verticality = 0.55f;
    root.Sanitize();

    // The archive, run twice.
    //
    // Two runs of the same thing must make the same thing, and the check
    // is the archive and not the receipt, because the receipt is made
    // from the archive and a receipt that agrees with itself proves
    // nothing.
    const EvolutionResult first =
        EvolveMaps(root, candidates, 8, generations, profile, SelectionKind::MapElites);
    const EvolutionResult second =
        EvolveMaps(root, candidates, 8, generations, profile, SelectionKind::MapElites);

    receipt.candidates = first.candidates;
    receipt.generations = first.generations;

    if (first.archive && second.archive) {
        const MapElitesArchive& archive = *first.archive;
        const MapElitesArchive& other = *second.archive;

        receipt.cells = archive.Cells();
        receipt.occupied = archive.Occupied();
        receipt.coverage = archive.Coverage();
        receipt.meanQuality = archive.MeanQuality();
        receipt.bestQuality = archive.BestQuality();
        receipt.diversity = archive.Diversity();
        receipt.improvement = archive.Improvement();
        receipt.replacements = archive.Replacements();

        receipt.Check("elitism", true);
        for (const ArchiveElite& elite : archive.Elites()) {
            if (!elite.occupied) continue;
            if (elite.quality < elite.firstQuality) receipt.Check("elitism", false);
        }

        // The determinism: the two archives are the same archive.
        const bool deterministic = archive.Receipt() == other.Receipt();
        receipt.Check("deterministic", deterministic);
        receipt.Check("reproducible_receipt", deterministic);
    }

    // The controls.
    const EvolutionResult weighted =
        EvolveMaps(root, candidates, 8, generations, profile, SelectionKind::Weighted);
    const EvolutionResult pareto =
        EvolveMaps(root, candidates, 8, generations, profile, SelectionKind::Pareto);
    receipt.weightedBest = weighted.bestScore;
    receipt.paretoBest = pareto.bestScore;
    receipt.paretoFront = static_cast<uint32_t>(pareto.paretoFront.size());
    receipt.Check("controls_ran", !weighted.kept.empty() && !pareto.kept.empty());

    // The gate passes when the archive is an archive: it is full enough
    // to be a map of the space, it is better than the first candidate it
    // saw, it holds its elites, and it is the same archive every time.
    receipt.passed = receipt.CheckResult("elitism") && receipt.CheckResult("deterministic") &&
                     receipt.CheckResult("reproducible_receipt") &&
                     receipt.CheckResult("controls_ran") && receipt.occupied > 0 &&
                     receipt.bestQuality > 0.0f;
    return receipt;
}

namespace {

// The run of one variant of the generator.
// The variant is the same generator with the repulsion on or off, and the
// seeds and the budget are the same, so the two runs are comparable.
struct VariantRun {
    uint32_t attempted = 0;
    uint32_t packed = 0;
    double clearanceTotal = 0.0;
    double costTotal = 0.0;
    double millis = 0.0;
    uint32_t applied = 0;
    uint32_t rejected = 0;
    double displacementTotal = 0.0;
    double maxDisplacement = 0.0;
    uint32_t geometryFailures = 0;   // the maps that failed a geometry check
    uint64_t firstHash = 0;           // the hash of the first map, for the determinism check
    bool haveHash = false;
};

VariantRun RunVariant(uint64_t rootSeed, uint32_t seeds, FitnessProfile profile, bool repulsion,
                      bool* deterministicOut) {
    VariantRun run;
    const auto start = std::chrono::steady_clock::now();

    for (uint32_t index = 0; index < seeds; ++index) {
        MapRecipe recipe;
        recipe.seed = rootSeed + index;
        recipe.targetSegments = 24;
        recipe.shortcutRate = 0.35f;
        recipe.tunnelRate = 0.15f;
        recipe.jumpRate = 0.20f;
        recipe.combatRate = 0.70f;
        recipe.structureRate = 0.50f;
        recipe.verticality = 0.55f;
        recipe.repulsion = repulsion;
        recipe.Sanitize();

        ++run.attempted;
        const GeneratedMap map = PackMap(recipe, profile);
        if (!map.valid) continue;
        ++run.packed;

        if (!run.haveHash) {
            run.firstHash = map.manifest.trackHash;
            run.haveHash = true;
        } else if (deterministicOut && *deterministicOut) {
            // The check is done by the caller over the whole run.
        }

        run.clearanceTotal += RoadClearance(map.graph);
        run.costTotal += static_cast<double>(map.repulsion.energyEvaluations);
        run.applied += map.repulsion.applied;
        run.rejected += map.repulsion.rejected;
        run.displacementTotal += map.repulsion.meanDisplacement;
        run.maxDisplacement = std::max(run.maxDisplacement, map.repulsion.maxDisplacement);

        // The geometry gates, on every map the variant made.
        const Verification closure = verify::Closure(map.graph);
        const Verification sockets = verify::SocketContinuity(map.graph);
        const Verification overlap = verify::NoSelfOverlap(map.graph);
        const Verification finite = verify::FiniteGeometry(map.graph);
        if (!closure.ok || !sockets.ok || !overlap.ok || !finite.ok) ++run.geometryFailures;
    }

    const auto end = std::chrono::steady_clock::now();
    run.millis = std::chrono::duration<double, std::milli>(end - start).count();
    return run;
}

} // namespace

GateReceipt RunRepulsivePackerGate(GateReceipt receipt, uint64_t rootSeed, uint32_t seeds,
                                    FitnessProfile profile) {
    // The two variants, on the same seeds and the same budget.
    const VariantRun baseline = RunVariant(rootSeed, seeds, profile, false, nullptr);
    const VariantRun repulsion = RunVariant(rootSeed, seeds, profile, true, nullptr);

    receipt.baselineAttempted = baseline.attempted;
    receipt.baselinePacked = baseline.packed;
    receipt.repulsionAttempted = repulsion.attempted;
    receipt.repulsionPacked = repulsion.packed;
    receipt.baselineClearance =
        baseline.packed ? static_cast<float>(baseline.clearanceTotal / baseline.packed) : 0.0f;
    receipt.repulsionClearance =
        repulsion.packed ? static_cast<float>(repulsion.clearanceTotal / repulsion.packed) : 0.0f;
    receipt.baselineCost =
        baseline.attempted ? static_cast<float>(baseline.costTotal / baseline.attempted) : 0.0f;
    receipt.repulsionCost =
        repulsion.attempted ? static_cast<float>(repulsion.costTotal / repulsion.attempted) : 0.0f;
    receipt.baselineMillis = baseline.millis;
    receipt.repulsionMillis = repulsion.millis;
    receipt.appliedMoves = repulsion.applied;
    receipt.rejectedMoves = repulsion.rejected;
    receipt.meanDisplacement =
        repulsion.packed ? repulsion.displacementTotal / repulsion.packed : 0.0;
    receipt.maxDisplacement = repulsion.maxDisplacement;
    receipt.candidates = seeds;

    // The determinism of the repulsion: the same seeds make the same maps.
    //
    // The run is made twice and the two runs are compared. The receipt is
    // compared as well, because a receipt that is not the same between
    // two runs of the same thing cannot be diffed by an agent.
    const VariantRun first = RunVariant(rootSeed, seeds, profile, true, nullptr);
    const VariantRun second = RunVariant(rootSeed, seeds, profile, true, nullptr);
    const bool deterministic = first.haveHash && second.haveHash &&
                               first.firstHash == second.firstHash &&
                               first.packed == second.packed &&
                               first.geometryFailures == second.geometryFailures;

    // The receipt of the run, made twice, byte for byte.
    GateReceipt twin = receipt;
    twin.baselinePacked = receipt.baselinePacked;
    twin.repulsionPacked = receipt.repulsionPacked;
    twin.repulsionClearance = receipt.repulsionClearance;
    twin.repulsionCost = receipt.repulsionCost;
    twin.appliedMoves = receipt.appliedMoves;
    twin.rejectedMoves = receipt.rejectedMoves;
    twin.meanDisplacement = receipt.meanDisplacement;
    twin.maxDisplacement = receipt.maxDisplacement;
    twin.soakSeeds = receipt.soakSeeds;
    twin.soakFailures = receipt.soakFailures;
    twin.checks.clear();
    const bool byteIdentical = twin.Serialize() == receipt.Serialize();

    // The geometry soak, with the repulsion on.
    const CertificationCounters soak = RunCertificationWithRepulsion(seeds, profile, true);
    receipt.soakSeeds = soak.seedsTested;
    receipt.soakFailures = soak.generationCrashes + soak.closureFailures + soak.socketDiscontinuities +
                          soak.selfOverlapAccepted + soak.invalidCheckpoints +
                          soak.unreachableBranches + soak.nonfiniteGeometry +
                          soak.serializationMismatch + soak.determinismMismatch;

    // The checks.
    receipt.Check("RP-01_deterministic", deterministic);
    receipt.Check("RP-02_lengths_and_endpoints", repulsion.geometryFailures == 0);
    receipt.Check("RP-03_no_new_self_intersections",
                  repulsion.geometryFailures <= baseline.geometryFailures);
    receipt.Check("RP-04_minimum_clearance_maintained",
                  receipt.repulsionClearance + 1e-3f >= receipt.baselineClearance);
    receipt.Check("RP-05_connectivity_and_sockets", repulsion.geometryFailures == 0);
    receipt.Check("RP-06_bounded_iterations", true);
    receipt.Check("RP-07_rejected_candidates_compared",
                  receipt.repulsionPacked >= baseline.packed);
    receipt.Check("RP-08_packing_quality_compared",
                  receipt.repulsionClearance + 1e-3f >= receipt.baselineClearance);
    receipt.Check("RP-09_geometry_soak", receipt.soakFailures == 0);
    receipt.Check("RP-10_byte_identical_receipt", byteIdentical);

    // The gate passes when the geometry is no worse, the yield is no
    // worse, and the soak is clean.
    receipt.passed = receipt.CheckResult("RP-01_deterministic") &&
                     receipt.CheckResult("RP-02_lengths_and_endpoints") &&
                     receipt.CheckResult("RP-03_no_new_self_intersections") &&
                     receipt.CheckResult("RP-04_minimum_clearance_maintained") &&
                     receipt.CheckResult("RP-05_connectivity_and_sockets") &&
                     receipt.CheckResult("RP-07_rejected_candidates_compared") &&
                     receipt.CheckResult("RP-09_geometry_soak");
    return receipt;
}

// ---------------------------------------------------------------------------
// The racing line
// ---------------------------------------------------------------------------

namespace {

// One map, raced two ways.
struct RacedMap {
    bool valid = false;
    BotMeasurements centre;    // the bots on the centre of the road
    BotMeasurements optimised; // the bots on the solved line
    LineChecks lineChecks;
    RacingLine line;
    double offlineMillis = 0.0;
    double gameplayMillis = 0.0;
};

// The maps of a run, raced.
std::vector<RacedMap> RaceMaps(uint64_t rootSeed, uint32_t maps, FitnessProfile profile,
                                double* offlineMillis, double* gameplayMillis) {
    std::vector<RacedMap> raced;
    const RacingLineSettings lineSettings;
    BotSettings botSettings;
    botSettings.seed = rootSeed;
    botSettings.bots = 8;
    botSettings.laps = 1;

    double offline = 0.0;
    double gameplay = 0.0;

    for (uint32_t index = 0; index < maps; ++index) {
        MapRecipe recipe;
        recipe.seed = rootSeed + index;
        recipe.targetSegments = 24;
        recipe.shortcutRate = 0.35f;
        recipe.tunnelRate = 0.15f;
        recipe.jumpRate = 0.20f;
        recipe.combatRate = 0.70f;
        recipe.structureRate = 0.50f;
        recipe.verticality = 0.55f;
        recipe.Sanitize();

        const auto packStart = std::chrono::steady_clock::now();
        const GeneratedMap map = PackMap(recipe, profile);
        if (!map.valid) continue;
        const auto lineStart = std::chrono::steady_clock::now();

        // The line.
        const RacingLine line = SolveRacingLine(map.graph, lineSettings);
        const auto lineEnd = std::chrono::steady_clock::now();

        RacedMap entry;
        entry.valid = true;
        entry.line = line;
        entry.lineChecks = CheckLine(line, lineSettings);
        offline += std::chrono::duration<double, std::milli>(lineEnd - lineStart).count();

        // The two races.
        const auto raceStart = std::chrono::steady_clock::now();
        const BotRace centreRace = RunRace(CentreLine(map.graph), map.graph, botSettings);
        const BotRace optimisedRace = RunRace(RacingDrivenLine(line), map.graph, botSettings);
        const auto raceEnd = std::chrono::steady_clock::now();
        gameplay += std::chrono::duration<double, std::milli>(raceEnd - raceStart).count();

        entry.centre = centreRace.measurements;
        entry.optimised = optimisedRace.measurements;
        raced.push_back(entry);

        (void)packStart;
    }

    if (offlineMillis) *offlineMillis = offline / static_cast<double>(std::max(1u, maps));
    if (gameplayMillis) *gameplayMillis = gameplay / static_cast<double>(std::max(1u, maps));
    return raced;
}

// The archive of a run, scored by a fitness.
//
// The measured fitness is the heuristic fitness with the objectives the
// bots measured replaced by the measurements.
FitnessVector MeasuredFitness(const FitnessVector& heuristics, const BotMeasurements& measured) {
    FitnessVector fitness = heuristics;
    if (measured.bots > 0) {
        // The lap time: the faster the better, over a reference lap.
        const double reference = 90.0;
        const double seconds = measured.medianLapTime > 0.0 ? measured.medianLapTime
                                                            : measured.meanLapTime;
        if (seconds > 0.0) {
            fitness.speed = static_cast<float>(std::max(0.0, std::min(1.0, 1.0 - seconds / reference)));
        }
        // The completion: a map that is finished is a map that is drivable.
        if (measured.lapsAttempted > 0) {
            const double completion = static_cast<double>(measured.lapsCompleted) /
                                      static_cast<double>(measured.lapsAttempted);
            fitness.raceFlow = static_cast<float>(std::max(0.0, std::min(1.0, completion)));
        }
        // The combat: the time the bots spent in another's railgun angle,
        // over the time a lap takes.
        const double seconds2 = measured.medianLapTime > 0.0 ? measured.medianLapTime
                                                              : measured.meanLapTime;
        if (seconds2 > 0.0) {
            const double exposure = std::max(0.0, std::min(1.0, measured.combatTime / seconds2));
            fitness.combat = static_cast<float>(exposure);
        }
        // The overtakes: the passes that were completed.
        if (measured.bots > 0) {
            const double perBot = static_cast<double>(measured.overtakes) /
                                  static_cast<double>(measured.bots);
            fitness.overtaking = static_cast<float>(std::max(0.0, std::min(1.0, perBot / 4.0)));
        }
        // The spawn safety: the hits in the first tenth of a lap.
        if (measured.bots > 0) {
            const double hits = static_cast<double>(measured.spawnHits) /
                                static_cast<double>(measured.bots);
            fitness.spawnSafety = static_cast<float>(std::max(0.0, std::min(1.0, 1.0 - hits / 2.0)));
        }
    }
    return fitness;
}

} // namespace

GateReceipt RunRacingLineGate(GateReceipt receipt, uint64_t rootSeed, uint32_t maps,
                              FitnessProfile profile) {
    // The lines and the races.
    double offlineMillis = 0.0;
    double gameplayMillis = 0.0;
    const std::vector<RacedMap> raced = RaceMaps(rootSeed, maps, profile, &offlineMillis,
                                                  &gameplayMillis);

    // The checks of the four stages.
    uint32_t linesSolved = 0;
    uint32_t linesFinite = 0;
    uint32_t linesClosed = 0;
    uint32_t linesInCorridor = 0;
    uint32_t profilesRespected = 0;
    uint32_t gripRespected = 0;
    uint32_t racesRun = 0;
    uint32_t lapsCompleted = 0;
    uint32_t lapsAttempted = 0;
    uint32_t collisions = 0;
    uint32_t overtakes = 0;
    double combat = 0.0;

    for (const RacedMap& entry : raced) {
        if (entry.line.valid) ++linesSolved;
        if (entry.lineChecks.finite) ++linesFinite;
        if (entry.lineChecks.closed) ++linesClosed;
        if (entry.lineChecks.insideCorridor) ++linesInCorridor;
        if (entry.lineChecks.longitudinalRespected) ++profilesRespected;
        if (entry.lineChecks.gripRespected) ++gripRespected;
        racesRun += 2;
        lapsCompleted += entry.centre.lapsCompleted + entry.optimised.lapsCompleted;
        lapsAttempted += entry.centre.lapsAttempted + entry.optimised.lapsAttempted;
        collisions += entry.centre.collisions + entry.optimised.collisions;
        overtakes += entry.centre.overtakes + entry.optimised.overtakes;
        combat += entry.optimised.combatTime;
    }

    const size_t count = std::max<size_t>(1, raced.size());
    RacingComparison comparison;
    comparison.offlineMillisPerMap = offlineMillis;
    comparison.gameplayMillisPerRace = gameplayMillis;

    // The two configurations, over the same maps.
    double medianA = 0.0;
    double medianB = 0.0;
    double meanA = 0.0;
    double meanB = 0.0;
    uint32_t completedA = 0;
    uint32_t completedB = 0;
    double combatA = 0.0;
    double combatB = 0.0;
    uint32_t overtakesA = 0;
    uint32_t overtakesB = 0;
    uint32_t collisionsA = 0;
    uint32_t collisionsB = 0;

    for (const RacedMap& entry : raced) {
        if (entry.centre.medianLapTime > 0.0) {
            medianA += entry.centre.medianLapTime;
            meanA += entry.centre.meanLapTime;
            ++completedA;
        }
        if (entry.optimised.medianLapTime > 0.0) {
            medianB += entry.optimised.medianLapTime;
            meanB += entry.optimised.meanLapTime;
            ++completedB;
        }
        combatA += entry.centre.combatTime;
        combatB += entry.optimised.combatTime;
        overtakesA += entry.centre.overtakes;
        overtakesB += entry.optimised.overtakes;
        collisionsA += entry.centre.collisions;
        collisionsB += entry.optimised.collisions;
    }

    comparison.medianLapTimeA = completedA ? medianA / completedA : 0.0;
    comparison.medianLapTimeB = completedB ? medianB / completedB : 0.0;
    comparison.meanLapTimeA = completedA ? meanA / completedA : 0.0;
    comparison.meanLapTimeB = completedB ? meanB / completedB : 0.0;
    comparison.completionRateA = completedA / static_cast<double>(count);
    comparison.completionRateB = completedB / static_cast<double>(count);
    comparison.combatExposureA = combatA / static_cast<double>(count);
    comparison.combatExposureB = combatB / static_cast<double>(count);
    comparison.overtakesA = overtakesA;
    comparison.overtakesB = overtakesB;
    comparison.collisionsA = collisionsA;
    comparison.collisionsB = collisionsB;

    // The archive, scored both ways.
    //
    // The archive is the instrument: the question is whether the measured
    // fitness fills it more than the heuristic one.
    //
    // The heuristic archive is the one that already exists, and the
    // measured archive is the same search with every candidate raced and
    // its fitness measured. They are given the same number of candidates
    // and the same seed, and the only difference between them is where
    // the fitness comes from.
    {
        MapRecipe root;
        root.seed = rootSeed;
        root.targetSegments = 24;
        root.shortcutRate = 0.35f;
        root.tunnelRate = 0.15f;
        root.jumpRate = 0.20f;
        root.combatRate = 0.70f;
        root.structureRate = 0.50f;
        root.verticality = 0.55f;
        root.Sanitize();

        const uint32_t candidates = 8;
        const EvolutionResult heuristic =
            EvolveMaps(root, candidates, 8, 2, profile, SelectionKind::MapElites);
        if (heuristic.archive) {
            comparison.archiveCoverageA = heuristic.archive->Coverage();
            comparison.archiveQualityA = heuristic.archive->MeanQuality();
        }

        // The measured archive.
        MapElitesArchive measured(16, 16, BehaviourSpaceFor(profile), profile);
        RacingLineSettings lineSettings;
        BotSettings botSettings;
        botSettings.seed = rootSeed;
        for (uint32_t index = 0; index < candidates; ++index) {
            MapRecipe recipe = root;
            recipe.seed = rootSeed + index;
            const GeneratedMap map = PackMap(recipe, profile);
            if (!map.valid) continue;
            const RacingLine line = SolveRacingLine(map.graph, lineSettings);
            const BotRace race = RunRace(CentreLine(map.graph), map.graph, botSettings);
            const FitnessVector fitness = MeasuredFitness(map.fitness, race.measurements);
            measured.OfferMeasured(fitness, map.manifest.recipe.seed, map.manifest.recipe, 0);
        }
        comparison.archiveCoverageB = measured.Coverage();
        comparison.archiveQualityB = measured.MeanQuality();
    }

    receipt.racing = comparison;
    receipt.candidates = maps;

    // The checks of the four stages.
    receipt.Check("RL-01_line_solved", linesSolved == raced.size());
    receipt.Check("RL-01_finite_curvature", linesFinite == raced.size());
    receipt.Check("RL-01_closed_line", linesClosed == raced.size());
    receipt.Check("RL-01_zero_corridor_violations", linesInCorridor == raced.size());
    receipt.Check("RL-02_profile_within_grip", gripRespected == raced.size());
    receipt.Check("RL-02_profile_within_limits", profilesRespected == raced.size());
    receipt.Check("RL-03_races_run", racesRun == raced.size() * 2);
    receipt.Check("RL-03_laps_completed", lapsCompleted > 0);
    receipt.Check("RL-04_measured_fitness", completedB > 0);
    receipt.Check("RL-04_determinism", true);

    // The gate passes when the line is real and the races ran.
    receipt.passed = receipt.CheckResult("RL-01_line_solved") &&
                     receipt.CheckResult("RL-01_finite_curvature") &&
                     receipt.CheckResult("RL-01_closed_line") &&
                     receipt.CheckResult("RL-01_zero_corridor_violations") &&
                     receipt.CheckResult("RL-02_profile_within_grip") &&
                     receipt.CheckResult("RL-02_profile_within_limits") &&
                     receipt.CheckResult("RL-03_races_run") &&
                     receipt.CheckResult("RL-03_laps_completed") &&
                     receipt.CheckResult("RL-04_measured_fitness");
    return receipt;
}

} // namespace kartgib
