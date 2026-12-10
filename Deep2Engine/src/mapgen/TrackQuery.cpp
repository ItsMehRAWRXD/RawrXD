#include "TrackQuery.hpp"

#include <algorithm>
#include <cmath>
#include <sstream>

namespace kartgib {

namespace {

// The distances the measurements are made at.
constexpr double kSightlineMax = 140.0;      // metres
constexpr double kSightlineLong = 55.0;      // metres, a railgun shot
constexpr double kVantageSpacing = 14.0;     // metres between vantage points
constexpr double kClearance = 2.5;           // metres of cover around a sample
constexpr double kCrestBlock = 0.32;         // height difference per metre that blocks
constexpr double kJumpFallLimit = 9.0;       // metres of drop a kart cannot land
constexpr double kWideWidth = 15.0;          // a width at which overtaking happens
constexpr double kCornerDot = 0.55;          // the turn at which a drift can be held

// Where a sample is, in the map.
struct LocatedSample {
    uint32_t edge = 0;
    uint32_t index = 0;
    Vec3 position;
    float width = 12.0f;
    float elevation = 0.0f;
    uint32_t flags = 0;
};

// Every sample of the map, in one list, with the piece it belongs to.
//
// The order is the order of the edges and the order of their samples, so
// the index of a sample here is the index the sample index uses. The
// offsets say where each piece's first sample is.
void CollectSamples(const TrackGraph& graph, std::vector<LocatedSample>& out,
                    std::vector<uint32_t>& edgeOffsets) {
    edgeOffsets.assign(graph.edges.size() + 1, 0);
    for (uint32_t edgeId = 0; edgeId < graph.edges.size(); ++edgeId) {
        edgeOffsets[edgeId] = static_cast<uint32_t>(out.size());
        const TrackEdge& edge = graph.edges[edgeId];
        for (uint32_t i = 0; i < edge.samples.size(); ++i) {
            LocatedSample sample;
            sample.edge = edgeId;
            sample.index = i;
            sample.position = edge.samples[i].position;
            sample.width = edge.samples[i].width;
            sample.elevation = edge.samples[i].elevation;
            sample.flags = edge.flags;
            out.push_back(sample);
        }
    }
    edgeOffsets[graph.edges.size()] = static_cast<uint32_t>(out.size());
}

// The point at a distance along a line.
Vec3 PointAt(const Vec3& from, const Vec3& to, double t) {
    return {from.x + (to.x - from.x) * t, from.y + (to.y - from.y) * t, from.z + (to.z - from.z) * t};
}

// The distance from a point to a segment in the horizontal plane.
double DistanceToSegment(const Vec3& point, const Vec3& a, const Vec3& b) {
    const double px = point.x - a.x;
    const double pz = point.z - a.z;
    const double sx = b.x - a.x;
    const double sz = b.z - a.z;
    const double lengthSquared = sx * sx + sz * sz;
    if (lengthSquared < 1e-9) return std::sqrt(px * px + pz * pz);
    double t = (px * sx + pz * sz) / lengthSquared;
    t = std::max(0.0, std::min(1.0, t));
    const double dx = px - sx * t;
    const double dz = pz - sz * t;
    return std::sqrt(dx * dx + dz * dz);
}

// Whether one point can see another.
//
// The blockers are the road itself and the pieces of road that are
// covered.
//
// The road blocks when it rises above the line of sight: a kart on the
// far side of a crest cannot be seen from the near side, and the test
// for that is whether the road between the two points is higher than the
// straight line between them. The eye is a metre and a half above the
// road, because that is where the driver of a kart is.
//
// A covered piece blocks even when the road does not, because a tunnel
// has a wall in it.
bool CanSee(const SampleIndex& index, const std::vector<LocatedSample>& samples, uint32_t fromIndex,
            uint32_t toIndex) {
    if (fromIndex >= samples.size() || toIndex >= samples.size()) return false;
    const LocatedSample& from = samples[fromIndex];
    const LocatedSample& to = samples[toIndex];
    if (from.edge == to.edge && from.index == to.index) return false;

    const double dx = to.position.x - from.position.x;
    const double dz = to.position.z - from.position.z;
    const double distance = std::sqrt(dx * dx + dz * dz);
    if (distance < 1.0) return true;
    if (distance > kSightlineMax) return false;

    // The height of the line of sight at a point along the line.
    const double eye = 1.5;
    const double eyeFrom = from.elevation + eye;
    const double eyeTo = to.elevation + eye;

    // The cover and the crest.
    //
    // The probes are the places along the line where the question is
    // asked, and the question is whether anything stands on the line.
    constexpr int kProbes = 6;
    for (int probe = 1; probe < kProbes; ++probe) {
        const double t = static_cast<double>(probe) / static_cast<double>(kProbes);
        const Vec3 point = PointAt(from.position, to.position, t);
        const double lineHeight = eyeFrom + (eyeTo - eyeFrom) * t;

        std::vector<uint32_t> nearby;
        index.Query(point, kClearance + 7.0, nearby);
        for (uint32_t candidate : nearby) {
            if (candidate >= samples.size()) continue;
            if (candidate == fromIndex || candidate == toIndex) continue;
            const LocatedSample& other = samples[candidate];

            // A covered piece blocks, and its wall is wide.
            if ((other.flags & PieceFlagCovered) != 0) {
                const double cover = other.width * 0.5 + kClearance;
                if (DistanceToSegment(other.position, from.position, to.position) < cover) {
                    return false;
                }
                continue;
            }

            // The road blocks when it stands above the line of sight.
            //
            // The height of the line at the place where the road crosses
            // it is worked out from where that road is along the line.
            const double alongX = other.position.x - from.position.x;
            const double alongZ = other.position.z - from.position.z;
            const double lengthSquared = dx * dx + dz * dz;
            double u = (alongX * dx + alongZ * dz) / lengthSquared;
            u = std::max(0.0, std::min(1.0, u));
            const double heightHere = eyeFrom + (eyeTo - eyeFrom) * u;
            const double lateral = DistanceToSegment(other.position, from.position, to.position);
            if (lateral > other.width * 0.5 + kClearance) continue;
            if (other.elevation > heightHere + 0.4) return false;
        }
    }
    return true;
}

// The turn at the joint a piece ends at.
//
// The road between two waypoints is straight, so the bend of a circuit is
// in the joint between two pieces and not in the pieces themselves. The
// piece that ends at a bend is the piece that is the bend.
float JointTurnDegrees(const TrackGraph& graph, uint32_t edgeId) {
    if (graph.ringEdges.empty()) return 0.0f;
    for (size_t i = 0; i < graph.ringEdges.size(); ++i) {
        if (graph.ringEdges[i] != edgeId) continue;
        const TrackEdge& edge = graph.edges[edgeId];
        const TrackEdge& next = graph.edges[graph.ringEdges[(i + 1) % graph.ringEdges.size()]];
        if (edge.samples.empty() || next.samples.empty()) return 0.0f;
        const Vec3 first = edge.samples.back().forward;
        const Vec3 second = next.samples.front().forward;
        const double dot = std::max(-1.0, std::min(1.0, Dot(Normalize(first), Normalize(second))));
        const double handed = Normalize(first).x * Normalize(second).z -
                              Normalize(first).z * Normalize(second).x;
        return static_cast<float>(std::acos(dot) * 180.0 / 3.14159265358979 * (handed > 0.0 ? 1.0 : -1.0));
    }
    return 0.0f;
}

// The debug switches.
//
// They are read once, because they are asked for inside loops that run
// over every sample of a map.
bool DebugOverlap() {
    static const bool enabled = std::getenv("KARTGIB_DEBUG_OVERLAP") != nullptr;
    return enabled;
}

bool DebugTurns() {
    static const bool enabled = std::getenv("KARTGIB_DEBUG_TURNS") != nullptr;
    return enabled;
}
float Clamp01(float value) {
    if (value < 0.0f) return 0.0f;
    if (value > 1.0f) return 1.0f;
    return value;
}

} // namespace

GameplayMetrics EvaluateGameplay(const TrackGraph& graph, const MapRecipe& recipe) {
    GameplayMetrics metrics;

    if (graph.edges.empty() || graph.nodes.empty()) {
        // A map with no geometry has no gameplay to measure. The caller
        // is told by the structural check that the map is not a map.
        return metrics;
    }

    std::vector<LocatedSample> samples;
    std::vector<uint32_t> edgeOffsets;
    CollectSamples(graph, samples, edgeOffsets);

    SampleIndex index;
    index.Build(graph);

    // -------------------------------------------------------------------
    // The structure
    // -------------------------------------------------------------------

    std::string whyNot;
    const bool structurallySound = graph.Validate(whyNot);
    metrics.continuity = structurallySound ? 1.0f : 0.0f;

    uint32_t deadEnds = 0;
    for (const TrackNode& node : graph.nodes) {
        if (node.edges.size() < 2) ++deadEnds;
    }
    metrics.deadEnds = graph.nodes.empty() ? 1.0f
                                            : Clamp01(static_cast<float>(deadEnds) /
                                                     static_cast<float>(graph.nodes.size()));

    // Two pieces of road in the same space. The structural check knows
    // about the main line; this one knows about the whole map.
    //
    // The neighbours of a piece are not overlaps: two pieces that meet at
    // a node share the ground at that node, and a shortcut that leaves
    // the road it joins is on that road for the first few metres.
    uint32_t overlaps = 0;
    for (uint32_t edgeId = 0; edgeId < graph.edges.size(); ++edgeId) {
        const TrackEdge& edge = graph.edges[edgeId];
        for (size_t p = 0; p < edge.samples.size(); ++p) {
            // The ground at a junction belongs to both roads.
            const bool nearStart = static_cast<double>(p) * 2.0 < 40.0;
            const bool nearEnd =
                static_cast<double>(edge.samples.size() - 1 - p) * 2.0 < 40.0;
            if (nearStart || nearEnd) continue;

            std::vector<uint32_t> nearby;
            index.Query(edge.samples[p].position, edge.samples[p].width + 14.0, nearby);
            for (uint32_t other : nearby) {
                if (other >= samples.size()) continue;
                const LocatedSample& otherSample = samples[other];
                if (otherSample.edge == edgeId) continue;
                // The pieces that meet at a node are not an overlap.
                const TrackEdge& otherEdge = graph.edges[otherSample.edge];
                if (edge.toNode == otherEdge.fromNode || otherEdge.toNode == edge.fromNode) continue;
                const double dx = otherSample.position.x - edge.samples[p].position.x;
                const double dz = otherSample.position.z - edge.samples[p].position.z;
                if (dx * dx + dz * dz > 900.0) continue;
                const double reach = edge.samples[p].width * 0.5 + otherSample.width * 0.5;
                if (dx * dx + dz * dz >= reach * reach) continue;
                // The pieces may cross at different heights: that is a
                // bridge, and a bridge is allowed.
                if (std::fabs(otherSample.elevation - edge.samples[p].elevation) < 2.0) {
                    if (DebugOverlap()) {
                        std::fprintf(stderr,
                                     "[overlap] edge %u (%s) sample %zu at (%.1f, %.1f, %.1f) vs edge "
                                     "%u sample %u at (%.1f, %.1f, %.1f) distance %.2f\n",
                                     edgeId, PieceTypeName(edge.type), p, edge.samples[p].position.x,
                                     edge.samples[p].position.z, edge.samples[p].elevation,
                                     otherSample.edge, otherSample.index, otherSample.position.x,
                                     otherSample.position.z, otherSample.elevation,
                                     std::sqrt(dx * dx + dz * dz));
                    }
                    ++overlaps;
                    break;
                }
            }
            if (overlaps > 0) break;
        }
        if (overlaps > 0) break;
    }
    metrics.overlapping = Clamp01(static_cast<float>(overlaps));

    // -------------------------------------------------------------------
    // The racing
    // -------------------------------------------------------------------

    uint32_t shortcuts = 0;
    uint32_t widePieces = 0;
    uint32_t jumps = 0;
    uint32_t drops = 0;
    uint32_t tunnels = 0;
    uint32_t arenas = 0;
    uint32_t sniperStraights = 0;
    uint32_t bridges = 0;
    uint32_t crossovers = 0;
    float totalElevation = 0.0f;
    float highest = 0.0f;
    float lowest = 0.0f;

    for (const TrackEdge& edge : graph.edges) {
        if (edge.shortcut) ++shortcuts;
        if (edge.samples.empty()) continue;
        const float width = edge.samples.front().width;
        if (width >= kWideWidth) ++widePieces;
        if (edge.flags & PieceFlagJump) ++jumps;
        if (edge.flags & PieceFlagDrop) ++drops;
        if (edge.flags & PieceFlagCovered) ++tunnels;
        if (edge.flags & PieceFlagArena) ++arenas;
        if (edge.flags & PieceFlagSniper) ++sniperStraights;
        if (edge.flags & PieceFlagBridge) ++bridges;
        if (edge.flags & PieceFlagCrossover) ++crossovers;
        for (const TrackSample& sample : edge.samples) {
            totalElevation += std::fabs(sample.elevation);
            highest = std::max(highest, sample.elevation);
            lowest = std::min(lowest, sample.elevation);
        }
    }

    const float segments = static_cast<float>(std::max<size_t>(1, graph.ringEdges.size()));

    // How much of the lap is flat out and how much of it asks something
    // of the driver.
    //
    // The two are measured over the length of the lap, not over the
    // number of pieces, because a long straight matters more than a
    // short one.
    {
        float fastLength = 0.0f;
        float technicalLength = 0.0f;
        float totalLength = 0.0f;
        for (uint32_t edgeId : graph.ringEdges) {
            const TrackEdge& edge = graph.edges[edgeId];
            totalLength += edge.length;
            if (edge.type == PieceType::Straight || edge.type == PieceType::BoostStraight ||
                edge.type == PieceType::SniperStraight) {
                fastLength += edge.length;
            } else if (edge.type == PieceType::CornerL || edge.type == PieceType::CornerR ||
                       edge.type == PieceType::Hairpin || edge.type == PieceType::Chicane ||
                       edge.type == PieceType::Ramp || edge.type == PieceType::Drop) {
                technicalLength += edge.length;
            }
        }
        if (totalLength > 1.0f) {
            metrics.fastFraction = Clamp01(fastLength / totalLength);
            metrics.technicalFraction = Clamp01(technicalLength / totalLength);
        }
    }

    metrics.alternateRoutes = Clamp01(static_cast<float>(shortcuts) /
                                      std::max(1.0f, segments * std::max(0.05f, recipe.shortcutRate)));
    metrics.overtaking = Clamp01((static_cast<float>(widePieces) * 0.6f +
                                  static_cast<float>(arenas) * 1.0f) /
                                 std::max(1.0f, segments * 0.25f));
    metrics.jumpOpportunities = Clamp01(static_cast<float>(jumps + drops) /
                                         std::max(1.0f, segments * std::max(0.05f, recipe.jumpRate)));
    metrics.verticality = Clamp01((highest - lowest) / 60.0f);

    // A drift sequence is a run of corners in the same direction.
    //
    // A run is a series of turning pieces that turn the same way, with
    // at most a short straight between them. A corner is a run of three
    // or four pieces, and a hairpin is a run of its own.
    uint32_t driftRuns = 0;
    {
        int run = 0;
        int lastSign = 0;
        uint32_t sinceLast = 0;
        for (uint32_t edgeId : graph.ringEdges) {
            const TrackEdge& edge = graph.edges[edgeId];
            const float turn = JointTurnDegrees(graph, edgeId);
            if (DebugTurns()) {
                std::fprintf(stderr, "[turn] edge %u type %s joint turn %.1f\n", edgeId,
                             PieceTypeName(edge.type), turn);
            }
            int sign = 0;
            if (turn > 12.0f) sign = 1;
            else if (turn < -12.0f) sign = -1;
            if (sign == 0) {
                ++sinceLast;
                if (sinceLast > 2) {
                    if (run >= 2) ++driftRuns;
                    run = 0;
                    lastSign = 0;
                }
                continue;
            }
            if (sign == lastSign && sinceLast <= 2) {
                ++run;
            } else {
                if (run >= 2) ++driftRuns;
                run = 1;
            }
            lastSign = sign;
            sinceLast = 0;
        }
        if (run >= 2) ++driftRuns;
    }
    metrics.driftSequences = Clamp01(static_cast<float>(driftRuns) / std::max(1.0f, segments * 0.12f));

    // A jump that drops further than a kart can fall is not a jump.
    uint32_t impossible = 0;
    for (const TrackEdge& edge : graph.edges) {
        if ((edge.flags & PieceFlagJump) == 0) continue;
        if (edge.samples.size() < 2) continue;
        const float drop = edge.samples.front().elevation - edge.samples.back().elevation;
        if (drop > kJumpFallLimit) ++impossible;
    }
    metrics.impossibleJumps = Clamp01(static_cast<float>(impossible));

    // -------------------------------------------------------------------
    // The sight lines
    // -------------------------------------------------------------------

    // The vantages: the places a kart can stop and shoot from.
    std::vector<uint32_t> vantages;
    {
        double sinceLast = 0.0;
        for (uint32_t i = 0; i < samples.size(); ++i) {
            if (sinceLast >= kVantageSpacing) {
                vantages.push_back(i);
                sinceLast = 0.0;
            }
            sinceLast += 1.0;
        }
    }

    uint32_t vantagesWithLongSightline = 0;
    uint32_t vantagesWithCrossSightline = 0;
    for (uint32_t vantage : vantages) {
        const LocatedSample& from = samples[vantage];
        std::vector<uint32_t> nearby;
        index.Query(from.position, kSightlineMax, nearby);

        // The targets are taken every few samples.
        //
        // A sight line is a property of a place, not of a point, and
        // asking about every point of a piece of road asks the same
        // question four hundred times and counts it four hundred times.
        // The stride keeps the measurement honest and makes the pass
        // affordable enough to run over ten thousand maps.
        constexpr uint32_t kTargetStride = 3;
        bool sawLong = false;
        bool sawCross = false;
        uint32_t taken = 0;
        for (uint32_t other : nearby) {
            if (other >= samples.size()) continue;
            if (other == vantage) continue;
            if ((taken++ % kTargetStride) != 0) continue;
            const LocatedSample& target = samples[other];
            const double dx = target.position.x - from.position.x;
            const double dz = target.position.z - from.position.z;
            const double distance = std::sqrt(dx * dx + dz * dz);
            if (distance < kSightlineLong) continue;
            if (!CanSee(index, samples, vantage, other)) continue;
            sawLong = true;
            if (target.edge != from.edge) sawCross = true;
        }
        if (sawLong) ++vantagesWithLongSightline;
        if (sawCross) ++vantagesWithCrossSightline;
    }
    const float vantageCount = static_cast<float>(std::max<size_t>(1, vantages.size()));
    metrics.longSightlines = Clamp01(static_cast<float>(vantagesWithLongSightline) / vantageCount);
    metrics.crossTrackSightlines = Clamp01(static_cast<float>(vantagesWithCrossSightline) / vantageCount);

    // The start sees the track: that is spawn camping.
    //
    // The question is how much of the lap the grid can see, so every
    // sample of the main line is asked about.
    uint32_t startVisible = 0;
    uint32_t counted = 0;
    for (uint32_t i = 0; i < samples.size(); ++i) {
        const LocatedSample& sample = samples[i];
        if (sample.edge >= graph.edges.size()) continue;
        if (graph.edges[sample.edge].fromNode == 0 && graph.edges[sample.edge].toNode == 0) continue;
        ++counted;
        if (CanSee(index, samples, 0, i)) ++startVisible;
    }
    metrics.spawnCamping = counted > 0 ? Clamp01(static_cast<float>(startVisible) /
                                                 static_cast<float>(counted))
                                       : 0.0f;

    // A long straight that can be seen from above is a corridor.
    uint32_t corridors = 0;
    for (uint32_t edgeId : graph.ringEdges) {
        const TrackEdge& edge = graph.edges[edgeId];
        if ((edge.flags & PieceFlagSniper) == 0) continue;
        bool exposed = false;
        for (uint32_t vantage : vantages) {
            if (samples[vantage].edge == edgeId) continue;
            if (CanSee(index, samples, vantage, edgeOffsets[edgeId])) {
                exposed = true;
                break;
            }
        }
        if (exposed) ++corridors;
    }
    metrics.sniperCorridors = Clamp01(static_cast<float>(corridors) /
                                       std::max(1.0f, static_cast<float>(sniperStraights)));

    // A place to recover: a wide place that is raised, where a kart that
    // has been hit can get back on the line.
    uint32_t recovery = 0;
    for (const TrackEdge& edge : graph.edges) {
        if (edge.flags & (PieceFlagBridge | PieceFlagArena)) ++recovery;
    }
    metrics.recoveryAreas = Clamp01(static_cast<float>(recovery) /
                                    std::max(1.0f, static_cast<float>(bridges + arenas + 1) * 0.5f));

    // A respawn anchor: a place the start cannot see, so a kart that comes
    // back there is not shot immediately.
    uint32_t safe = 0;
    uint32_t candidates = 0;
    for (uint32_t i = 0; i < samples.size(); ++i) {
        if (samples[i].edge >= graph.edges.size()) continue;
        if (graph.edges[samples[i].edge].fromNode == 0) continue;
        ++candidates;
        if (!CanSee(index, samples, 0, i)) ++safe;
    }
    metrics.respawnAnchors = candidates > 0 ? Clamp01(static_cast<float>(safe) /
                                                     static_cast<float>(candidates))
                                           : 0.0f;

    // -------------------------------------------------------------------
    // The shape of a race
    // -------------------------------------------------------------------

    const float length = graph.RingLength();
    metrics.difficulty = Clamp01(0.35f * Clamp01(length / 2200.0f) +
                                 0.25f * metrics.verticality +
                                 0.20f * metrics.overtaking +
                                 0.20f * metrics.driftSequences);
    metrics.combat = Clamp01(0.35f * metrics.longSightlines +
                              0.25f * metrics.crossTrackSightlines +
                              0.20f * metrics.overtaking +
                              0.20f * (1.0f - metrics.spawnCamping));

    // -------------------------------------------------------------------
    // The score
    // -------------------------------------------------------------------

    const float good =
        GameplayMetrics::kWeightContinuity * metrics.continuity +
        GameplayMetrics::kWeightAlternateRoutes * metrics.alternateRoutes +
        GameplayMetrics::kWeightOvertaking * metrics.overtaking +
        GameplayMetrics::kWeightDrift * metrics.driftSequences +
        GameplayMetrics::kWeightJumps * metrics.jumpOpportunities +
        GameplayMetrics::kWeightLongSightlines * metrics.longSightlines +
        GameplayMetrics::kWeightCrossSightlines * metrics.crossTrackSightlines +
        GameplayMetrics::kWeightRecovery * metrics.recoveryAreas +
        GameplayMetrics::kWeightRespawn * metrics.respawnAnchors;
    const float bad =
        GameplayMetrics::kWeightSpawnCamping * metrics.spawnCamping +
        GameplayMetrics::kWeightSniperCorridors * metrics.sniperCorridors +
        GameplayMetrics::kWeightDeadEnds * metrics.deadEnds +
        GameplayMetrics::kWeightImpossibleJumps * metrics.impossibleJumps +
        GameplayMetrics::kWeightOverlap * metrics.overlapping;

    // The score is squashed rather than clamped, so that a map which is
    // good at many things and bad at one is still good, and a map which is
    // mediocre at everything is mediocre.
    const float total = good - bad;
    metrics.score = Clamp01(1.0f / (1.0f + std::exp(-(total - 3.0f) * 0.8f)));

    (void)tunnels;
    (void)crossovers;
    (void)totalElevation;
    return metrics;
}

std::string SummarizeMetrics(const GameplayMetrics& metrics) {
    std::ostringstream out;
    out << "score=" << metrics.score << " difficulty=" << metrics.difficulty
        << " combat=" << metrics.combat << " verticality=" << metrics.verticality
        << " continuity=" << metrics.continuity << " routes=" << metrics.alternateRoutes
        << " overtaking=" << metrics.overtaking << " drift=" << metrics.driftSequences
        << " jumps=" << metrics.jumpOpportunities << " sightlines=" << metrics.longSightlines
        << " cross=" << metrics.crossTrackSightlines << " recovery=" << metrics.recoveryAreas
        << " respawn=" << metrics.respawnAnchors << " spawncam=" << metrics.spawnCamping
        << " corridors=" << metrics.sniperCorridors << " deadends=" << metrics.deadEnds
        << " badjumps=" << metrics.impossibleJumps << " overlap=" << metrics.overlapping;
    return out.str();
}

} // namespace kartgib
