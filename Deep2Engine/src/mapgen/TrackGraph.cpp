#include "TrackGraph.hpp"

#include <algorithm>
#include <cmath>
#include <unordered_map>
#include <unordered_set>

namespace kartgib {

namespace {

// The clearance two pieces of road need between them before they are
// counted as overlapping. Below this, a kart cannot fit between them.
constexpr double kOverlapClearance = 2.0;

// A segment in the horizontal plane.
struct FlatSegment {
    double ax = 0.0, az = 0.0;
    double bx = 0.0, bz = 0.0;
    double ay = 0.0, by = 0.0;   // heights at the ends
    uint32_t edge = 0;
    uint32_t index = 0;          // the sample index of the first end
};

// Whether two segments cross in the horizontal plane.
//
// The heights are checked by the caller: two pieces of road that cross at
// different heights are a bridge, and a bridge is allowed.
bool Crosses(const FlatSegment& a, const FlatSegment& b, double& heightA, double& heightB) {
    const double r1x = a.bx - a.ax, r1z = a.bz - a.az;
    const double r2x = b.bx - b.ax, r2z = b.bz - b.az;
    const double denominator = r1x * r2z - r1z * r2x;
    if (std::fabs(denominator) < 1e-9) return false;

    const double sx = b.ax - a.ax, sz = b.az - a.az;
    const double t = (sx * r2z - sz * r2x) / denominator;
    const double u = (sx * r1z - sz * r1x) / denominator;
    if (t < 0.0 || t > 1.0 || u < 0.0 || u > 1.0) return false;

    heightA = a.ay + (a.by - a.ay) * t;
    heightB = b.ay + (b.by - b.ay) * u;
    return true;
}

} // namespace

float TrackGraph::RingLength() const {
    float total = 0.0f;
    for (uint32_t edgeId : ringEdges) {
        if (edgeId < edges.size()) total += edges[edgeId].length;
    }
    return total;
}

uint64_t TrackGraph::ComputeHash() const {
    uint64_t digest = 0xCBF29CE484222325ULL;
    digest = HashMix(digest, nodes.size());
    digest = HashMix(digest, edges.size());
    digest = HashMix(digest, ringEdges.size());
    for (const TrackEdge& edge : edges) {
        digest = HashMix(digest, static_cast<uint64_t>(edge.type));
        digest = HashMix(digest, edge.flags);
        digest = HashMix(digest, edge.fromNode);
        digest = HashMix(digest, edge.toNode);
        digest = HashMix(digest, edge.samples.size());
        for (const TrackSample& sample : edge.samples) {
            digest = HashPoint(digest, sample.position);
            digest = HashMix(digest, static_cast<uint64_t>(Quantize(sample.width, 8.0)));
        }
    }
    return digest;
}

uint32_t TrackGraph::NearestSample(const Vec3& point) const {
    uint32_t best = 0;
    double bestDistance = 1e30;
    uint32_t index = 0;
    for (uint32_t edgeId : ringEdges) {
        if (edgeId >= edges.size()) continue;
        const TrackEdge& edge = edges[edgeId];
        for (const TrackSample& sample : edge.samples) {
            const double dx = sample.position.x - point.x;
            const double dz = sample.position.z - point.z;
            const double distance = dx * dx + dz * dz;
            if (distance < bestDistance) {
                bestDistance = distance;
                best = index;
            }
            ++index;
        }
    }
    return best;
}

bool TrackGraph::Validate(std::string& whyNot) const {
    whyNot.clear();
    if (nodes.empty() || edges.empty()) {
        whyNot = "the map has no geometry";
        return false;
    }

    // The ring has to be a closed loop.
    if (ringEdges.empty()) {
        whyNot = "the map has no main line";
        return false;
    }
    uint32_t node = 0;
    uint32_t previous = 0;
    for (uint32_t edgeId : ringEdges) {
        if (edgeId >= edges.size()) {
            whyNot = "the main line names an edge that is not there";
            return false;
        }
        const TrackEdge& edge = edges[edgeId];
        if (edge.fromNode != previous) {
            whyNot = "the main line is broken: edge " + std::to_string(edgeId) +
                     " starts at node " + std::to_string(edge.fromNode) + " and not at node " +
                     std::to_string(previous);
            return false;
        }
        previous = edge.toNode;
        node = edge.toNode;
        if (edge.samples.size() < 2) {
            whyNot = "edge " + std::to_string(edgeId) + " has no line to drive";
            return false;
        }
    }
    if (node != 0) {
        whyNot = "the main line does not come back to the start";
        return false;
    }

    // Every node has to be reachable from the start.
    std::vector<bool> visited(nodes.size(), false);
    std::vector<uint32_t> stack{0};
    visited[0] = true;
    while (!stack.empty()) {
        const uint32_t current = stack.back();
        stack.pop_back();
        for (uint32_t edgeId : nodes[current].edges) {
            if (edgeId >= edges.size()) continue;
            const TrackEdge& edge = edges[edgeId];
            const uint32_t other = (edge.fromNode == current) ? edge.toNode : edge.fromNode;
            if (!visited[other]) {
                visited[other] = true;
                stack.push_back(other);
            }
        }
    }
    for (size_t i = 0; i < nodes.size(); ++i) {
        if (!visited[i]) {
            whyNot = "node " + std::to_string(i) + " cannot be reached from the start";
            return false;
        }
        if (nodes[i].edges.size() < 2) {
            whyNot = "node " + std::to_string(i) + " is a dead end";
            return false;
        }
    }

    // The sockets of the main line have to agree with each other.
    for (size_t i = 0; i < ringEdges.size(); ++i) {
        const TrackEdge& edge = edges[ringEdges[i]];
        const TrackEdge& next = edges[ringEdges[(i + 1) % ringEdges.size()]];
        if (!edge.out.CanJoin(next.in)) {
            whyNot = "the pieces at node " + std::to_string(edge.toNode) + " do not join";
            return false;
        }
    }

    // No two pieces of road may overlap.
    std::vector<FlatSegment> segments;
    for (uint32_t edgeId : ringEdges) {
        const TrackEdge& edge = edges[edgeId];
        for (size_t i = 0; i + 1 < edge.samples.size(); ++i) {
            FlatSegment segment;
            segment.ax = edge.samples[i].position.x;
            segment.az = edge.samples[i].position.z;
            segment.ay = edge.samples[i].position.y;
            segment.bx = edge.samples[i + 1].position.x;
            segment.bz = edge.samples[i + 1].position.z;
            segment.by = edge.samples[i + 1].position.y;
            segment.edge = edgeId;
            segment.index = static_cast<uint32_t>(i);
            segments.push_back(segment);
        }
    }
    for (size_t i = 0; i < segments.size(); ++i) {
        for (size_t j = i + 1; j < segments.size(); ++j) {
            // Pieces that meet at a node are not an overlap.
            if (segments[i].edge == segments[j].edge) continue;
            const uint32_t edgeA = segments[i].edge;
            const uint32_t edgeB = segments[j].edge;
            if (edges[edgeA].toNode == edges[edgeB].fromNode ||
                edges[edgeB].toNode == edges[edgeA].fromNode) {
                continue;
            }
            double heightA = 0.0, heightB = 0.0;
            if (!Crosses(segments[i], segments[j], heightA, heightB)) continue;
            if (std::fabs(heightA - heightB) < kOverlapClearance) {
                whyNot = "two pieces of the main line overlap";
                return false;
            }
        }
    }

    return true;
}

// ---------------------------------------------------------------------------
// The index
// ---------------------------------------------------------------------------

void SampleIndex::Build(const TrackGraph& source) {
    this->graph = &source;
    m_buckets.clear();

    // The samples are put into the cells they lie in. The cell of a
    // sample is the cell of its position, and a query walks the cells
    // around the point it is asked about.
    uint32_t index = 0;
    for (const TrackEdge& edge : source.edges) {
        for (const TrackSample& sample : edge.samples) {
            const int64_t cx = static_cast<int64_t>(std::floor(sample.position.x / kCellSize));
            const int64_t cz = static_cast<int64_t>(std::floor(sample.position.z / kCellSize));
            m_buckets[CellKey(cx, cz)].push_back(index);
            ++index;
        }
    }
}

uint32_t SampleIndex::Count() const {
    uint32_t total = 0;
    for (const auto& entry : m_buckets) {
        total += static_cast<uint32_t>(entry.second.size());
    }
    return total;
}

void SampleIndex::Query(const Vec3& center, double radius, std::vector<uint32_t>& out) const {
    out.clear();
    if (!graph) return;
    const int64_t cx0 = static_cast<int64_t>(std::floor((center.x - radius) / kCellSize));
    const int64_t cx1 = static_cast<int64_t>(std::floor((center.x + radius) / kCellSize));
    const int64_t cz0 = static_cast<int64_t>(std::floor((center.z - radius) / kCellSize));
    const int64_t cz1 = static_cast<int64_t>(std::floor((center.z + radius) / kCellSize));
    for (int64_t cz = cz0; cz <= cz1; ++cz) {
        for (int64_t cx = cx0; cx <= cx1; ++cx) {
            const auto found = m_buckets.find(CellKey(cx, cz));
            if (found == m_buckets.end()) continue;
            for (uint32_t index : found->second) out.push_back(index);
        }
    }
}

} // namespace kartgib
