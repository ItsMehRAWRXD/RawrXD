#pragma once

// The track graph.
//
// A map is a graph of pieces. The nodes are the joins and the edges are
// the pieces, and every edge carries the line that a kart drives: a
// polyline of samples, each with a position, a direction, a width and a
// height.
//
// The graph is the part of the map that is raced. The scenery is packed
// around it afterwards, and the scenery never changes the graph. That is
// the inversion: the gameplay topology comes first and the world is
// decoration around it.
//
// ---------------------------------------------------------------------------
// The structure
// ---------------------------------------------------------------------------
//
// The main line is a closed ring of edges. Alternate routes are extra
// edges that join two nodes of the ring that are not neighbours, and they
// are what makes a map worth playing twice: two ways to the same corner
// means overtaking, means a shortcut that can be guarded, means a place
// where a fight can happen that did not have to be staged.

#include "MapTypes.hpp"
#include "TrackPiece.hpp"

#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace kartgib {

// One point of the driving line.
struct TrackSample {
    Vec3 position;
    Vec3 forward = {0.0, 0.0, 1.0};
    float width = 12.0f;
    float elevation = 0.0f;
};

// A piece of the map, placed.
struct TrackEdge {
    uint32_t id = 0;
    PieceType type = PieceType::Straight;
    uint32_t fromNode = 0;
    uint32_t toNode = 0;

    std::vector<TrackSample> samples;
    float length = 0.0f;
    bool shortcut = false;

    uint32_t flags = PieceFlagNone;
    Aabb bounds;
    Vec3 midpoint;

    // The sockets of the placed piece.
    TrackSocket in;
    TrackSocket out;
};

// A join.
struct TrackNode {
    Vec3 position;
    Vec3 forward = {0.0, 0.0, 1.0};
    std::vector<uint32_t> edges;
    bool isStart = false;
    bool isFinish = false;
};

// The map's racing surface.
struct TrackGraph {
    std::vector<TrackNode> nodes;
    std::vector<TrackEdge> edges;

    // The checkpoints, in the order a lap passes them.
    std::vector<Vec3> checkpoints;

    Aabb bounds;
    uint64_t hash = 0;

    // The edges of the main ring, in order.
    std::vector<uint32_t> ringEdges;

    // The structural check.
    //
    // A map that does not pass this is not a map: the ring has to be
    // closed, every node has to be reachable from the start, no node may
    // be a dead end, and no two pieces of the ring may overlap.
    bool Validate(std::string& whyNot) const;

    // The hash of the map's racing surface.
    uint64_t ComputeHash() const;

    // The total length of the main line.
    float RingLength() const;

    // The sample index of the nearest sample to a point, over the main
    // line. Used by the queries that need a place on the track.
    uint32_t NearestSample(const Vec3& point) const;
};

// A grid over the samples, so that a query does not walk the whole map.
//
// The map is a few thousand samples, so a query that walks all of them is
// not slow enough to matter. The index is here because the sightline
// queries ask the same question many times, and a map that grows should
// not make them grow with it.
class SampleIndex {
public:
    void Build(const TrackGraph& graph);

    // The samples within a radius of a point.
    void Query(const Vec3& center, double radius, std::vector<uint32_t>& out) const;

    // How many samples the index holds.
    //
    // The count is the sum of the sizes of the cells, and it is the
    // number of samples that a query somewhere in the map would find.
    uint32_t Count() const;

    const TrackGraph* graph = nullptr;

private:
    static constexpr double kCellSize = 24.0;

    // The key of a cell. The two coordinates are packed into one number so
    // that a cell is a hash key and not a pair.
    static int64_t CellKey(int64_t x, int64_t z) { return (x << 32) ^ (z * 0x9E3779B1ULL); }

    std::unordered_map<int64_t, std::vector<uint32_t>> m_buckets;
};

} // namespace kartgib
