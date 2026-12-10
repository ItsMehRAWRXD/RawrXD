#pragma once

// The pieces.
//
// A track is made of pieces, and a piece is a piece of road with a shape,
// a width, a speed, a danger and a set of sockets that another piece can
// be attached to. The library here is first party: every piece is
// described here, in this tree, and nothing is loaded from a file.
//
// ---------------------------------------------------------------------------
// The sockets
// ---------------------------------------------------------------------------
//
// A socket is where one piece meets another. It carries the position of
// the join, the direction of travel through it, the width of the road
// there, and the height of the road there.
//
// Two pieces can be joined when their sockets agree: the widths have to
// match, the heights have to match, and the directions have to point the
// same way. The generator only ever joins pieces whose sockets agree, so
// a graph that is built is a graph that can be driven.

#include "MapTypes.hpp"

#include <cstdint>
#include <string>

namespace kartgib {

// The pieces of the library.
enum class PieceType : uint8_t {
    Start = 0,
    Straight,
    CornerL,
    CornerR,
    Hairpin,
    Chicane,
    Ramp,
    Drop,
    Bridge,
    Tunnel,
    Crossover,
    SniperStraight,
    Arena,
    Shortcut,
    BoostStraight,
    Finish,
    Count
};

const char* PieceTypeName(PieceType type);
bool ParsePieceType(const std::string& text, PieceType& out);

// What a piece is, in a way the gameplay pass can read.
enum PieceFlag : uint32_t {
    PieceFlagNone = 0,
    PieceFlagStart = 1u << 0,
    PieceFlagFinish = 1u << 1,
    PieceFlagCovered = 1u << 2,   // a tunnel: no sightlines through it
    PieceFlagJump = 1u << 3,      // a ramp: the kart leaves the ground
    PieceFlagDrop = 1u << 4,      // a drop: the kart falls
    PieceFlagBoost = 1u << 5,     // a boost strip
    PieceFlagArena = 1u << 6,     // a wide place to fight in
    PieceFlagShortcut = 1u << 7,  // an alternate route
    PieceFlagBridge = 1u << 8,    // a bridge: open on both sides
    PieceFlagSniper = 1u << 9,    // a long straight with a sightline
    PieceFlagCrossover = 1u << 10,// the road passes over itself
    PieceFlagOpen = 1u << 11,     // no cover on the sides
};

// A join between two pieces.
struct TrackSocket {
    Vec3 position;
    Vec3 forward = {0.0, 0.0, 1.0};
    float width = 0.0f;
    float elevation = 0.0f;

    bool CanJoin(const TrackSocket& other, float widthTolerance = 0.6f,
                 float elevationTolerance = 1.5f) const;
};

// What a piece of the library is like.
//
// The turn is the angle the road turns through, in degrees, and the sign
// is the direction: negative is to the left, positive is to the right.
struct PieceArchetype {
    PieceType type = PieceType::Straight;
    const char* name = "STRAIGHT";
    float length = 40.0f;        // metres
    float width = 12.0f;         // metres
    float turn = 0.0f;           // degrees
    float tolerance = 8.0f;      // how close a road shape must be to fit
    float elevationDelta = 0.0f; // metres of climb over the piece
    float danger = 0.0f;         // how likely a fight is here
    float speed = 0.0f;          // how fast the piece can be taken
    float visibility = 0.0f;     // how far one can see along it
    float verticality = 0.0f;    // how much the piece climbs
    uint32_t flags = PieceFlagNone;
};

// The library.
const PieceArchetype& Archetype(PieceType type);

// A piece, placed.
struct TrackPiece {
    PieceType type = PieceType::Straight;
    TrackSocket in;
    TrackSocket out[3];
    uint32_t outCount = 1;
    Aabb bounds;
    float danger = 0.0f;
    float speed = 0.0f;
    float visibility = 0.0f;
    float verticality = 0.0f;
    uint32_t flags = PieceFlagNone;
};

} // namespace kartgib
