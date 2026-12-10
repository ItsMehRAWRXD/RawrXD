#include "TrackPiece.hpp"

#include <cmath>

namespace kartgib {

namespace {

struct PieceEntry {
    PieceArchetype archetype;
};

const PieceEntry kLibrary[] = {
    {{PieceType::Start, "START", 60.0f, 18.0f, 0.0f, 4.0f, 0.0f, 0.15f, 0.35f, 0.70f, 0.0f,
      PieceFlagStart | PieceFlagOpen}},
    {{PieceType::Straight, "STRAIGHT", 48.0f, 12.0f, 0.0f, 10.0f, 0.0f, 0.05f, 0.85f, 0.55f, 0.0f,
      PieceFlagNone}},
    {{PieceType::CornerL, "CORNER_L", 36.0f, 11.0f, -55.0f, 14.0f, 0.0f, 0.20f, 0.60f, 0.40f, 0.05f,
      PieceFlagNone}},
    {{PieceType::CornerR, "CORNER_R", 36.0f, 11.0f, 55.0f, 14.0f, 0.0f, 0.20f, 0.60f, 0.40f, 0.05f,
      PieceFlagNone}},
    {{PieceType::Hairpin, "HAIRPIN", 26.0f, 13.0f, 135.0f, 22.0f, 0.0f, 0.30f, 0.25f, 0.35f, 0.05f,
      PieceFlagNone}},
    {{PieceType::Chicane, "CHICANE", 34.0f, 10.0f, 40.0f, 26.0f, 0.0f, 0.35f, 0.55f, 0.35f, 0.05f,
      PieceFlagNone}},
    {{PieceType::Ramp, "RAMP", 28.0f, 11.0f, 0.0f, 12.0f, 6.0f, 0.40f, 0.80f, 0.60f, 0.45f,
      PieceFlagJump}},
    {{PieceType::Drop, "DROP", 24.0f, 12.0f, 0.0f, 12.0f, -6.0f, 0.35f, 0.75f, 0.60f, 0.40f,
      PieceFlagDrop}},
    {{PieceType::Bridge, "BRIDGE", 44.0f, 11.0f, 0.0f, 10.0f, 2.0f, 0.30f, 0.80f, 0.85f, 0.30f,
      PieceFlagBridge | PieceFlagOpen}},
    {{PieceType::Tunnel, "TUNNEL", 52.0f, 12.0f, 0.0f, 10.0f, 0.0f, 0.55f, 0.70f, 0.05f, 0.0f,
      PieceFlagCovered}},
    {{PieceType::Crossover, "CROSSOVER", 40.0f, 12.0f, 0.0f, 16.0f, 0.0f, 0.45f, 0.65f, 0.80f, 0.15f,
      PieceFlagCrossover | PieceFlagOpen}},
    {{PieceType::SniperStraight, "SNIPER_STRAIGHT", 78.0f, 10.0f, 0.0f, 9.0f, 0.0f, 0.60f, 0.80f, 1.00f,
      0.0f, PieceFlagSniper | PieceFlagOpen}},
    {{PieceType::Arena, "ARENA", 64.0f, 18.0f, 0.0f, 30.0f, 0.0f, 0.70f, 0.40f, 0.75f, 0.0f,
      PieceFlagArena | PieceFlagOpen}},
    {{PieceType::Shortcut, "SHORTCUT", 58.0f, 9.0f, 0.0f, 18.0f, -1.5f, 0.50f, 0.85f, 0.45f, 0.20f,
      PieceFlagShortcut}},
    {{PieceType::BoostStraight, "BOOST_STRAIGHT", 46.0f, 12.0f, 0.0f, 10.0f, 0.0f, 0.20f, 1.00f, 0.50f,
      0.0f, PieceFlagBoost | PieceFlagOpen}},
    {{PieceType::Finish, "FINISH", 60.0f, 18.0f, 0.0f, 4.0f, 0.0f, 0.10f, 0.75f, 0.70f, 0.0f,
      PieceFlagFinish | PieceFlagOpen}},
};

static_assert(sizeof(kLibrary) / sizeof(kLibrary[0]) == static_cast<size_t>(PieceType::Count),
              "the library must describe every piece");

} // namespace

const char* PieceTypeName(PieceType type) {
    const size_t index = static_cast<size_t>(type);
    if (index >= sizeof(kLibrary) / sizeof(kLibrary[0])) return "UNKNOWN";
    return kLibrary[index].archetype.name;
}

bool ParsePieceType(const std::string& text, PieceType& out) {
    std::string wanted = text;
    for (char& c : wanted) {
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    }
    for (size_t i = 0; i < sizeof(kLibrary) / sizeof(kLibrary[0]); ++i) {
        if (wanted == kLibrary[i].archetype.name) {
            out = kLibrary[i].archetype.type;
            return true;
        }
    }
    return false;
}

bool TrackSocket::CanJoin(const TrackSocket& other, float widthTolerance,
                           float elevationTolerance) const {
    if (std::fabs(width - other.width) > widthTolerance) return false;
    if (std::fabs(elevation - other.elevation) > elevationTolerance) return false;
    // The two directions have to point the same way for the road to run on
    // without a kink.
    return Dot(Normalize(forward), Normalize(other.forward)) > 0.92;
}

const PieceArchetype& Archetype(PieceType type) {
    const size_t index = static_cast<size_t>(type);
    if (index >= sizeof(kLibrary) / sizeof(kLibrary[0])) return kLibrary[0].archetype;
    return kLibrary[index].archetype;
}

} // namespace kartgib
