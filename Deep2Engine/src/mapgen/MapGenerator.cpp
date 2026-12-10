#include "MapGenerator.hpp"

#include "Archive.hpp"

#include <algorithm>
#include <cmath>
#include <sstream>

namespace kartgib {

namespace {

constexpr double kPi = 3.14159265358979323846;

// The size of the map.
//
// A ring of this length with these widths is a race of a few minutes.
constexpr double kTargetLength = 1750.0;
constexpr double kSamplesPerMetre = 0.5;    // one sample every two metres
constexpr uint32_t kMaxAttempts = 8;
constexpr uint32_t kCheckpoints = 12;

// The size of the behaviour archive.
//
// Sixteen by sixteen is two hundred and fifty-six cells, which is more
// cells than a run of a few hundred candidates can fill and few enough
// that a run of ten thousand candidates fills a good part of it.
constexpr uint32_t kArchiveWidth = 16;
constexpr uint32_t kArchiveHeight = 16;

// The shape of the ring.
//
// A waypoint of the ring, and the piece of road between two of them.
struct Waypoint {
    Vec3 position;
};

// The debug switch.
bool DebugPath() {
    static const bool enabled = std::getenv("KARTGIB_DEBUG_PATH") != nullptr;
    return enabled;
}
double Clamp01(double value) { return value < 0.0 ? 0.0 : (value > 1.0 ? 1.0 : value); }

// The name of the piece that fits a piece of road.
//
// The turn decides the shape of the piece and the recipe decides which of
// the pieces with that shape is used. A turn of nothing is a straight, and
// a straight is a sniper straight when the map is a fighting map, a
// boost strip when the map has boosts in it, and a tunnel when the map
// has cover in it.
PieceType ChoosePiece(const MapRecipe& recipe, Rng& rng, double turn, double length,
                       double elevationDelta, bool isStart, bool isFinish) {
    if (isStart) return PieceType::Start;
    if (isFinish) return PieceType::Finish;

    const double magnitude = std::fabs(turn);

    // A jump needs somewhere to jump from. The piece must be a place
    // where the road is going up or coming down.
    if (std::fabs(elevationDelta) > 2.0 && rng.NextChance(recipe.jumpRate)) {
        return elevationDelta > 0.0 ? PieceType::Ramp : PieceType::Drop;
    }

    if (magnitude < 12.0) {
        if (length > 55.0 && rng.NextChance(recipe.combatRate * 0.5)) {
            return PieceType::SniperStraight;
        }
        if (rng.NextChance(recipe.tunnelRate)) return PieceType::Tunnel;
        if (rng.NextChance(recipe.combatRate * 0.35)) return PieceType::BoostStraight;
        return PieceType::Straight;
    }
    if (magnitude < 48.0) {
        return turn > 0.0 ? PieceType::CornerR : PieceType::CornerL;
    }
    if (magnitude < 78.0) {
        if (rng.NextChance(recipe.combatRate * 0.3)) return PieceType::Chicane;
        return turn > 0.0 ? PieceType::CornerR : PieceType::CornerL;
    }
    if (magnitude < 115.0) {
        return turn > 0.0 ? PieceType::CornerR : PieceType::CornerL;
    }
    return PieceType::Hairpin;
}

// The elevation of the ring at an angle.
//
// The profile is a sum of two waves, so the track climbs and falls over
// the lap, and the climb is somewhere different every time the seed
// changes. The amplitude is the recipe's verticality.
double ElevationAt(double angle, double amplitude, double phaseA, double frequencyA, double phaseB,
                   double frequencyB) {
    const double climb = amplitude * 0.65 * std::sin(angle * frequencyA + phaseA);
    const double roll = amplitude * 0.35 * std::sin(angle * frequencyB + phaseB);
    return climb + roll;
}

// The samples of one piece of road.
//
// The piece is a straight line between two waypoints, with the width the
// piece archetype gives it and the height the profile gives it. The line
// is sampled so that the gameplay pass can look at the shape of the road
// rather than at its ends.
void BuildSamples(const Vec3& from, const Vec3& to, uint32_t& out) {
    const double dx = to.x - from.x;
    const double dz = to.z - from.z;
    const double length = std::sqrt(dx * dx + dz * dz);
    out = static_cast<uint32_t>(std::max(2.0, std::ceil(length * kSamplesPerMetre)));
}

// The point at a distance along a piece.
Vec3 PointAt(const Vec3& from, const Vec3& to, double t) {
    return {from.x + (to.x - from.x) * t, from.y + (to.y - from.y) * t, from.z + (to.z - from.z) * t};
}

Vec3 DirectionAt(const Vec3& from, const Vec3& to) {
    return Normalize({to.x - from.x, to.y - from.y, to.z - from.z});
}

} // namespace

GeneratedMap PackMap(const MapRecipe& recipe, FitnessProfile profile) {
    GeneratedMap result;
    MapRecipe working = recipe;
    working.Sanitize();

    std::string bestWhyNot = "the map was never made";
    float bestScore = -1.0f;

    for (uint32_t attempt = 0; attempt < kMaxAttempts; ++attempt) {
        result.attempts = attempt + 1;

        // The attempt number is part of the seed, so a different attempt
        // is a different map and the sequence of attempts is the same on
        // every machine.
        Rng rng(working.seed, 0xA11CEu + attempt * 7919u);

        // The shape of the circuit.
        //
        // A circuit is a polygon with its corners rounded: the straights
        // between the corners are where a kart can go fast and where a
        // railgun can see down the road, and the corners are where the
        // racing happens.
        //
        // The shape used to be a sum of harmonics on a radius, and it was
        // wrong: a harmonic shape is a smooth curve with no straight in
        // it at all, so every part of it bent and nothing could see
        // anything. A polygon has real straights, and the sight lines
        // come from them.
        const uint32_t vertices = 6 + rng.NextIndex(5);
        const double baseRadius = kTargetLength / (2.0 * kPi) * 1.05;
        const double centreX = rng.NextRange(-160.0, 160.0);
        const double centreZ = rng.NextRange(-160.0, 160.0);

        std::vector<Vec2> polygon;
        polygon.reserve(vertices);
        for (uint32_t v = 0; v < vertices; ++v) {
            const double angle = 2.0 * kPi * static_cast<double>(v) /
                                     static_cast<double>(vertices) +
                                 rng.NextRange(-0.30, 0.30) * (2.0 * kPi / static_cast<double>(vertices));
            const double radius = baseRadius * rng.NextRange(0.70, 1.32);
            polygon.push_back({centreX + radius * std::cos(angle), centreZ + radius * std::sin(angle)});
        }

        // A spike.
        //
        // A vertex pulled in towards the middle of the circuit makes a
        // very sharp corner, and a very sharp corner is a hairpin. A
        // fighting map wants one.
        if (rng.NextChance(working.combatRate * 0.75)) {
            const uint32_t spike = rng.NextIndex(vertices);
            polygon[spike] = {centreX + (polygon[spike].x - centreX) * 0.30,
                              centreZ + (polygon[spike].y - centreZ) * 0.30};
        }

        // The repulsive packer.
        //
        // The shape is packed before the road is cut out of it, so that
        // the optimizer moves the shape and not the road. A shape that
        // folds is unpacked here, and the road that is cut from it
        // afterwards is the road of the unpacked shape.
        //
        // The optimizer is not allowed to make the map invalid: every
        // move is checked against the length and turn constraints, and a
        // move that breaks one of them is rolled back.
        if (working.repulsion) {
            std::vector<Vec3> control;
            control.reserve(polygon.size());
            for (const Vec2& vertex : polygon) {
                control.push_back({vertex.x, 0.0, vertex.y});
            }
            std::vector<RepulsionEdge> edges;
            for (uint32_t v = 0; v < static_cast<uint32_t>(polygon.size()); ++v) {
                edges.push_back({v, (v + 1) % static_cast<uint32_t>(polygon.size())});
            }
            const RepulsionSettings settings;
            result.repulsion = RepulseLoop(control, edges, settings);
            for (size_t v = 0; v < polygon.size() && v < control.size(); ++v) {
                polygon[v] = {control[v].x, control[v].z};
            }
        }

        // The path.
        //
        // The corners are rounded with a circular arc, and the straights
        // between them are straight. The path is closed because the
        // polygon is.
        //
        // The arc is a real arc and not a curve through the corner: a
        // curve through a sharp corner pinches, and the road then turns
        // one way and then the other, which is a chicane where a hairpin
        // was meant to be.
        std::vector<Vec2> path;
        {
            const double pieceLength = std::max(18.0, std::min(70.0, 1300.0 /
                                                                        static_cast<double>(
                                                                            working.targetSegments)));

            // The corners, and how far each one is trimmed back.
            //
            // The trims are worked out for every corner before any of the
            // road is laid, because the straight between two corners runs
            // from the end of one fillet to the start of the next. A
            // straight that ends at the corner itself leaves a gap of one
            // trim, and the road then jumps backwards over itself.
            struct Corner {
                Vec2 in{0.0, 0.0};
                Vec2 out{0.0, 0.0};
                double turn = 0.0;
                double trim = 0.0;
                double inLength = 0.0;
                double outLength = 0.0;
            };
            std::vector<Corner> corners(vertices);
            for (uint32_t v = 0; v < vertices; ++v) {
                const Vec2& previous = polygon[(v + vertices - 1) % vertices];
                const Vec2& current = polygon[v];
                const Vec2& next = polygon[(v + 1) % vertices];

                Corner& corner = corners[v];
                corner.inLength =
                    std::sqrt((current.x - previous.x) * (current.x - previous.x) +
                              (current.y - previous.y) * (current.y - previous.y));
                corner.outLength = std::sqrt((next.x - current.x) * (next.x - current.x) +
                                             (next.y - current.y) * (next.y - current.y));
                corner.in = {corner.inLength > 1e-6 ? (current.x - previous.x) / corner.inLength : 1.0,
                             corner.inLength > 1e-6 ? (current.y - previous.y) / corner.inLength : 0.0};
                corner.out = {corner.outLength > 1e-6 ? (next.x - current.x) / corner.outLength : 1.0,
                              corner.outLength > 1e-6 ? (next.y - current.y) / corner.outLength : 0.0};

                const double cross = corner.in.x * corner.out.y - corner.in.y * corner.out.x;
                const double dot = std::max(
                    -1.0, std::min(1.0, corner.in.x * corner.out.x + corner.in.y * corner.out.y));
                corner.turn = std::atan2(cross, dot);
                corner.trim = std::min(28.0, std::min(corner.inLength, corner.outLength) * 0.45);
            }

            for (uint32_t v = 0; v < vertices; ++v) {
                const Corner& corner = corners[v];
                const Corner& following = corners[(v + 1) % vertices];
                const Vec2& current = polygon[v];
                const Vec2& next = polygon[(v + 1) % vertices];
                const double side = (corner.turn >= 0.0) ? 1.0 : -1.0;

                // The corner itself: an arc from the end of the
                // incoming straight to the start of the outgoing one.
                if (std::fabs(corner.turn) < 0.05) {
                    path.push_back(current);
                } else {
                    const double radius = corner.trim / std::tan(std::fabs(corner.turn) * 0.5);
                    const Vec2 cornerStart{current.x - corner.in.x * corner.trim,
                                          current.y - corner.in.y * corner.trim};
                    const Vec2 cornerEnd{current.x + corner.out.x * corner.trim,
                                         current.y + corner.out.y * corner.trim};
                    const Vec2 normal{-corner.in.y * side, corner.in.x * side};
                    const Vec2 centre{cornerStart.x + normal.x * radius,
                                      cornerStart.y + normal.y * radius};
                    const double startAngle =
                        std::atan2(cornerStart.y - centre.y, cornerStart.x - centre.x);

                    // The arc sweeps through the turn of the corner, and
                    // through no more of it. The arc was built to be
                    // tangent to both straights, so its span is the turn
                    // of the corner exactly.
                    const double sweep = corner.turn;

                    // The arc, in steps small enough that no step of the
                    // road turns more than a corner should.
                    const uint32_t steps = std::max(
                        2u, static_cast<uint32_t>(std::ceil(std::fabs(sweep) / (15.0 * kPi / 180.0))));
                    for (uint32_t step = 1; step <= steps; ++step) {
                        const double angle =
                            startAngle + sweep * static_cast<double>(step) / static_cast<double>(steps);
                        path.push_back({centre.x + radius * std::cos(angle),
                                        centre.y + radius * std::sin(angle)});
                    }
                }

                // The straight that follows the corner.
                //
                // It runs from the end of this fillet to the start of
                // the next one.
                const Vec2 straightStart{current.x + corner.out.x * corner.trim,
                                         current.y + corner.out.y * corner.trim};
                const Vec2 straightEnd{next.x - following.in.x * following.trim,
                                       next.y - following.in.y * following.trim};
                const double straightLength =
                    std::sqrt((straightEnd.x - straightStart.x) * (straightEnd.x - straightStart.x) +
                              (straightEnd.y - straightStart.y) * (straightEnd.y - straightStart.y));
                const uint32_t straightPieces = std::max(
                    1u, static_cast<uint32_t>(std::lround(straightLength / pieceLength)));
                for (uint32_t step = 1; step <= straightPieces; ++step) {
                    const double t = static_cast<double>(step) / static_cast<double>(straightPieces);
                    path.push_back({straightStart.x + (straightEnd.x - straightStart.x) * t,
                                    straightStart.y + (straightEnd.y - straightStart.y) * t});
                }
            }
        }

        // The elevation of the lap.
        //
        // The climb of a circuit is gentle: a lap that rises and falls by
        // twenty metres over two kilometres is a hill, and a lap that
        // rises and falls by fifty is a rollercoaster that no one can see
        // across. The amplitude is the recipe's verticality, and the
        // frequencies are low so that the road is a road and not a wave.
        const double elevationAmplitude = 4.0 + working.verticality * 17.0;
        const double elevationPhaseA = rng.NextRange(0.0, 2.0 * kPi);
        const double elevationFrequencyA = rng.NextRange(1.0, 2.0);
        const double elevationPhaseB = rng.NextRange(0.0, 2.0 * kPi);
        const double elevationFrequencyB = rng.NextRange(3.0, 5.0);

        // The length of the lap, which the elevation is measured against.
        double lapLength = 0.0;
        for (size_t i = 0; i < path.size(); ++i) {
            const Vec2& a = path[i];
            const Vec2& b = path[(i + 1) % path.size()];
            lapLength += std::sqrt((b.x - a.x) * (b.x - a.x) + (b.y - a.y) * (b.y - a.y));
        }

        std::vector<Waypoint> waypoints;
        waypoints.reserve(path.size());
        {
            double travelled = 0.0;
            for (size_t i = 0; i < path.size(); ++i) {
                const Vec2& a = path[i];
                const Vec2& b = path[(i + 1) % path.size()];
                const double step = std::sqrt((b.x - a.x) * (b.x - a.x) + (b.y - a.y) * (b.y - a.y));
                const double angle = 2.0 * kPi * travelled / std::max(1.0, lapLength);
                Waypoint waypoint;
                waypoint.position.x = a.x;
                waypoint.position.z = a.y;
                waypoint.position.y = ElevationAt(angle, elevationAmplitude, elevationPhaseA,
                                                  elevationFrequencyA, elevationPhaseB,
                                                  elevationFrequencyB);
                waypoints.push_back(waypoint);
                travelled += step;
            }
        }
        const uint32_t segments = static_cast<uint32_t>(waypoints.size());

        // The start is put on a straight.
        //
        // A grid that stands in the middle of a corner is a grid nobody
        // can race away from, and the start of a lap is the one place a
        // player looks at the whole circuit from. So the path is turned
        // so that the first piece is the longest straight there is.
        {
            uint32_t bestStart = 0;
            double bestLength = -1.0;
            for (uint32_t i = 0; i < waypoints.size(); ++i) {
                const Vec3& from = waypoints[i].position;
                const Vec3& to = waypoints[(i + 1) % waypoints.size()].position;
                const Vec3& previous = waypoints[(i + waypoints.size() - 1) % waypoints.size()].position;
                const Vec3 incoming = DirectionAt(previous, from);
                const Vec3 outgoing = DirectionAt(from, to);
                const double turn = std::acos(std::max(-1.0, std::min(1.0, Dot(incoming, outgoing)))) *
                                   180.0 / kPi;
                if (turn > 12.0) continue;
                const double length = Length({to.x - from.x, to.y - from.y, to.z - from.z});
                if (length > bestLength) {
                    bestLength = length;
                    bestStart = i;
                }
            }
            if (bestStart != 0) {
                std::rotate(waypoints.begin(), waypoints.begin() + bestStart, waypoints.end());
            }
        }

        // The pieces of the ring.
        //
        // The first piece is the start and the last is the finish, so
        // that the start line and the finish line are where a player
        // expects them.
        TrackGraph graph;
        graph.nodes.resize(segments);
        for (uint32_t i = 0; i < segments; ++i) {
            graph.nodes[i].position = waypoints[i].position;
            graph.nodes[i].isStart = (i == 0);
            graph.nodes[i].isFinish = (i == segments - 1);
        }

        std::vector<PieceType> pieceTypes(segments, PieceType::Straight);
        std::vector<double> segmentTurns(segments, 0.0);
        std::vector<double> segmentLengths(segments, 0.0);
        std::vector<double> segmentDeltas(segments, 0.0);

        for (uint32_t i = 0; i < segments; ++i) {
            const Vec3& from = waypoints[i].position;
            const Vec3& to = waypoints[(i + 1) % segments].position;
            if (DebugPath()) {
                std::fprintf(stderr, "[path] %u at (%.1f, %.1f) length %.2f\n", i, from.x, from.z,
                             Length({to.x - from.x, to.y - from.y, to.z - from.z}));
            }
            const Vec3 incoming = DirectionAt(waypoints[(i + segments - 1) % segments].position, from);
            const Vec3 outgoing = DirectionAt(from, to);
            // The turn of a piece is the turn at the joint it ends at.
            //
            // The road between two waypoints is straight, so the bend of
            // a circuit is in the joint between two pieces and not in
            // the pieces themselves. The piece that ends at a bend is
            // the piece that is the bend.
            const Vec3 next = DirectionAt(to, waypoints[(i + 2) % segments].position);
            const double turnDot = std::max(-1.0, std::min(1.0, Dot(outgoing, next)));
            const double handed = outgoing.x * next.z - outgoing.z * next.x;
            segmentTurns[i] = std::acos(turnDot) * 180.0 / kPi * (handed > 0.0 ? 1.0 : -1.0);
            segmentLengths[i] = Length({to.x - from.x, to.y - from.y, to.z - from.z});
            segmentDeltas[i] = to.y - from.y;
            (void)incoming;
        }


        // The alternate routes.
        //
        // A chord of the ring is a shortcut when it is short enough to be
        // worth taking and far enough from the rest of the track to be a
        // different road.
        struct Shortcut {
            uint32_t from = 0;
            uint32_t to = 0;
        };
        std::vector<Shortcut> shortcuts;
        {
            const uint32_t wanted = static_cast<uint32_t>(std::lround(
                working.shortcutRate * static_cast<double>(segments) * 0.5));
            const uint32_t attemptsLeft = wanted * 20 + 16;
            for (uint32_t tryIndex = 0; tryIndex < attemptsLeft && shortcuts.size() < wanted; ++tryIndex) {
                const uint32_t from = rng.NextIndex(segments);
                const uint32_t span = 2 + rng.NextIndex(std::max(2u, segments / 6));
                const uint32_t to = (from + span) % segments;

                // The chord has to be shorter than the road it replaces.
                const Vec3& a = waypoints[from].position;
                const Vec3& b = waypoints[to].position;
                const double chord = Length({b.x - a.x, b.y - a.y, b.z - a.z});
                double arc = 0.0;
                for (uint32_t step = 0; step < span; ++step) {
                    const Vec3& p = waypoints[(from + step) % segments].position;
                    const Vec3& q = waypoints[(from + step + 1) % segments].position;
                    arc += Length({q.x - p.x, q.y - p.y, q.z - p.z});
                }
                if (chord > arc * 0.80) continue;

                // It has to be away from the rest of the track.
                bool tooClose = false;
                for (uint32_t step = 1; step < span; ++step) {
                    const Vec3& p = waypoints[(from + step) % segments].position;
                    const double dx = p.x - a.x;
                    const double dz = p.z - a.z;
                    const double along = (dx * dx + dz * dz);
                    if (along < 1e-6) continue;
                    const double t = along / (chord * chord);
                    if (t < 0.0 || t > 1.0) continue;
                    const Vec3 closest = PointAt(a, b, t);
                    if (Length({p.x - closest.x, 0.0, p.z - closest.z}) < 22.0) {
                        tooClose = true;
                        break;
                    }
                }
                if (tooClose) continue;

                // It has to be a route that is not already there.
                bool duplicate = false;
                for (const Shortcut& existing : shortcuts) {
                    if ((existing.from == from && existing.to == to) ||
                        (existing.from == to && existing.to == from)) {
                        duplicate = true;
                        break;
                    }
                }
                if (duplicate) continue;

                shortcuts.push_back({from, to});
            }

            // A map that asks for alternate routes has to have one.
            //
            // The chords that are worth taking are found by the rules
            // above, and a circuit with corners in it does not always
            // have one that passes. So the search is widened until there
            // is one, and the widening is a longer chord.
            for (uint32_t widen = 0; shortcuts.empty() && widen < 16 && working.shortcutRate > 0.1f;
                 ++widen) {
                const uint32_t from = rng.NextIndex(segments);
                const uint32_t span = 2 + widen + rng.NextIndex(3);
                const uint32_t to = (from + span) % segments;
                if (span >= segments) continue;

                const Vec3& a = waypoints[from].position;
                const Vec3& b = waypoints[to].position;
                const double chord = Length({b.x - a.x, b.y - a.y, b.z - a.z});
                double arc = 0.0;
                for (uint32_t step = 0; step < span; ++step) {
                    const Vec3& p = waypoints[(from + step) % segments].position;
                    const Vec3& q = waypoints[(from + step + 1) % segments].position;
                    arc += Length({q.x - p.x, q.y - p.y, q.z - p.z});
                }
                if (chord > arc * 0.95) continue;
                shortcuts.push_back({from, to});
            }
        }

        // The pieces of the ring.

        // The first piece is the start and the last is the finish, so
        // that the start line and the finish line are where a player
        // expects them. The name of a piece is the shape of the road,
        // and the alternate routes are placed before the names are
        // given, because a junction is where a fight happens.
        for (uint32_t i = 0; i < segments; ++i) {
            const bool isStart = (i == 0);
            const bool isFinish = (i == segments - 1);
            pieceTypes[i] = ChoosePiece(working, rng, segmentTurns[i], segmentLengths[i],
                                        segmentDeltas[i], isStart, isFinish);
        }

        // An arena at a junction.
        //
        // A place where two ways meet is a place where a fight happens,
        // and a fighting map wants one. The arena is the piece of the
        // main line that the shortcut leaves from.
        for (const Shortcut& shortcut : shortcuts) {
            if (working.combatRate < 0.5 && !rng.NextChance(working.combatRate)) continue;
            if (pieceTypes[shortcut.from] == PieceType::Start ||
                pieceTypes[shortcut.from] == PieceType::Finish) {
                continue;
            }
            pieceTypes[shortcut.from] = PieceType::Arena;
        }

        // The edges.
        for (uint32_t i = 0; i < segments; ++i) {
            const uint32_t next = (i + 1) % segments;
            const PieceArchetype& archetype = Archetype(pieceTypes[i]);

            TrackEdge edge;
            edge.id = static_cast<uint32_t>(graph.edges.size());
            edge.type = pieceTypes[i];
            edge.fromNode = i;
            edge.toNode = next;
            edge.flags = archetype.flags;

            const Vec3& from = waypoints[i].position;
            const Vec3& to = waypoints[next].position;
            uint32_t sampleCount = 0;
            BuildSamples(from, to, sampleCount);
            edge.samples.reserve(sampleCount);
            for (uint32_t s = 0; s < sampleCount; ++s) {
                const double t = static_cast<double>(s) / static_cast<double>(sampleCount - 1);
                TrackSample sample;
                sample.position = PointAt(from, to, t);
                sample.forward = DirectionAt(from, to);
                sample.width = archetype.width;
                sample.elevation = static_cast<float>(sample.position.y);
                edge.samples.push_back(sample);
            }
            edge.length = static_cast<float>(segmentLengths[i]);
            edge.midpoint = PointAt(from, to, 0.5);
            for (const TrackSample& sample : edge.samples) edge.bounds.Extend(sample.position);

            graph.edges.push_back(edge);
            graph.nodes[i].edges.push_back(edge.id);
            graph.nodes[next].edges.push_back(edge.id);
            graph.ringEdges.push_back(edge.id);
        }

        // The sockets.
        //
        // A socket belongs to the joint, not to a piece: it is the place
        // where two pieces meet, and it carries the direction of the road
        // there, which is the tangent of the road at the joint. Two
        // pieces meet when their sockets agree, so the socket of the join
        // is the same number on both sides of it.
        for (uint32_t i = 0; i < segments; ++i) {
            const uint32_t next = (i + 1) % segments;
            TrackEdge& edge = graph.edges[graph.ringEdges[i]];
            TrackEdge& following = graph.edges[graph.ringEdges[next]];

            const Vec3& position = waypoints[next].position;
            const Vec3 incoming = DirectionAt(waypoints[i].position, position);
            const Vec3 outgoing = DirectionAt(position, waypoints[next].position);
            const Vec3 tangent = Normalize({incoming.x + outgoing.x, incoming.y + outgoing.y,
                                            incoming.z + outgoing.z});
            const float width =
                (Archetype(pieceTypes[i]).width + Archetype(pieceTypes[next]).width) * 0.5f;

            edge.out.position = position;
            edge.out.forward = tangent;
            edge.out.width = width;
            edge.out.elevation = static_cast<float>(position.y);

            following.in.position = position;
            following.in.forward = tangent;
            following.in.width = width;
            following.in.elevation = static_cast<float>(position.y);
        }

        // The shortcut edges.
        for (const Shortcut& shortcut : shortcuts) {
            const Vec3& from = waypoints[shortcut.from].position;
            const Vec3& to = waypoints[shortcut.to].position;
            const double chord = Length({to.x - from.x, to.y - from.y, to.z - from.z});

            // Where the shortcut comes closest to the rest of the track.
            //
            // A shortcut that crosses the track goes over it, and the
            // bridge is a bump centred on the crossing, not a lift of the
            // whole chord: a shortcut that rises the whole way would
            // climb into the air at both ends and land in the middle of
            // the road it was meant to cut.
            double closestT = 0.5;
            double closestDistance = 1e30;
            for (uint32_t step = 0; step < segments; ++step) {
                if (step == shortcut.from) continue;
                const Vec3& point = waypoints[step].position;
                const double dx = to.x - from.x;
                const double dz = to.z - from.z;
                const double lengthSquared = dx * dx + dz * dz;
                if (lengthSquared < 1e-6) continue;
                double t = ((point.x - from.x) * dx + (point.z - from.z) * dz) / lengthSquared;
                if (t < 0.02 || t > 0.98) continue;
                const Vec3 closest = PointAt(from, to, t);
                const double distance = Length({point.x - closest.x, 0.0, point.z - closest.z});
                if (distance < closestDistance) {
                    closestDistance = distance;
                    closestT = t;
                }
            }
            const bool crosses = closestDistance < 26.0;
            const double bridgeHeight = crosses ? 8.0 : 0.0;

            const PieceArchetype& archetype = Archetype(PieceType::Shortcut);
            TrackEdge edge;
            edge.id = static_cast<uint32_t>(graph.edges.size());
            edge.type = rng.NextChance(0.25) ? PieceType::BoostStraight : PieceType::Shortcut;
            edge.fromNode = shortcut.from;
            edge.toNode = shortcut.to;
            edge.shortcut = true;
            edge.flags = archetype.flags | (crosses ? PieceFlagCrossover | PieceFlagBridge : 0);

            uint32_t sampleCount = 0;
            BuildSamples(from, to, sampleCount);
            edge.samples.reserve(sampleCount);
            for (uint32_t s = 0; s < sampleCount; ++s) {
                const double t = static_cast<double>(s) / static_cast<double>(sampleCount - 1);
                TrackSample sample;
                sample.position = PointAt(from, to, t);
                // The bridge is a bump over the crossing.
                const double offset = (t - closestT) / 0.13;
                const double lift = bridgeHeight * std::exp(-offset * offset);
                sample.position.y += lift;
                sample.forward = DirectionAt(from, to);
                sample.width = archetype.width;
                sample.elevation = static_cast<float>(sample.position.y);
                edge.samples.push_back(sample);
            }
            edge.length = static_cast<float>(chord);
            edge.in.position = from;
            edge.in.forward = DirectionAt(from, to);
            edge.in.width = archetype.width;
            edge.in.elevation = static_cast<float>(from.y);
            edge.out.position = to;
            edge.out.forward = DirectionAt(from, to);
            edge.out.width = archetype.width;
            edge.out.elevation = static_cast<float>(to.y);
            edge.midpoint = PointAt(from, to, 0.5);
            edge.midpoint.y += bridgeHeight;
            for (const TrackSample& sample : edge.samples) edge.bounds.Extend(sample.position);

            graph.edges.push_back(edge);
            graph.nodes[shortcut.from].edges.push_back(edge.id);
            graph.nodes[shortcut.to].edges.push_back(edge.id);
        }

        // The sockets of the shortcuts.
        //
        // A shortcut joins two nodes of the ring, and the sockets there
        // are the sockets of the ring. The width of the shortcut is
        // narrower than the road it joins, so the socket takes the mean
        // of the two, the way a real road widens into a junction.
        for (size_t s = 0; s < shortcuts.size(); ++s) {
            const Shortcut& shortcut = shortcuts[s];
            const uint32_t edgeId = static_cast<uint32_t>(segments + s);
            TrackEdge& edge = graph.edges[edgeId];
            const uint32_t ringWidth =
                static_cast<uint32_t>(Archetype(pieceTypes[shortcut.from]).width +
                                      Archetype(pieceTypes[shortcut.to]).width) / 2u;
            edge.in.width = static_cast<float>(ringWidth);
            edge.out.width = static_cast<float>(ringWidth);
        }

        // The crossings between the shortcuts.
        //
        // Two shortcuts that cross have to be at different heights, the
        // same way a shortcut that crosses the main line goes over it.
        // The one that is lifted is the one that was made later, so the
        // order the shortcuts were made in decides which goes over.
        for (size_t a = 0; a < shortcuts.size(); ++a) {
            for (size_t b = a + 1; b < shortcuts.size(); ++b) {
                TrackEdge& first = graph.edges[segments + a];
                TrackEdge& second = graph.edges[segments + b];
                double closest = 1e30;
                uint32_t closestIndex = 0;
                for (uint32_t i = 0; i < second.samples.size(); ++i) {
                    for (uint32_t j = 0; j < first.samples.size(); ++j) {
                        const double dx = second.samples[i].position.x - first.samples[j].position.x;
                        const double dz = second.samples[i].position.z - first.samples[j].position.z;
                        const double distance = dx * dx + dz * dz;
                        if (distance < closest) {
                            closest = distance;
                            closestIndex = i;
                        }
                    }
                }
                const double reach = second.samples.front().width * 0.5 + first.samples.front().width * 0.5;
                if (closest >= reach * reach) continue;

                // Lift the second shortcut over the first.
                const double parameter = static_cast<double>(closestIndex) /
                                        static_cast<double>(std::max<size_t>(1, second.samples.size() - 1));
                for (uint32_t i = 0; i < second.samples.size(); ++i) {
                    const double t = static_cast<double>(i) /
                                     static_cast<double>(std::max<size_t>(1, second.samples.size() - 1));
                    const double offset = (t - parameter) / 0.18;
                    const double lift = 12.0 * std::exp(-offset * offset);
                    second.samples[i].position.y += lift;
                    second.samples[i].elevation = static_cast<float>(second.samples[i].position.y);
                }
                second.midpoint.y += 12.0 * std::exp(-((0.5 - parameter) / 0.18) * ((0.5 - parameter) / 0.18));
                for (TrackSample& sample : second.samples) second.bounds.Extend(sample.position);
            }
        }

        // The checkpoints.
        //
        // They are spread around the lap so that a lap is a lap and not
        // one long corner.
        {
            const uint32_t perSegment = std::max(1u, segments / kCheckpoints);
            for (uint32_t i = 0; i < segments; i += perSegment) {
                const TrackEdge& edge = graph.edges[i];
                if (edge.samples.empty()) continue;
                graph.checkpoints.push_back(edge.samples[edge.samples.size() / 2].position);
            }
        }

        for (const TrackEdge& edge : graph.edges) graph.bounds.Extend(edge.bounds.min);
        for (const TrackEdge& edge : graph.edges) graph.bounds.Extend(edge.bounds.max);

        // The check.
        std::string whyNot;
        const bool sound = graph.Validate(whyNot);
        const GameplayMetrics metrics = EvaluateGameplay(graph, working);

        if (sound) {
            // A shape that passes is a candidate. The score is used to
            // choose between the shapes that pass, not to reject a map
            // that works: a map that drives is a map.
            //
            // A shape whose road is in two places at once is not a map,
            // whatever it scores, so it is not a candidate.
            if (metrics.overlapping > 0.0f) {
                bestWhyNot = "two pieces of the map are in the same place";
                continue;
            }
            if (metrics.score > bestScore) {
                bestScore = metrics.score;
                result.graph = graph;
                result.metrics = metrics;
                result.valid = true;
                result.whyNot.clear();
            }
            // A shape that is good enough ends the search. The search is
            // deterministic, so a map is a function of its seed either
            // way.
            if (bestScore >= 0.62f) break;
        } else {
            bestWhyNot = whyNot;
        }
    }

    if (!result.valid) {
        result.whyNot = bestWhyNot;
        return result;
    }

    // The manifest.
    result.graph.hash = result.graph.ComputeHash();
    result.manifest.recipe = working;
    result.manifest.difficulty = result.metrics.difficulty;
    result.manifest.combat = result.metrics.combat;
    result.manifest.verticality = result.metrics.verticality;
    result.manifest.trackHash = result.graph.hash;

    // The measurements.
    //
    // The measurements are written as measurements, and the policy that
    // weighted them is written as a policy. A reader can then tell which
    // of the two a number is, and a future author will not read a
    // weighting as a fact about the map.
    result.fitness = MeasureFitness(result.metrics);
    result.manifest.measurements.clear();
    for (size_t i = 0; i < FitnessVector::kObjectiveCount; ++i) {
        result.manifest.measurements.emplace_back(FitnessVector::kObjectiveNames[i],
                                                  result.fitness.ByName(FitnessVector::kObjectiveNames[i]));
    }
    result.manifest.measurements.emplace_back("difficulty", result.fitness.difficulty);
    result.manifest.measurements.emplace_back("spawn_exposure", result.fitness.spawnExposure);
    result.manifest.measurements.emplace_back("dead_ends", result.fitness.deadEnds);
    result.manifest.measurements.emplace_back("impossible_jumps", result.fitness.impossibleJumps);
    result.manifest.measurements.emplace_back("self_overlap", result.fitness.selfOverlap);

    result.manifest.profile = FitnessProfileName(profile);
    result.manifest.selection = SelectionKindName(SelectionKind::Weighted);
    result.manifest.fightScore = WeightedFitness(result.fitness, profile);

    // The world hash.
    //
    // The world is packed around the track later, and its hash is the
    // hash of the recipe it is packed from: the same recipe always gives
    // the same world, so the world can be stored the same way the track
    // is.
    {
        uint64_t hash = 0xCBF29CE484222325ULL;
        hash = HashMix(hash, working.seed);
        hash = HashMix(hash, static_cast<uint64_t>(working.biome));
        hash = HashMix(hash, static_cast<uint64_t>(working.worldRecipe));
        hash = HashMix(hash, static_cast<uint64_t>(Quantize(working.structureRate, 1000.0)));
        hash = HashMix(hash, result.graph.hash);
        result.manifest.worldHash = hash;
    }

    return result;
}

// A recipe that aims at a behaviour.
//
// ---------------------------------------------------------------------------
// Why the archive needs this
// ---------------------------------------------------------------------------
//
// The archive divides the behaviour space into cells and keeps the best
// map in each one. A cell that is empty stays empty unless a candidate
// lands in it, and a candidate lands in it by accident: the mutations
// wander through the space and the cells that the space does not reach
// are never filled.
//
// So the mutation is aimed. The knobs of the recipe are moved in the
// direction of the behaviour that is wanted, and the map that comes out
// is measured as it is.
//
// The aim is a request and not a guarantee. The knobs of a recipe and
// the objectives of the map that comes from it are connected loosely, and
// the coupling is written down here so that the looseness is visible:
//
//   combat             combatRate and structureRate, and fewer tunnels
//   speed              openness, and longer straights
//   technical          jumpRate, and more pieces to corner in
//   route_diversity    shortcutRate
//   spawn_safety       fewer arenas near the start
//   sightlines         openness, and fewer tunnels
//   verticality        verticality
//
// A child that does not reach the cell it was aimed at is still a
// candidate, and the archive still takes it if it is the best of its own
// cell.
MapRecipe AimRecipe(const MapRecipe& parent, const FitnessVector& current,
                     const FitnessVector& target) {
    MapRecipe aimed = parent;

    const float combat = target.combat - current.combat;
    const float speed = target.speed - current.speed;
    const float technical = target.technical - current.technical;
    const float diversity = target.routeDiversity - current.routeDiversity;
    const float safety = target.spawnSafety - current.spawnSafety;
    const float sightlines = target.sightlines - current.sightlines;
    const float verticality = target.verticality - current.verticality;

    aimed.combatRate = Clamp01(aimed.combatRate + combat * 0.90f + sightlines * 0.30f);
    aimed.structureRate = Clamp01(aimed.structureRate + combat * 0.60f);
    aimed.shortcutRate = Clamp01(aimed.shortcutRate + diversity * 0.90f);
    aimed.openness = Clamp01(aimed.openness + speed * 0.70f + sightlines * 0.40f);
    aimed.jumpRate = Clamp01(aimed.jumpRate + technical * 0.80f);
    aimed.verticality = Clamp01(aimed.verticality + verticality * 1.00f);
    aimed.tunnelRate = Clamp01(aimed.tunnelRate - sightlines * 0.60f - combat * 0.10f);
    aimed.combatRate = Clamp01(aimed.combatRate - safety * 0.25f);

    // The length of the lap follows the speed and the technical demand.
    const int segments = static_cast<int>(aimed.targetSegments) +
                         static_cast<int>(speed * 6.0f) + static_cast<int>(technical * 4.0f);
    aimed.targetSegments = static_cast<uint16_t>(std::max(8, std::min(256, segments)));

    aimed.Sanitize();
    return aimed;
}

const char* MutationKindName(MutationKind kind) {
    switch (kind) {
        case MutationKind::Shortcut: return "shortcut";
        case MutationKind::Arena: return "arena";
        case MutationKind::Elevation: return "elevation";
        case MutationKind::Sightline: return "sightline";
        case MutationKind::Biome: return "biome";
        default: return "unknown";
    }
}

bool ParseMutationKind(const std::string& text, MutationKind& out) {
    for (uint8_t i = 0; i < static_cast<uint8_t>(MutationKind::Count); ++i) {
        const MutationKind kind = static_cast<MutationKind>(i);
        if (text == MutationKindName(kind)) {
            out = kind;
            return true;
        }
    }
    return false;
}

MapRecipe MutateRecipe(const MapRecipe& parent, uint64_t childSeed, MutationKind kind) {
    MapRecipe child = parent;
    child.seed = childSeed;
    Rng rng(childSeed, 0x400u);

    switch (kind) {
        case MutationKind::Shortcut: {
            child.shortcutRate = static_cast<float>(Clamp01(parent.shortcutRate + rng.NextSigned() * 0.35));
            const int segments = static_cast<int>(parent.targetSegments) +
                                static_cast<int>(rng.NextIndex(9)) - 4;
            child.targetSegments = static_cast<uint16_t>(std::max(8, std::min(256, segments)));
            break;
        }
        case MutationKind::Arena:
            child.combatRate = static_cast<float>(Clamp01(parent.combatRate + rng.NextSigned() * 0.30));
            child.structureRate = static_cast<float>(Clamp01(parent.structureRate + rng.NextSigned() * 0.25));
            break;
        case MutationKind::Elevation:
            child.verticality = static_cast<float>(Clamp01(parent.verticality + rng.NextSigned() * 0.35));
            break;
        case MutationKind::Sightline:
            child.combatRate = static_cast<float>(Clamp01(parent.combatRate + rng.NextSigned() * 0.25));
            child.tunnelRate = static_cast<float>(Clamp01(parent.tunnelRate + rng.NextSigned() * 0.30));
            child.openness = static_cast<float>(Clamp01(parent.openness + rng.NextSigned() * 0.30));
            break;
        case MutationKind::Biome:
            child.biome = static_cast<Biome>(rng.NextIndex(6));
            child.worldRecipe = static_cast<WorldRecipe>(rng.NextIndex(4));
            break;
        default:
            break;
    }
    child.Sanitize();
    return child;
}

MapRecipe MutateRecipe(const MapRecipe& parent, uint64_t childSeed) {
    const MutationKind kinds[] = {MutationKind::Shortcut, MutationKind::Arena,
                                  MutationKind::Elevation, MutationKind::Sightline,
                                  MutationKind::Biome};
    Rng chooser(childSeed, 0x5E1EC7u);
    return MutateRecipe(parent, childSeed, kinds[chooser.NextIndex(5)]);
}

EvolutionResult EvolveMaps(const MapRecipe& root, uint32_t candidateCount, uint32_t keepCount,
                            uint32_t generations, FitnessProfile profile,
                            SelectionKind selection) {
    EvolutionResult result;
    result.profile = profile;
    result.selection = selection;
    if (candidateCount == 0) return result;
    if (keepCount == 0) keepCount = 1;

    // The score of a map under the policy.
    //
    // The policy is the only thing that decides which map is better. The
    // map itself does not change when the policy does, so the same seed
    // makes the same map under every policy.
    const ProfileWeights& weights = Weights(profile);
    auto scoreOf = [&weights](const GeneratedMap& map) {
        if (!map.valid) return 0.0f;
        return WeightedFitness(map.fitness, weights);
    };

    // The seed of a child.
    //
    // The seed of a child is a function of the seed of its parent, the
    // generation and the place of the parent in the population, so the
    // children of a run are the same in every run.
    auto childSeedOf = [](uint64_t parentSeed, uint32_t generation, uint32_t index) {
        uint64_t hash = parentSeed ^ (generation * 0x9E3779B97F4A7C15ULL);
        hash = HashMix(hash, index);
        return hash ? hash : 1ULL;
    };

    // -------------------------------------------------------------------
    // The archive
    // -------------------------------------------------------------------
    //
    // The archive is a different kind of population. It is a grid of
    // cells, and a candidate competes only with the incumbent of its own
    // cell. Every generation, every elite produces a child, and the
    // children are offered to the archive.
    if (selection == SelectionKind::MapElites) {
        std::shared_ptr<MapElitesArchive> archive = std::make_shared<MapElitesArchive>(
            kArchiveWidth, kArchiveHeight, BehaviourSpaceFor(profile), profile);

        // The maps that have been packed, so that the elites can be
        // handed back without packing them again.
        std::vector<GeneratedMap> packed;
        const GeneratedMap first = PackMap(root, profile);
        packed.push_back(first);
        archive->Offer(first, 0);
        result.candidates = 1;

        for (uint32_t generation = 0; generation < generations; ++generation) {
            result.generations = generation + 1;

            // The children of the elites.
            //
            // The budget is shared out over the generations that are
            // left, so that the archive spends the same number of
            // candidates as the two controls. A comparison of the three
            // is only a comparison if they were given the same work.
            const uint32_t remaining = candidateCount > result.candidates
                                           ? candidateCount - result.candidates
                                           : 0;
            const uint32_t generationsLeft = generations - generation;
            uint32_t children = (remaining + generationsLeft - 1) / generationsLeft;
            if (children == 0) children = 1;

            const std::vector<const ArchiveElite*> elites = archive->Ranked();
            if (elites.empty()) break;

            // The empty cells are what the search aims at.
            //
            // A child that is aimed at an empty cell is a request for a
            // map that has a behaviour nobody has found yet, and the
            // request is made through the recipe: the knobs are moved in
            // the direction of the cell, and the map that comes out is
            // measured as it is.
            std::vector<uint32_t> empty = archive->EmptyCells();
            uint32_t emptyCursor = 0;

            for (uint32_t i = 0; i < children && result.candidates < candidateCount; ++i) {
                const ArchiveElite* parent = elites[i % elites.size()];
                const uint64_t childSeed =
                    childSeedOf(parent->seed, generation, i);

                // The mutation first, and the aim after it, so that the
                // aim is the last word on the recipe.
                MapRecipe childRecipe = MutateRecipe(parent->recipe, childSeed);
                if (emptyCursor < empty.size()) {
                    const uint32_t cell = empty[emptyCursor++];
                    float first = 0.0f;
                    float second = 0.0f;
                    archive->CellBehaviour(cell, first, second);
                    FitnessVector target = parent->fitness;
                    target.Set(archive->Space().first, first);
                    target.Set(archive->Space().second, second);
                    childRecipe = AimRecipe(childRecipe, parent->fitness, target);
                }

                GeneratedMap childMap = PackMap(childRecipe, profile);
                ++result.candidates;
                packed.push_back(childMap);
                archive->Offer(childMap, result.generations);
            }
        }

        // The elites, best first.
        //
        // The map of an elite is the map that was packed from its seed.
        const std::vector<const ArchiveElite*> ranked = archive->Ranked();
        for (const ArchiveElite* elite : ranked) {
            for (const GeneratedMap& map : packed) {
                if (map.manifest.recipe.seed == elite->seed && map.valid) {
                    result.kept.push_back(map);
                    break;
                }
            }
        }
        if (result.kept.size() > keepCount) result.kept.resize(keepCount);

        result.archive = archive;
        result.bestScore = archive->BestQuality();
        return result;
    }

    // -------------------------------------------------------------------
    // The population
    // -------------------------------------------------------------------
    //
    // The two other selections are the controls for the archive: they
    // answer what the best map is and what the trade-offs are, and they
    // run on the same candidates and the same budget.
    std::vector<GeneratedMap> population;
    population.push_back(PackMap(root, profile));
    result.candidates = 1;

    for (uint32_t generation = 0; generation < generations; ++generation) {
        result.generations = generation + 1;

        // The parents are the ones that were kept.
        std::vector<uint32_t> order;
        for (uint32_t i = 0; i < population.size(); ++i) order.push_back(i);
        std::stable_sort(order.begin(), order.end(), [&](uint32_t a, uint32_t b) {
            return scoreOf(population[a]) > scoreOf(population[b]);
        });
        if (order.size() > keepCount) order.resize(keepCount);

        // The children.
        const uint32_t wanted = candidateCount - result.candidates;
        for (uint32_t i = 0; i < wanted; ++i) {
            const uint32_t parent = order[i % order.size()];
            const uint64_t childSeed = childSeedOf(population[parent].manifest.recipe.seed,
                                                    generation, i);
            const MapRecipe child = MutateRecipe(population[parent].manifest.recipe, childSeed);
            GeneratedMap packed = PackMap(child, profile);
            if (!packed.valid) {
                packed.manifest.recipe = child;
            }
            population.push_back(packed);
            ++result.candidates;
        }

        // The ones that are kept.
        std::stable_sort(population.begin(), population.end(),
                         [&](const GeneratedMap& a, const GeneratedMap& b) {
                             return scoreOf(a) > scoreOf(b);
                         });

        if (selection == SelectionKind::Pareto) {
            std::vector<FitnessVector> fitness;
            fitness.reserve(population.size());
            for (const GeneratedMap& map : population) fitness.push_back(map.fitness);
            const std::vector<uint32_t> front = ParetoFront(fitness);
            result.paretoFront = front;

            std::vector<GeneratedMap> kept;
            kept.reserve(front.size());
            for (uint32_t index : front) kept.push_back(population[index]);
            if (kept.size() > keepCount) kept.resize(keepCount);
            population.swap(kept);
        } else if (population.size() > keepCount) {
            population.resize(keepCount);
        }
    }

    std::stable_sort(population.begin(), population.end(),
                     [&](const GeneratedMap& a, const GeneratedMap& b) {
                         return scoreOf(a) > scoreOf(b);
                     });
    result.kept = population;
    if (!result.kept.empty()) result.bestScore = scoreOf(result.kept.front());
    return result;
}
ObjectiveSpread MeasureSpread(uint32_t seedCount, FitnessProfile profile) {
    ObjectiveSpread spread;
    for (size_t i = 0; i < FitnessVector::kObjectiveCount; ++i) {
        spread.minimum[i] = 1.0f;
        spread.maximum[i] = 0.0f;
    }

    for (uint32_t seed = 1; seed <= seedCount; ++seed) {
        MapRecipe recipe;
        recipe.seed = seed;
        recipe.targetSegments = 24;
        recipe.shortcutRate = 0.35f;
        recipe.tunnelRate = 0.15f;
        recipe.jumpRate = 0.20f;
        recipe.combatRate = 0.70f;
        recipe.structureRate = 0.50f;
        recipe.verticality = 0.55f;
        recipe.Sanitize();

        const GeneratedMap map = PackMap(recipe, profile);
        if (!map.valid) continue;
        ++spread.maps;
        for (size_t i = 0; i < FitnessVector::kObjectiveCount; ++i) {
            const float value = map.fitness.ByName(FitnessVector::kObjectiveNames[i]);
            spread.minimum[i] = std::min(spread.minimum[i], value);
            spread.maximum[i] = std::max(spread.maximum[i], value);
            spread.mean[i] += value;
        }
    }

    if (spread.maps > 0) {
        for (size_t i = 0; i < FitnessVector::kObjectiveCount; ++i) {
            spread.mean[i] /= static_cast<float>(spread.maps);
        }
    }
    return spread;
}

} // namespace kartgib
