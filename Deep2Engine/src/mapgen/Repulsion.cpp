#include "Repulsion.hpp"

#include "TrackGraph.hpp"

#include <algorithm>
#include <cmath>
#include <limits>

namespace kartgib {

namespace {

// The distance from a point to a segment, in the horizontal plane.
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

// The tangent of a closed loop at a point.
//
// The tangent is the direction from the point before to the point after,
// which is the direction of the road at the point.
Vec3 TangentAt(const std::vector<Vec3>& control, uint32_t index) {
    const size_t n = control.size();
    if (n < 2) return {0.0, 0.0, 1.0};
    const Vec3& previous = control[(index + n - 1) % n];
    const Vec3& next = control[(index + 1) % n];
    return Normalize({next.x - previous.x, 0.0, next.z - previous.z});
}

// The normal of a tangent in the horizontal plane.
//
// The normal is the tangent turned a quarter turn, and the sign does not
// matter to the energy, which takes its absolute value.
Vec3 NormalAt(const Vec3& tangent) {
    return Normalize({-tangent.z, 0.0, tangent.x});
}

// The energy of a pair of points.
//
// The radius of the smallest sphere tangent to the curve at one point and
// passing through the other is the square of the distance over twice the
// distance along the normal, and the energy of the pair is the inverse
// of that radius.
double PairEnergy(const Vec3& a, const Vec3& b, const Vec3& normal) {
    const double dx = b.x - a.x;
    const double dz = b.z - a.z;
    const double distanceSquared = dx * dx + dz * dz;
    if (distanceSquared < 1e-6) return 0.0;
    const double along = std::fabs(dx * normal.x + dz * normal.z);
    return 2.0 * along / distanceSquared;
}

// The energy of the whole shape.
//
// Every pair of points that is not a pair of neighbours counts, and the
// pairs are the ones the edges say are joined.
struct ShapeEnergy {
    double energy = 0.0;
    double clearance = std::numeric_limits<double>::max();
    uint32_t pairs = 0;
};

ShapeEnergy EvaluateEnergy(const std::vector<Vec3>& control, const std::vector<RepulsionEdge>& edges,
                            const RepulsionSettings& settings) {
    ShapeEnergy result;
    const size_t n = control.size();
    if (n < 3) return result;

    // The joined pairs are the ones that are allowed to be close.
    auto joined = [&edges](uint32_t a, uint32_t b) {
        for (const RepulsionEdge& edge : edges) {
            if ((edge.a == a && edge.b == b) || (edge.a == b && edge.b == a)) return true;
        }
        return false;
    };

    for (uint32_t i = 0; i < n; ++i) {
        const Vec3 normal = NormalAt(TangentAt(control, i));
        for (uint32_t j = i + 1; j < n; ++j) {
            // The neighbours of the loop are joined by the road, and a
            // pair of joined points is not a pair that may not be close.
            const bool neighbours = (j == i + 1) || (i == 0 && j == n - 1);
            if (neighbours || joined(i, j)) continue;

            ++result.pairs;
            result.energy += PairEnergy(control[i], control[j], normal);

            // The clearance: the distance from the point to the road
            // between the two.
            const double distance = DistanceToSegment(control[j], control[i], control[(i + 1) % n]);
            result.clearance = std::min(result.clearance, distance);
        }
    }

    // The clearance between the roads that cross the loop: the chords.
    for (const RepulsionEdge& edge : edges) {
        if (edge.a >= n || edge.b >= n) continue;
        for (uint32_t i = 0; i < n; ++i) {
            const uint32_t next = (i + 1) % n;
            if (edge.a == i || edge.b == i || edge.a == next || edge.b == next) continue;
            const double distance = DistanceToSegment(control[i], control[edge.a], control[edge.b]);
            result.clearance = std::min(result.clearance, distance);
        }
    }

    if (result.clearance == std::numeric_limits<double>::max()) result.clearance = 0.0;

    // The clearance is part of the energy: a pair that is too close is
    // worse than a pair that is merely close, and the weight says how
    // much worse.
    if (result.clearance < settings.minClearance) {
        const double deficit = (settings.minClearance - result.clearance) / settings.minClearance;
        result.energy += settings.clearanceWeight * deficit * deficit;
    }
    return result;
}

// The gradient of the energy, with the tangents held fixed.
//
// The exact gradient of the tangent-point energy is fiddly, because the
// tangent of a point depends on its neighbours and the energy has an
// absolute value in it. The lagged gradient is the gradient of the
// energy as if the tangents did not move, and it is the gradient of the
// energy that is used. The tangents are recomputed at the start of
// every iteration, so the lag is one iteration long.
void ComputeGradient(const std::vector<Vec3>& control, const std::vector<RepulsionEdge>& edges,
                     const RepulsionSettings& settings, std::vector<Vec3>& gradient) {
    const size_t n = control.size();
    gradient.assign(n, Vec3());

    for (uint32_t i = 0; i < n; ++i) {
        const Vec3 normal = NormalAt(TangentAt(control, i));
        for (uint32_t j = i + 1; j < n; ++j) {
            const bool neighbours = (j == i + 1) || (i == 0 && j == n - 1);
            bool joined = false;
            for (const RepulsionEdge& edge : edges) {
                if ((edge.a == i && edge.b == j) || (edge.a == j && edge.b == i)) joined = true;
            }
            if (neighbours || joined) continue;

            const Vec3& a = control[i];
            const Vec3& b = control[j];
            const double dx = b.x - a.x;
            const double dz = b.z - a.z;
            const double distanceSquared = dx * dx + dz * dz;
            if (distanceSquared < 1e-6) continue;

            const double along = dx * normal.x + dz * normal.z;
            const double sign = (along >= 0.0) ? 1.0 : -1.0;
            const double absolute = std::fabs(along);

            // P = 2|along| / distanceSquared
            // dP/dd = 2 * ( sign * normal / distanceSquared - 2 * |along| * d / distanceSquared^2 )
            const double invSquared = 1.0 / distanceSquared;
            const double invSquaredSquared = invSquared * invSquared;
            Vec3 derivative;
            derivative.x = 2.0 * (sign * normal.x * invSquared - 2.0 * absolute * dx * invSquaredSquared);
            derivative.z = 2.0 * (sign * normal.z * invSquared - 2.0 * absolute * dz * invSquaredSquared);

            // The point j is pushed away from i and i is pushed away from j.
            gradient[j].x += derivative.x;
            gradient[j].z += derivative.z;
            gradient[i].x -= derivative.x;
            gradient[i].z -= derivative.z;
        }
    }

    // The clearance term: a pair that is too close is pushed apart along
    // the line between them.
    for (uint32_t i = 0; i < n; ++i) {
        for (uint32_t j = i + 1; j < n; ++j) {
            const bool neighbours = (j == i + 1) || (i == 0 && j == n - 1);
            bool joined = false;
            for (const RepulsionEdge& edge : edges) {
                if ((edge.a == i && edge.b == j) || (edge.a == j && edge.b == i)) joined = true;
            }
            if (neighbours || joined) continue;

            const double dx = control[j].x - control[i].x;
            const double dz = control[j].z - control[i].z;
            const double distance = std::sqrt(dx * dx + dz * dz);
            if (distance < 1e-6) continue;
            if (distance >= settings.minClearance) continue;

            const double push = (settings.minClearance - distance) / settings.minClearance;
            const double scale = settings.clearanceWeight * push * 0.5;
            gradient[j].x += (dx / distance) * scale;
            gradient[j].z += (dz / distance) * scale;
            gradient[i].x -= (dx / distance) * scale;
            gradient[i].z -= (dz / distance) * scale;
        }
    }
}

// The length of the edge between two points.
double EdgeLength(const std::vector<Vec3>& control, uint32_t a, uint32_t b) {
    const Vec3& p = control[a];
    const Vec3& q = control[b];
    return std::sqrt((q.x - p.x) * (q.x - p.x) + (q.z - p.z) * (q.z - p.z));
}

// The turn at a point of the loop, in degrees.
double TurnAt(const std::vector<Vec3>& control, uint32_t index) {
    const size_t n = control.size();
    if (n < 3) return 0.0;
    const Vec3& previous = control[(index + n - 1) % n];
    const Vec3& current = control[index];
    const Vec3& next = control[(index + 1) % n];
    const Vec3 in = Normalize({current.x - previous.x, 0.0, current.z - previous.z});
    const Vec3 out = Normalize({next.x - current.x, 0.0, next.z - current.z});
    const double dot = std::max(-1.0, std::min(1.0, Dot(in, out)));
    const double handed = in.x * out.z - in.z * out.x;
    return std::acos(dot) * 180.0 / 3.14159265358979 * (handed > 0.0 ? 1.0 : -1.0);
}

} // namespace

double MinimumClearance(const std::vector<Vec3>& control, const std::vector<RepulsionEdge>& edges) {
    const RepulsionSettings settings;
    const ShapeEnergy energy = EvaluateEnergy(control, edges, settings);
    return energy.clearance;
}

double RoadClearance(const TrackGraph& graph) {
    // The samples of the road, in one list, with the piece each belongs
    // to. The index numbers them in the order of the pieces, so the
    // number of a sample is the number of the samples before it.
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
    if (located.size() < 2) return 0.0;

    double smallest = std::numeric_limits<double>::max();
    for (uint32_t edgeId = 0; edgeId < graph.edges.size(); ++edgeId) {
        const TrackEdge& edge = graph.edges[edgeId];
        for (uint32_t p = 0; p < edge.samples.size(); ++p) {
            // The ground at a junction belongs to both roads.
            if (static_cast<double>(p) * 2.0 < 40.0) continue;
            if (static_cast<double>(edge.samples.size() - 1 - p) * 2.0 < 40.0) continue;

            for (uint32_t otherId = 0; otherId < graph.edges.size(); ++otherId) {
                if (otherId == edgeId) continue;
                const TrackEdge& other = graph.edges[otherId];
                if (edge.toNode == other.fromNode || other.toNode == edge.fromNode) continue;
                for (uint32_t q = 0; q < other.samples.size(); ++q) {
                    if (static_cast<double>(q) * 2.0 < 40.0) continue;
                    if (static_cast<double>(other.samples.size() - 1 - q) * 2.0 < 40.0) continue;
                    const double distance = DistanceToSegment(other.samples[q].position,
                                                              edge.samples[p].position,
                                                              edge.samples[p + 1].position);
                    if (distance < smallest) smallest = distance;
                }
            }
        }
    }
    if (smallest == std::numeric_limits<double>::max()) return 0.0;
    return smallest;
}

RepulsionReport RepulseLoop(std::vector<Vec3>& control, const std::vector<RepulsionEdge>& edges,
                             const RepulsionSettings& settings) {
    RepulsionReport report;
    if (control.size() < 4) {
        report.convergence = "invalid";
        return report;
    }

    // The shape before.
    const std::vector<Vec3> original = control;
    const ShapeEnergy before = EvaluateEnergy(control, edges, settings);
    report.energyBefore = before.energy;
    report.clearanceBefore = before.clearance;
    report.pairs = before.pairs;
    report.energyEvaluations += 1;

    // The edge lengths and the turns are the constraints, and they are
    // measured before the optimizer moves anything.
    std::vector<double> originalLengths;
    std::vector<double> originalTurns;
    for (const RepulsionEdge& edge : edges) {
        if (edge.a < control.size() && edge.b < control.size()) {
            originalLengths.push_back(EdgeLength(control, edge.a, edge.b));
        }
    }
    for (uint32_t i = 0; i < control.size(); ++i) {
        originalTurns.push_back(TurnAt(control, i));
    }

    std::vector<Vec3> gradient;
    for (uint32_t iteration = 0; iteration < settings.iterations; ++iteration) {
        report.iterations = iteration + 1;

        ComputeGradient(control, edges, settings, gradient);
        report.energyEvaluations += 1;

        // The step.
        //
        // The step is a distance, not a multiple of the gradient, so the
        // gradient is normalised first. The energy of the shape has a
        // scale of its own that depends on how big the map is, and a
        // step that is a multiple of the gradient would move the shape
        // by an amount that has nothing to do with the map.
        std::vector<Vec3> candidate = control;
        double largest = 0.0;
        double total = 0.0;
        for (size_t i = 0; i < candidate.size(); ++i) {
            Vec3 move;
            const double magnitude = std::sqrt(gradient[i].x * gradient[i].x +
                                              gradient[i].z * gradient[i].z);
            if (magnitude > 1e-12) {
                const double scale = settings.stepSize / magnitude;
                move.x = -gradient[i].x * scale;
                move.z = -gradient[i].z * scale;
            }
            const double moved = std::sqrt(move.x * move.x + move.z * move.z);
            if (moved > settings.maxDisplacement) {
                const double shrink = settings.maxDisplacement / moved;
                move.x *= shrink;
                move.z *= shrink;
            }
            candidate[i].x += move.x;
            candidate[i].z += move.z;
            const double applied = std::sqrt(move.x * move.x + move.z * move.z);
            largest = std::max(largest, applied);
            total += applied;
        }
        report.maxDisplacement = std::max(report.maxDisplacement, largest);
        report.meanDisplacement = total / static_cast<double>(candidate.size());

        // The constraints.
        //
        // The loop stays closed because the control points are the loop.
        // The edges keep their length, and the corners keep their turn,
        // because a corner that turns more than it did cannot have a
        // fillet fitted to it.
        bool valid = true;
        for (size_t i = 0; i < edges.size() && valid; ++i) {
            const RepulsionEdge& edge = edges[i];
            if (edge.a >= candidate.size() || edge.b >= candidate.size()) continue;
            const double wanted = originalLengths[i];
            const double now = EdgeLength(candidate, edge.a, edge.b);
            const double limit = wanted * settings.edgeLengthTolerance + 0.5;
            if (std::fabs(now - wanted) > limit) valid = false;
        }
        for (uint32_t i = 0; i < candidate.size() && valid; ++i) {
            const double turn = TurnAt(candidate, i);
            if (std::fabs(turn - originalTurns[i]) > settings.turnTolerance) valid = false;
        }

        // The points may not come closer than the separation.
        for (size_t i = 0; i < candidate.size() && valid; ++i) {
            for (size_t j = i + 1; j < candidate.size(); ++j) {
                const double dx = candidate[j].x - candidate[i].x;
                const double dz = candidate[j].z - candidate[i].z;
                if (std::sqrt(dx * dx + dz * dz) < settings.minSeparation) valid = false;
            }
        }

        if (!valid) {
            ++report.rejected;
            report.convergence = "rejected";
            break;
        }

        // The energy has to go down and the clearance has to go up.
        const ShapeEnergy after = EvaluateEnergy(candidate, edges, settings);
        report.energyEvaluations += 1;
        if (after.energy > before.energy * 1.0001 + 1e-9) {
            ++report.rejected;
            report.convergence = "rejected";
            break;
        }
        if (after.clearance + 1e-6 < before.clearance) {
            ++report.rejected;
            report.convergence = "rejected";
            break;
        }

        control = candidate;
        ++report.applied;
        report.energyAfter = after.energy;
        report.clearanceAfter = after.clearance;

        if (after.energy < 1e-6) {
            report.convergence = "converged";
            break;
        }
    }

    if (report.applied == 0) {
        report.energyAfter = before.energy;
        report.clearanceAfter = before.clearance;
        control = original;
        if (report.convergence == "budget" && report.rejected == 0) {
            report.convergence = "converged";
        }
    }
    return report;
}

} // namespace kartgib
