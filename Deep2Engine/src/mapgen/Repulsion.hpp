#pragma once

// The repulsive packer.
//
// ---------------------------------------------------------------------------
// What it is
// ---------------------------------------------------------------------------
//
// A shape of a track is a closed loop of control points. The loop can
// fold: a corner that is pulled too far in can bring two parts of the
// road close enough to touch, and a shortcut that is drawn across the
// circuit can lie on top of the road it cuts.
//
// The packer takes such a loop and moves the control points apart.
//
// The movement is the tangent-point energy of the Repulsive Curves work:
// for every pair of points that are not neighbours, the radius of the
// smallest sphere tangent to the curve at one point and passing through
// the other is computed, and the inverse of that radius is the energy.
// Two points that are close and are across the curve from each other have
// a small radius and a large energy, and the energy is a barrier rather
// than a penalty.
//
// The gradient is taken with the tangents held fixed, which is a lagged
// gradient: the tangents are recomputed at the start of every iteration
// and held for the iteration. It is not the exact gradient of the energy,
// and it is the gradient of the energy that is used.
//
// ---------------------------------------------------------------------------
// The rules
// ---------------------------------------------------------------------------
//
// The optimizer never decides whether a map is a map. The existing gates
// do that, and they are not weakened. The optimizer moves points, and
// every move is checked:
//
//   the loop stays closed, because the control points are the loop
//   the edges keep their length, within a tolerance
//   the corners keep their turn, so that the fillet still fits
//   the clearance does not get worse
//   the shape is still valid
//
// A move that breaks any of those is rolled back, and the rollbacks are
// counted. An optimizer that is allowed to make the map invalid is an
// optimizer that has made the map worse.
//
// ---------------------------------------------------------------------------
// The determinism
// ---------------------------------------------------------------------------
//
// The points are visited in index order, the pairs are visited in index
// order, the arithmetic is in a fixed order, and the budget of
// iterations is fixed. The same shape and the same settings make the
// same shape, every time, on every machine.

#include "MapTypes.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace kartgib {

// The settings of the optimizer.
struct RepulsionSettings {
    // How many iterations at most.
    uint32_t iterations = 40;
    // How far a point moves per unit of gradient, in metres.
    double stepSize = 0.45;
    // The most a point may move in one iteration, in metres.
    double maxDisplacement = 5.0;
    // The clearance the optimizer aims for, in metres.
    double minClearance = 20.0;
    // How much of the energy is the clearance rather than the repulsion.
    double clearanceWeight = 0.75;
    // The fraction an edge's length may change by.
    double edgeLengthTolerance = 0.10;
    // The most a corner's turn may change by, in degrees.
    double turnTolerance = 6.0;
    // The smallest distance two points may be apart, in metres.
    double minSeparation = 4.0;
};

// What the optimizer did.
struct RepulsionReport {
    uint32_t iterations = 0;         // the iterations that were run
    uint32_t applied = 0;            // the iterations that were kept
    uint32_t rejected = 0;           // the iterations that were rolled back
    uint32_t energyEvaluations = 0;  // the energy evaluations, which is the cost
    uint32_t pairs = 0;              // the pairs the energy is over

    double maxDisplacement = 0.0;    // the largest move, in metres
    double meanDisplacement = 0.0;   // the mean move, in metres
    double energyBefore = 0.0;
    double energyAfter = 0.0;
    double clearanceBefore = 0.0;    // the smallest clearance, in metres
    double clearanceAfter = 0.0;

    // Why the optimizer stopped: "budget", "converged", "rejected" or
    // "invalid".
    std::string convergence = "budget";
};

// A pair of control points that are joined by a road.
struct RepulsionEdge {
    uint32_t a = 0;
    uint32_t b = 0;
};

// The repulsive packing of a closed loop.
//
// The control points are moved in place. The edges say which points are
// joined by a road, so that the shortcut chords are in the energy with
// the ring.
//
// The report says what happened. The caller decides what to do with it.
RepulsionReport RepulseLoop(std::vector<Vec3>& control, const std::vector<RepulsionEdge>& edges,
                             const RepulsionSettings& settings);

// The smallest distance between two pieces of road that are not joined.
//
// The pieces are given as pairs of points. Two pieces that share an end
// are joined, and the distance between them is not a clearance.
double MinimumClearance(const std::vector<Vec3>& control, const std::vector<RepulsionEdge>& edges);

// The smallest distance between two pieces of the road of a map.
//
// The junctions are not counted: the ground at a junction belongs to
// both roads, and a shortcut that leaves the road it joins runs alongside
// it for a few metres.
double RoadClearance(const struct TrackGraph& graph);

} // namespace kartgib
