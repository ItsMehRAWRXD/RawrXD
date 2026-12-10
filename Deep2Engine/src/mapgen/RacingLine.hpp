#pragma once

// The racing line, and what the bots will measure.
//
// This is the design of the next piece of KartGib, not the piece itself.
// It is here so that the shape of the thing is agreed before the thing
// is built, and so that the measurements that will replace the heuristic
// objectives have names and definitions.
//
// ---------------------------------------------------------------------------
// Why the line comes before the bots
// ---------------------------------------------------------------------------
//
// The packer scores a map with measurements of the map: how many sight
// lines it has, how much of it is fast, how many alternate routes it
// has. Every one of those is a statement about the geometry, and none of
// them is a statement about what a driver would do with it.
//
// A map can have perfect sight lines and a lap that nobody can drive,
// because the sight lines are through a corner taken at four hundred
// kilometres an hour. The only way to know whether a map drives is to
// drive it.
//
// So the line comes first: the fastest line a driver could take, and the
// speed they could take it at. Then the bots drive it, and the bots
// measure what actually happens.
//
// ---------------------------------------------------------------------------
// The curvature
// ---------------------------------------------------------------------------
//
// The curvature of the line is not the curvature of the reference line
// with the offset added. The line is a parallel curve of the reference
// line at a distance that changes along the lap, and the exact
// curvature of such a curve has terms the parallel-curve formula does
// not have.
//
// With the reference line r(s), the unit tangent t, the unit normal n,
// the reference curvature k and the offset w:
//
//   p'  = (1 - w k) t + w' n
//   p'' = -(2 w' k + w k') t + ((1 - w k) k + w'') n
//
// and the curvature of the line is the cross product of the two over the
// cube of the speed:
//
//   k_line = [ (1-wk)^2 k + (1-wk) w'' + 2 w'^2 k + w' w k' ]
//            -----------------------------------------------
//                     [ (1-wk)^2 + w'^2 ]^(3/2)
//
// The terms that the parallel-curve formula leaves out are the square of
// the slope of the offset, the curvature of the offset, and the change
// of the reference curvature. They matter exactly where the line is
// interesting, which is in the corners.
//
// And the answer is checked rather than trusted: the curvature of the
// finished line is measured from the points of the line, by the central
// difference of its heading, and the two have to agree. A solver whose
// objective and whose answer disagree is a solver that is optimising
// something else.
//
// ---------------------------------------------------------------------------
// The order
// ---------------------------------------------------------------------------
//
//   the line           the minimum-curvature line and the speed profile
//   the bots           the pure-pursuit driver and the scenarios
//   the measurements   the six numbers above
//   the replacement    the heuristic objectives become the measurements,
//                      one at a time, and the archive is re-run
//
// The archive is the instrument that says whether any of it worked: if the
// measurements are better and the archive is fuller, the bots found
// something the geometry could not say.

#include "MapTypes.hpp"
#include "TrackGraph.hpp"

#include <string>
#include <vector>

namespace kartgib {

// The line, at the stations of the map.
struct RacingLine {
    // The stations, which are the samples of the reference line.
    std::vector<Vec3> positions;

    // The offset of the line from the centre of the road, in metres, and
    // the bounds it was inside.
    std::vector<double> offsets;
    std::vector<double> leftBounds;
    std::vector<double> rightBounds;

    // The curvature of the line and the speed that may be taken there.
    std::vector<double> curvature;
    std::vector<double> speed;

    // The totals.
    double length = 0.0;      // the length of the line, in metres
    double lapTime = 0.0;     // the time the line takes, in seconds
    double meanCurvature = 0.0;
    double maxCurvature = 0.0;
    bool valid = false;
};

// The settings of the solver.
struct RacingLineSettings {
    // How hard the kart can accelerate and brake, in metres per second
    // squared.
    double acceleration = 12.0;
    double braking = 18.0;
    // The grip of the tyre, as a fraction of the weight.
    double grip = 1.4;
    // How many iterations the solver runs.
    uint32_t iterations = 200;
    // How far the line may move at one station in one step, in metres.
    double maxStep = 0.25;
    // How many stations the lap is divided into.
    uint32_t stations = 48;
    // The gravity, in metres per second squared.
    double gravity = 9.81;
};

// Solve the line of a map.
//
// The solver is periodic: the lap is a closed loop, the offset is a
// closed loop, and the curvature at the seam is the curvature of the
// closed loop and not the curvature of two open ends.
//
// The corridor is the road, and the line is never outside it: the step is
// projected back into the corridor after every move, and the projection
// is what makes the solver safe on any map.
RacingLine SolveRacingLine(const TrackGraph& graph, const RacingLineSettings& settings);

// The speed profile of a line.
//
// The backward pass brakes as late as it can and the forward pass
// accelerates as hard as it can, and the speed at a station is the
// slowest of the two.
//
// The profile is the speed a driver may take, not the speed a driver
// takes: the bots have their own limits and the profile is what they aim
// for.
RacingLine SolveSpeedProfile(RacingLine line, const RacingLineSettings& settings);

// The checks on a line.
//
// These are the checks the gate makes, and they are about the line and
// not about the solver: a line that is finite, that is closed, that is
// inside the corridor, and whose speed is inside the limits.
struct LineChecks {
    bool finite = false;            // every curvature and speed is a real number
    bool closed = false;            // the line comes back to where it started
    bool insideCorridor = false;    // the line is on the road the whole way
    bool gripRespected = false;     // no station asks for more grip than there is
    bool longitudinalRespected = false;  // no station asks for more speed than the kart has
    double corridorViolations = 0.0;     // how far outside the road the line went
    double maxGripUse = 0.0;        // the most grip the line asked for, as a fraction
    double maxLongitudinalUse = 0.0; // the most acceleration or braking the line asked for

    bool All() const {
        return finite && closed && insideCorridor && gripRespected && longitudinalRespected;
    }
};

LineChecks CheckLine(const RacingLine& line, const RacingLineSettings& settings);

// The measurements the bots make.
//
// Every one of them is a measurement of what happened in a race, and
// every one of them replaces a heuristic objective of the same name.
struct BotMeasurements {
    double meanLapTime = 0.0;      // the mean of the lap times
    double bestLapTime = 0.0;
    double medianLapTime = 0.0;
    double meanAcceleration = 0.0;  // how hard the lap is
    double meanCurvatureRate = 0.0;
    uint32_t overtakes = 0;         // the passes that were completed
    uint32_t overtakeOpportunities = 0;
    double shortcutUse = 0.0;       // the fraction of the bots that took it
    double shortcutTimeSaved = 0.0; // the seconds it saved them
    uint32_t spawnHits = 0;         // the hits in the first tenth of a lap
    double combatTime = 0.0;        // the seconds spent in another's angle
    uint32_t collisions = 0;
    uint32_t bots = 0;
    uint32_t lapsCompleted = 0;
    uint32_t lapsAttempted = 0;
};

} // namespace kartgib
