#pragma once

// The bots.
//
// ---------------------------------------------------------------------------
// What the bots are for
// ---------------------------------------------------------------------------
//
// The packer scores a map with measurements of the geometry: how many
// sight lines it has, how much of it is fast, how many alternate routes
// it has. Every one of those is a statement about the shape and none of
// them is a statement about what a driver would do with it.
//
// A map can have perfect sight lines and a lap that nobody can drive.
// So the bots drive the maps, and the measurements they make replace the
// heuristic objectives one at a time.
//
// ---------------------------------------------------------------------------
// The driver
// ---------------------------------------------------------------------------
//
// The driver is a pure-pursuit controller on a kinematic bicycle. The
// driver looks ahead along the line by a distance that grows with the
// speed, and steers towards the point it finds:
//
//   delta = atan( 2 L sin(alpha) / Ld )
//
// The speed comes from the profile, and the driver is limited by the
// grip: a corner that is taken too fast is a corner the kart goes wide
// in, which is what makes a map hard.
//
// ---------------------------------------------------------------------------
// The scenarios
// ---------------------------------------------------------------------------
//
// A scenario is a number of bots on a grid, a number of laps, and a
// seed. The bots are the same and the scenario is the same, so two maps
// can be compared by the same race.
//
// The measurements are:
//
//   the lap time        the time from the start to the line
//   the completion      how many bots finished how many laps
//   the overtakes       a pass is a bot that is behind and is in front
//   the collisions      the bots are discs, and two discs touch
//   the combat exposure how long a bot was in another's railgun angle
//   the shortcut use    how many bots took the shortcut and what it saved
//   the spawn hits      how many bots were hit in the first tenth of a lap
//
// ---------------------------------------------------------------------------
// The cost
// ---------------------------------------------------------------------------
//
// The bots are a measurement, and a measurement is not free. The cost of
// the bots is the cost of a race, and it is not part of the cost of
// making a map: the line is solved offline, once, when the map is made,
// and the race is a simulation that runs when a map is compared.
//
// The two costs are reported separately, and the gameplay cost is the
// cost of the simulation, which is the number a frame budget is made of.

#include "RacingLine.hpp"
#include "TrackGraph.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace kartgib {

// The settings of a race.
struct BotSettings {
    // How many bots are on the grid.
    uint32_t bots = 8;
    // How many laps they drive.
    uint32_t laps = 1;
    // The step of the simulation, in seconds.
    double step = 1.0 / 100.0;
    // The longest the race may run, in seconds. A bot that cannot finish
    // is a bot that did not finish, and the race ends.
    double timeLimit = 240.0;
    // The wheelbase of the kart, in metres.
    double wheelbase = 2.6;
    // The radius of a kart, in metres. Two karts touch when the distance
    // between them is less than this.
    double kartRadius = 1.6;
    // The width of the grid the bots start on.
    double gridWidth = 9.0;
    // How far the railgun reaches, in metres, and how wide its angle is,
    // in degrees.
    double railgunRange = 120.0;
    double railgunAngle = 18.0;
    // The seed of the race.
    uint64_t seed = 0;
};

// One bot's race.
struct BotTelemetry {
    uint32_t bot = 0;
    uint32_t lapsCompleted = 0;
    double lapTime = 0.0;
    double bestLap = 0.0;
    uint32_t collisions = 0;
    uint32_t overtakes = 0;
    uint32_t spawnHits = 0;
    double combatTime = 0.0;
    double distance = 0.0;
    bool finished = false;
};

// The result of a race.
struct BotRace {
    std::vector<BotTelemetry> telemetry;
    BotMeasurements measurements;
    bool valid = false;
};

// The line a set of bots drive.
//
// The line is either the centre of the road or the solved racing line,
// and the difference between the two races is the whole experiment.
struct DrivenLine {
    std::vector<Vec3> positions;
    std::vector<double> speed;
    std::vector<double> curvature;
    double length = 0.0;
    bool isRacingLine = false;
};

// The centre of the road, as a line the bots can drive.
DrivenLine CentreLine(const TrackGraph& graph);

// The solved racing line, as a line the bots can drive.
DrivenLine RacingDrivenLine(const RacingLine& line);

// Run a race.
BotRace RunRace(const DrivenLine& line, const TrackGraph& graph, const BotSettings& settings);

// The measurements of a race, made from the telemetry.
BotMeasurements MeasureRace(const BotRace& race, const BotSettings& settings);

} // namespace kartgib
