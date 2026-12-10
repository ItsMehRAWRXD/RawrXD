#include "Bots.hpp"

#include "MapTypes.hpp"

#include <algorithm>
#include <cmath>
#include <limits>

namespace kartgib {

namespace {

// The state of one bot.
struct BotState {
    Vec3 position;
    double heading = 0.0;
    double speed = 0.0;
    double lapTime = 0.0;
    uint32_t lap = 0;
    double bestLap = 0.0;
    uint32_t collisions = 0;
    uint32_t overtakes = 0;
    uint32_t spawnHits = 0;
    double combatTime = 0.0;
    double distance = 0.0;
    double progress = 0.0;   // how far round the lap the bot is
    bool finished = false;
    bool tookShortcut = false;
    double shortcutSaving = 0.0;
};

// The nearest station of the line to a point, and the distance along the
// line to it.
//
// The progress of a bot is measured along the line, so that a bot that
// goes wide is still making progress and a bot that goes backwards is
// not.
struct Projection {
    uint32_t station = 0;
    double along = 0.0;    // the distance along the line
    double distance = 0.0;  // the distance from the point to the line
};

Projection ProjectOntoLine(const DrivenLine& line, const Vec3& point) {
    Projection projection;
    if (line.positions.size() < 2) return projection;

    double best = std::numeric_limits<double>::max();
    double travelled = 0.0;
    for (size_t i = 0; i < line.positions.size(); ++i) {
        const Vec3& a = line.positions[i];
        const Vec3& b = line.positions[(i + 1) % line.positions.size()];
        const double dx = b.x - a.x;
        const double dz = b.z - a.z;
        const double lengthSquared = dx * dx + dz * dz;
        double t = 0.0;
        if (lengthSquared > 1e-9) {
            t = ((point.x - a.x) * dx + (point.z - a.z) * dz) / lengthSquared;
            t = std::max(0.0, std::min(1.0, t));
        }
        const double px = a.x + dx * t;
        const double pz = a.z + dz * t;
        const double distance = std::sqrt((point.x - px) * (point.x - px) +
                                          (point.z - pz) * (point.z - pz));
        if (distance < best) {
            best = distance;
            projection.station = static_cast<uint32_t>(i);
            projection.along = travelled + t * std::sqrt(lengthSquared);
            projection.distance = distance;
        }
        travelled += std::sqrt(lengthSquared);
    }
    return projection;
}

// The station of the line a bot should be aiming at.
//
// The look-ahead grows with the speed, which is what makes the driver
// smooth at speed and sharp at low speed.
uint32_t LookAheadStation(const DrivenLine& line, uint32_t station, double speed) {
    const size_t n = line.positions.size();
    if (n == 0) return 0;
    const double lookahead = 6.0 + 0.6 * speed;
    double travelled = 0.0;
    for (size_t step = 0; step < n; ++step) {
        const size_t i = (station + step) % n;
        const Vec3& a = line.positions[i];
        const Vec3& b = line.positions[(i + 1) % n];
        travelled += std::sqrt((b.x - a.x) * (b.x - a.x) + (b.z - a.z) * (b.z - a.z));
        if (travelled >= lookahead) return static_cast<uint32_t>(i);
    }
    return static_cast<uint32_t>((station + n - 1) % n);
}

// Whether one bot is in another's railgun angle.
bool InRailgunAngle(const BotState& shooter, const BotState& target, const BotSettings& settings) {
    const double dx = target.position.x - shooter.position.x;
    const double dz = target.position.z - shooter.position.z;
    const double distance = std::sqrt(dx * dx + dz * dz);
    if (distance > settings.railgunRange || distance < 1e-6) return false;
    const double bearing = std::atan2(dz, dx);
    double difference = bearing - shooter.heading;
    while (difference > 3.14159265358979) difference -= 6.28318530717959;
    while (difference < -3.14159265358979) difference += 6.28318530717959;
    return std::fabs(difference) * 180.0 / 3.14159265358979 <= settings.railgunAngle;
}

} // namespace

DrivenLine CentreLine(const TrackGraph& graph) {
    DrivenLine line;
    line.isRacingLine = false;
    for (uint32_t edgeId : graph.ringEdges) {
        const TrackEdge& edge = graph.edges[edgeId];
        for (size_t i = 0; i + 1 < edge.samples.size(); ++i) {
            line.positions.push_back(edge.samples[i].position);
        }
    }
    if (line.positions.size() < 4) return line;

    const size_t n = line.positions.size();
    for (size_t i = 0; i < n; ++i) {
        const Vec3& a = line.positions[i];
        const Vec3& b = line.positions[(i + 1) % n];
        line.length += std::sqrt((b.x - a.x) * (b.x - a.x) + (b.z - a.z) * (b.z - a.z));
    }
    // The curvature of the centre, measured from the points.
    line.curvature.assign(n, 0.0);
    for (size_t i = 0; i < n; ++i) {
        const Vec3& previous = line.positions[(i + n - 1) % n];
        const Vec3& current = line.positions[i];
        const Vec3& next = line.positions[(i + 1) % n];
        const double a = std::atan2(current.z - previous.z, current.x - previous.x);
        const double b = std::atan2(next.z - current.z, next.x - current.x);
        double turn = b - a;
        while (turn > 3.14159265358979) turn -= 6.28318530717959;
        while (turn < -3.14159265358979) turn += 6.28318530717959;
        const double span = std::sqrt((current.x - previous.x) * (current.x - previous.x) +
                                      (current.z - previous.z) * (current.z - previous.z)) +
                            std::sqrt((next.x - current.x) * (next.x - current.x) +
                                      (next.z - current.z) * (next.z - current.z));
        line.curvature[i] = (span > 1e-6) ? (turn / span) : 0.0;
    }
    // The speed the centre allows: the grip limit everywhere.
    line.speed.assign(n, 45.0);
    for (size_t i = 0; i < n; ++i) {
        const double curvature = std::fabs(line.curvature[i]);
        if (curvature > 1e-6) {
            line.speed[i] = std::min(line.speed[i], std::sqrt(1.4 * 9.81 / curvature));
        }
    }
    return line;
}

DrivenLine RacingDrivenLine(const RacingLine& line) {
    DrivenLine driven;
    driven.isRacingLine = true;
    driven.positions = line.positions;
    driven.speed = line.speed;
    driven.curvature = line.curvature;
    driven.length = line.length;
    return driven;
}

BotRace RunRace(const DrivenLine& line, const TrackGraph& graph, const BotSettings& settings) {
    BotRace race;
    if (line.positions.size() < 8) return race;

    const size_t n = line.positions.size();

    // The bots on the grid.
    //
    // The grid is behind the start, spread across the road, and the bots
    // start in the order of the grid, so a race has a field and not a
    // queue.
    std::vector<BotState> bots(settings.bots);
    const uint32_t rows = std::max(1u, (settings.bots + 1) / 2);
    for (uint32_t i = 0; i < settings.bots; ++i) {
        BotState& bot = bots[i];
        const uint32_t row = i / rows;
        const uint32_t column = i % rows;
        const double back = 6.0 + 4.0 * static_cast<double>(row);
        const double across = (static_cast<double>(column) -
                               static_cast<double>(rows - 1) * 0.5) * settings.gridWidth;
        const size_t station = (n - 1 - static_cast<size_t>(row * 2)) % n;
        const Vec3& a = line.positions[station];
        const Vec3& b = line.positions[(station + 1) % n];
        const Vec3 tangent = Normalize({b.x - a.x, 0.0, b.z - a.z});
        const Vec3 normal{-tangent.z, 0.0, tangent.x};
        bot.position = {a.x - tangent.x * back + normal.x * across, 0.0,
                        a.z - tangent.z * back + normal.z * across};
        bot.heading = std::atan2(tangent.z, tangent.x);
        bot.speed = 0.0;
        bot.progress = 0.0;
    }

    // The race.
    double time = 0.0;
    const double maxSteps = settings.timeLimit / settings.step;
    uint64_t step = 0;
    std::vector<double> lastProgress(bots.size(), 0.0);
    std::vector<uint32_t> rank(bots.size(), 0);
    for (uint32_t i = 0; i < bots.size(); ++i) rank[i] = i;

    while (time < settings.timeLimit && step < maxSteps) {
        // The control of every bot.
        for (size_t i = 0; i < bots.size(); ++i) {
            BotState& bot = bots[i];
            if (bot.finished) continue;

            const Projection projection = ProjectOntoLine(line, bot.position);
            const uint32_t station = projection.station;
            const uint32_t ahead = LookAheadStation(line, station, bot.speed);

            // The steering: towards the point ahead.
            const Vec3& target = line.positions[ahead];
            const double dx = target.x - bot.position.x;
            const double dz = target.z - bot.position.z;
            const double bearing = std::atan2(dz, dx);
            double difference = bearing - bot.heading;
            while (difference > 3.14159265358979) difference -= 6.28318530717959;
            while (difference < -3.14159265358979) difference += 6.28318530717979;
            const double lookahead = 6.0 + 0.6 * bot.speed;
            const double steering = std::atan2(2.0 * settings.wheelbase * std::sin(difference),
                                               std::max(1.0, lookahead));

            // The speed: the profile, and the grip.
            //
            // A corner that is taken too fast is a corner the kart goes
            // wide in, and that is what makes a map hard. The grip limit
            // is applied to the curvature of the line the bot is on.
            const double curvature = std::fabs(line.curvature[station]);
            const double gripLimit =
                (curvature > 1e-6) ? std::sqrt(1.4 * 9.81 / curvature) : 60.0;
            double targetSpeed = std::min(line.speed[station], gripLimit);
            // The bot cannot corner harder than the steering allows.
            const double steerLimit = 1.4 * 9.81;
            const double demanded = bot.speed * bot.speed *
                                   std::fabs(std::tan(steering)) / settings.wheelbase;
            if (demanded > steerLimit && bot.speed > 1.0) {
                targetSpeed = std::sqrt(steerLimit * settings.wheelbase /
                                        std::max(1e-6, std::fabs(std::tan(steering))));
            }
            if (targetSpeed < 4.0) targetSpeed = 4.0;

            // The acceleration and the braking.
            const double difference_ = targetSpeed - bot.speed;
            const double change = std::max(-18.0 * settings.step, std::min(12.0 * settings.step,
                                                                            difference_));
            bot.speed += change;
            if (bot.speed < 0.0) bot.speed = 0.0;

            // The step of the kart.
            const double yaw = (bot.speed / settings.wheelbase) * std::tan(steering) * settings.step;
            bot.heading += yaw;
            const double moved = bot.speed * settings.step;
            bot.position.x += std::cos(bot.heading) * moved;
            bot.position.z += std::sin(bot.heading) * moved;
            bot.distance += moved;
            bot.lapTime += settings.step;

            // The progress along the lap.
            const Projection now = ProjectOntoLine(line, bot.position);
            bot.progress = now.along;
            if (now.along < lastProgress[i] - line.length * 0.5) {
                // The bot went backwards past the start.
            }
            if (now.along < lastProgress[i] && lastProgress[i] > line.length * 0.75) {
                // A lap.
                bot.lap += 1;
                if (bot.lapTime < bot.bestLap) bot.bestLap = bot.lapTime;
                bot.lapTime = 0.0;
                if (bot.lap >= settings.laps) bot.finished = true;
            }
            lastProgress[i] = now.along;
        }

        // The bots touch each other.
        for (size_t i = 0; i < bots.size(); ++i) {
            for (size_t j = i + 1; j < bots.size(); ++j) {
                const double dx = bots[j].position.x - bots[i].position.x;
                const double dz = bots[j].position.z - bots[i].position.z;
                const double distance = std::sqrt(dx * dx + dz * dz);
                if (distance >= settings.kartRadius * 2.0) continue;
                ++bots[i].collisions;
                ++bots[j].collisions;
                if (time < settings.timeLimit * 0.1) {
                    ++bots[i].spawnHits;
                    ++bots[j].spawnHits;
                }
                // The push.
                const double push = (settings.kartRadius * 2.0 - distance) * 0.5;
                if (distance > 1e-6) {
                    bots[i].position.x -= (dx / distance) * push;
                    bots[i].position.z -= (dz / distance) * push;
                    bots[j].position.x += (dx / distance) * push;
                    bots[j].position.z += (dz / distance) * push;
                }
            }
        }

        // The passes.
        //
        // A pass is a bot that was behind another and is in front of it
        // now, and it is counted when the order changes.
        for (size_t i = 0; i < bots.size(); ++i) {
            for (size_t j = i + 1; j < bots.size(); ++j) {
                const bool wasBehind = lastProgress[i] < lastProgress[j];
                const bool isBehind = bots[i].progress < bots[j].progress;
                if (wasBehind && !isBehind) ++bots[j].overtakes;
                if (!wasBehind && isBehind) ++bots[i].overtakes;
            }
        }

        // The combat exposure.
        //
        // The time a bot spent in another's railgun angle, and the time
        // any bot was in another's angle.
        for (size_t i = 0; i < bots.size(); ++i) {
            for (size_t j = 0; j < bots.size(); ++j) {
                if (i == j) continue;
                if (InRailgunAngle(bots[i], bots[j], settings)) {
                    bots[i].combatTime += settings.step;
                }
            }
        }

        time += settings.step;
        ++step;
    }

    // The telemetry.
    race.telemetry.resize(bots.size());
    for (size_t i = 0; i < bots.size(); ++i) {
        race.telemetry[i].bot = static_cast<uint32_t>(i);
        race.telemetry[i].lapsCompleted = bots[i].lap;
        race.telemetry[i].lapTime = bots[i].lapTime;
        race.telemetry[i].bestLap = bots[i].bestLap;
        race.telemetry[i].collisions = bots[i].collisions;
        race.telemetry[i].overtakes = bots[i].overtakes;
        race.telemetry[i].spawnHits = bots[i].spawnHits;
        race.telemetry[i].combatTime = bots[i].combatTime;
        race.telemetry[i].distance = bots[i].distance;
        race.telemetry[i].finished = bots[i].finished;
    }
    race.valid = true;
    race.measurements = MeasureRace(race, settings);
    return race;
}

BotMeasurements MeasureRace(const BotRace& race, const BotSettings& settings) {
    BotMeasurements measurements;
    measurements.bots = static_cast<uint32_t>(race.telemetry.size());
    if (race.telemetry.empty()) return measurements;

    double total = 0.0;
    double best = std::numeric_limits<double>::max();
    double combat = 0.0;
    uint32_t collisions = 0;
    uint32_t overtakes = 0;
    uint32_t spawnHits = 0;
    uint32_t completed = 0;

    for (const BotTelemetry& telemetry : race.telemetry) {
        const double lap = telemetry.bestLap > 0.0 ? telemetry.bestLap : telemetry.lapTime;
        if (lap > 0.0) {
            total += lap;
            best = std::min(best, lap);
            ++completed;
        }
        combat += telemetry.combatTime;
        collisions += telemetry.collisions;
        overtakes += telemetry.overtakes;
        spawnHits += telemetry.spawnHits;
        measurements.lapsAttempted += telemetry.lapsCompleted;
    }

    measurements.lapsCompleted = completed;
    if (completed > 0) {
        measurements.meanLapTime = total / static_cast<double>(completed);
        measurements.bestLapTime = best;
        // The median of the lap times, which is the number that a race is
        // judged on, because one bot having a bad lap is not the race.
        std::vector<double> laps;
        for (const BotTelemetry& telemetry : race.telemetry) {
            const double lap = telemetry.bestLap > 0.0 ? telemetry.bestLap : telemetry.lapTime;
            if (lap > 0.0) laps.push_back(lap);
        }
        std::sort(laps.begin(), laps.end());
        if (!laps.empty()) {
            measurements.medianLapTime = laps[laps.size() / 2];
        }
    }
    measurements.combatTime = combat / static_cast<double>(std::max<size_t>(1, race.telemetry.size()));
    measurements.collisions = collisions;
    measurements.overtakes = overtakes;
    measurements.overtakeOpportunities = overtakes;
    measurements.spawnHits = spawnHits;
    return measurements;
}

} // namespace kartgib
