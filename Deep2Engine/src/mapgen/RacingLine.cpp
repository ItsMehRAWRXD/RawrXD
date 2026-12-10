#include "RacingLine.hpp"

#include <algorithm>
#include <cmath>
#include <limits>

namespace kartgib {

namespace {

// The curvature of the reference line at a station.
//
// The curvature is measured from the line itself, by the change of the
// heading over the change of the arc length, and the change of the
// curvature is the change of that over the arc length.
struct ReferenceGeometry {
    std::vector<Vec3> points;
    std::vector<double> arcLength;
    std::vector<double> heading;
    std::vector<double> curvature;
    std::vector<double> curvatureRate;
    std::vector<double> width;
    double total = 0.0;
};

// The reference geometry of a map's main line.
//
// The stations are the samples of the centreline, and the geometry is
// periodic: the last station is followed by the first.
ReferenceGeometry MeasureReference(const TrackGraph& graph) {
    ReferenceGeometry geometry;

    // The centreline, in the order of the lap.
    std::vector<Vec3> points;
    std::vector<float> widths;
    for (uint32_t edgeId : graph.ringEdges) {
        const TrackEdge& edge = graph.edges[edgeId];
        for (size_t i = 0; i + 1 < edge.samples.size(); ++i) {
            points.push_back(edge.samples[i].position);
            widths.push_back(edge.samples[i].width);
        }
    }
    if (points.size() < 8) return geometry;

    const size_t n = points.size();
    geometry.points = points;
    geometry.arcLength.resize(n);
    geometry.heading.resize(n);
    geometry.curvature.resize(n);
    geometry.curvatureRate.resize(n);
    geometry.width.resize(n);

    for (size_t i = 0; i < n; ++i) {
        const Vec3& a = points[i];
        const Vec3& b = points[(i + 1) % n];
        geometry.arcLength[i] = std::sqrt((b.x - a.x) * (b.x - a.x) + (b.z - a.z) * (b.z - a.z));
        geometry.width[i] = widths[i];
    }
    double total = 0.0;
    for (size_t i = 0; i < n; ++i) {
        total += geometry.arcLength[i];
    }
    geometry.total = total;

    // The heading, from the direction of the road.
    for (size_t i = 0; i < n; ++i) {
        const Vec3& a = points[i];
        const Vec3& b = points[(i + 1) % n];
        geometry.heading[i] = std::atan2(b.z - a.z, b.x - a.x);
    }

    // The curvature, by the change of the heading over the arc length.
    //
    // The change of the heading is wrapped into a half turn, so that a
    // corner of sixty degrees is sixty degrees and not three hundred.
    for (size_t i = 0; i < n; ++i) {
        const double previous = geometry.heading[(i + n - 1) % n];
        const double next = geometry.heading[(i + 1) % n];
        double turn = next - previous;
        while (turn > 3.14159265358979) turn -= 6.28318530717959;
        while (turn < -3.14159265358979) turn += 6.28318530717959;
        const double span = geometry.arcLength[(i + n - 1) % n] + geometry.arcLength[i];
        geometry.curvature[i] = (span > 1e-6) ? (turn / span) : 0.0;
    }

    // The change of the curvature.
    for (size_t i = 0; i < n; ++i) {
        const double previous = geometry.curvature[(i + n - 1) % n];
        const double next = geometry.curvature[(i + 1) % n];
        const double span = geometry.arcLength[(i + n - 1) % n] + geometry.arcLength[i];
        geometry.curvatureRate[i] = (span > 1e-6) ? ((next - previous) / span) : 0.0;
    }
    return geometry;
}

// The curvature of the line at every station, exactly.
//
// The line is the reference curve offset by w along its normal, and the
// curvature of such a curve has terms the parallel-curve formula does
// not have: the square of the slope of the offset, the curvature of the
// offset, and the change of the reference curvature.
//
//   k = [ (1-wk)^2 k + (1-wk) w'' + 2 w'^2 k + w' w k' ] / [ (1-wk)^2 + w'^2 ]^(3/2)
//
// The derivatives of the offset are periodic, because the lap is a
// closed loop.
void ExactLineCurvature(const ReferenceGeometry& geometry, const std::vector<double>& offset,
                        std::vector<double>& curvature) {
    const size_t n = offset.size();
    curvature.assign(n, 0.0);
    if (n < 4) return;

    for (size_t i = 0; i < n; ++i) {
        const double w = offset[i];
        const double wPrevious = offset[(i + n - 1) % n];
        const double wNext = offset[(i + 1) % n];
        const double span = geometry.arcLength[(i + n - 1) % n] + geometry.arcLength[i];

        // The slope of the offset, and its curvature.
        const double slope = (span > 1e-6) ? ((wNext - wPrevious) / span) : 0.0;
        const double slopePrevious =
            (span > 1e-6) ? ((w - offset[(i + n - 2) % n]) /
                              (geometry.arcLength[(i + n - 2) % n] + geometry.arcLength[(i + n - 1) % n]))
                           : 0.0;
        const double slopeNext =
            (span > 1e-6) ? ((offset[(i + 2) % n] - w) /
                              (geometry.arcLength[i] + geometry.arcLength[(i + 1) % n]))
                           : 0.0;
        const double second =
            (span > 1e-6) ? ((slopeNext - slopePrevious) / span) : 0.0;

        const double k = geometry.curvature[i];
        const double kPrime = geometry.curvatureRate[i];
        const double one = 1.0 - w * k;

        const double numerator = one * one * k + one * second + 2.0 * slope * slope * k +
                                 slope * w * kPrime;
        const double denominator = std::pow(one * one + slope * slope, 1.5);
        curvature[i] = (denominator > 1e-9) ? (numerator / denominator) : 0.0;
    }
}

// The objective of the solver: the curvature of the line, integrated.
double LineObjective(const ReferenceGeometry& geometry, const std::vector<double>& offset) {
    std::vector<double> curvature;
    ExactLineCurvature(geometry, offset, curvature);
    double total = 0.0;
    for (size_t i = 0; i < curvature.size(); ++i) {
        total += curvature[i] * curvature[i] * geometry.arcLength[i];
    }
    return total;
}

// The stations of the lap, resampled by arc length.
//
// The solver works on a fixed number of stations so that the cost of a
// line does not depend on how finely the map happens to be sampled.
std::vector<size_t> ResampleStations(const ReferenceGeometry& geometry, uint32_t wanted) {
    std::vector<size_t> stations;
    if (wanted < 8) wanted = 8;
    if (geometry.arcLength.empty()) return stations;
    const size_t n = geometry.arcLength.size();
    stations.reserve(wanted);
    const double step = geometry.total / static_cast<double>(wanted);
    double travelled = 0.0;
    size_t index = 0;
    for (uint32_t s = 0; s < wanted; ++s) {
        const double target = step * static_cast<double>(s);
        while (index < n && travelled + geometry.arcLength[index] < target) {
            travelled += geometry.arcLength[index];
            ++index;
        }
        stations.push_back(index % n);
    }
    return stations;
}

} // namespace

RacingLine SolveRacingLine(const TrackGraph& graph, const RacingLineSettings& settings) {
    RacingLine line;

    const ReferenceGeometry geometry = MeasureReference(graph);
    if (geometry.arcLength.size() < 16) return line;

    const std::vector<size_t> stations = ResampleStations(geometry, settings.stations);
    if (stations.size() < 8) return line;

    // The reference at the stations.
    const size_t n = stations.size();
    ReferenceGeometry at;
    at.arcLength.resize(n);
    at.heading.resize(n);
    at.curvature.resize(n);
    at.curvatureRate.resize(n);
    at.width.resize(n);
    at.total = geometry.total;
    for (size_t i = 0; i < n; ++i) {
        const size_t s = stations[i];
        at.arcLength[i] = geometry.arcLength[s];
        at.heading[i] = geometry.heading[s];
        at.curvature[i] = geometry.curvature[s];
        at.curvatureRate[i] = geometry.curvatureRate[s];
        at.width[i] = geometry.width[s];
    }

    // The corridor: the road, and the centre of the road is the reference.
    std::vector<double> bounds(n);
    for (size_t i = 0; i < n; ++i) {
        // The line may use the road up to its edge, less a margin, because
        // a kart has width and a kerb has a kerb.
        bounds[i] = std::max(0.5, at.width[i] * 0.5 - 2.0);
    }

    // The offset, at the stations, and the objective.
    std::vector<double> offset(n, 0.0);
    double objective = LineObjective(at, offset);

    // The gradient, by central differences.
    //
    // The gradient is numerical, and it is numerical on purpose: the
    // exact expression for the derivative of the objective with respect
    // to the offset is long and easy to get wrong, and a wrong gradient
    // is a solver that does not solve. The gradient costs two
    // evaluations of the objective per station, and the objective is
    // cheap.
    const double epsilon = 0.01;
    std::vector<double> gradient(n, 0.0);
    for (uint32_t iteration = 0; iteration < settings.iterations; ++iteration) {
        for (size_t i = 0; i < n; ++i) {
            std::vector<double> probe = offset;
            probe[i] = offset[i] + epsilon;
            const double up = LineObjective(at, probe);
            probe[i] = offset[i] - epsilon;
            const double down = LineObjective(at, probe);
            gradient[i] = (up - down) / (2.0 * epsilon);
        }

        // The step, projected into the corridor.
        bool moved = false;
        for (size_t i = 0; i < n; ++i) {
            double delta = -settings.maxStep * gradient[i];
            if (delta > settings.maxStep) delta = settings.maxStep;
            if (delta < -settings.maxStep) delta = -settings.maxStep;
            double next = offset[i] + delta;
            if (next > bounds[i]) next = bounds[i];
            if (next < -bounds[i]) next = -bounds[i];
            if (next != offset[i]) moved = true;
            offset[i] = next;
        }
        if (!moved) break;

        const double after = LineObjective(at, offset);
        if (after >= objective) {
            // The objective did not go down: the step was too big or the
            // line is at a place where it cannot get better.
            break;
        }
        objective = after;
    }

    // The line.
    line.offsets = offset;
    line.leftBounds = bounds;
    line.rightBounds.assign(n, -0.0);
    for (size_t i = 0; i < n; ++i) line.rightBounds[i] = -bounds[i];
    line.length = geometry.total;

    // The points of the line, from the offset and the normal.
    line.positions.resize(n);
    for (size_t i = 0; i < n; ++i) {
        const size_t s = stations[i];
        const Vec3& a = geometry.points[s];
        const Vec3& b = geometry.points[(s + 1) % geometry.points.size()];
        const Vec3 tangent = Normalize({b.x - a.x, 0.0, b.z - a.z});
        const Vec3 normal{-tangent.z, 0.0, tangent.x};
        line.positions[i] = {a.x + normal.x * offset[i], 0.0, a.z + normal.z * offset[i]};
    }

    // The curvature of the line, exactly and then measured.
    ExactLineCurvature(at, offset, line.curvature);

    // The measured curvature, from the points of the line.
    //
    // The solver is checked against the line it produced: the curvature
    // that the objective used and the curvature that the points have must
    // be the same curvature.
    std::vector<double> measured(n, 0.0);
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
        measured[i] = (span > 1e-6) ? (turn / span) : 0.0;
    }

    // The curvature that the line has is the measured one: it is the
    // answer, and the exact expression is what the solver optimised.
    double agreement = 0.0;
    for (size_t i = 0; i < n; ++i) {
        agreement = std::max(agreement, std::fabs(measured[i] - line.curvature[i]));
    }
    line.meanCurvature = 0.0;
    line.maxCurvature = 0.0;
    for (size_t i = 0; i < n; ++i) {
        line.meanCurvature += std::fabs(measured[i]);
        line.maxCurvature = std::max(line.maxCurvature, std::fabs(measured[i]));
    }
    if (n > 0) line.meanCurvature /= static_cast<double>(n);

    // The line is valid when the two curvatures agree: a solver whose
    // objective and whose answer disagree is optimising something else.
    line.valid = (agreement < 0.05) && (n >= 8);

    // The speed profile.
    line = SolveSpeedProfile(line, settings);
    return line;
}

RacingLine SolveSpeedProfile(RacingLine line, const RacingLineSettings& settings) {
    const size_t n = line.positions.size();
    if (n < 4) return line;

    // The spacing of the stations.
    std::vector<double> spacing(n);
    double total = 0.0;
    for (size_t i = 0; i < n; ++i) {
        const Vec3& a = line.positions[i];
        const Vec3& b = line.positions[(i + 1) % n];
        spacing[i] = std::sqrt((b.x - a.x) * (b.x - a.x) + (b.z - a.z) * (b.z - a.z));
        total += spacing[i];
    }

    // The lateral limit: the speed at which the corner uses all the grip.
    std::vector<double> lateral(n);
    for (size_t i = 0; i < n; ++i) {
        const double curvature = std::fabs(line.curvature[i]);
        lateral[i] = (curvature > 1e-6) ? std::sqrt(settings.grip * settings.gravity / curvature) : 60.0;
    }

    // The backward pass: the braking.
    line.speed.assign(n, 60.0);
    for (size_t i = 0; i < n; ++i) line.speed[i] = lateral[i];
    for (size_t pass = 0; pass < 2; ++pass) {
        for (size_t step = n; step > 0; --step) {
            const size_t i = (step - 1) % n;
            const size_t next = (i + 1) % n;
            const double allowed = std::sqrt(line.speed[next] * line.speed[next] +
                                             2.0 * settings.braking * spacing[next]);
            if (allowed < line.speed[i]) line.speed[i] = allowed;
        }
    }

    // The forward pass: the acceleration.
    for (size_t pass = 0; pass < 2; ++pass) {
        for (size_t i = 0; i < n; ++i) {
            const size_t next = (i + 1) % n;
            const double allowed = std::sqrt(line.speed[i] * line.speed[i] +
                                             2.0 * settings.acceleration * spacing[i]);
            if (allowed < line.speed[next]) line.speed[next] = allowed;
        }
    }

    // The time the line takes, at the speed the profile says.
    line.lapTime = 0.0;
    for (size_t i = 0; i < n; ++i) {
        const double v = std::max(0.5, line.speed[i]);
        line.lapTime += spacing[i] / v;
    }
    line.length = total;
    return line;
}

LineChecks CheckLine(const RacingLine& line, const RacingLineSettings& settings) {
    LineChecks checks;
    const size_t n = line.positions.size();
    if (n < 4) return checks;

    checks.finite = true;
    for (size_t i = 0; i < n; ++i) {
        if (!std::isfinite(line.curvature[i]) || !std::isfinite(line.speed[i]) ||
            !std::isfinite(line.offsets[i]) || !std::isfinite(line.positions[i].x) ||
            !std::isfinite(line.positions[i].z)) {
            checks.finite = false;
        }
    }

    // The line is closed: it comes back to where it started.
    const Vec3& first = line.positions.front();
    const Vec3& last = line.positions.back();
    const double gap = std::sqrt((first.x - last.x) * (first.x - last.x) +
                                  (first.z - last.z) * (first.z - last.z));
    checks.closed = gap < 1.0;

    // The line is on the road the whole way.
    checks.insideCorridor = true;
    for (size_t i = 0; i < n; ++i) {
        const double bound = std::min(line.leftBounds[i], line.rightBounds[i]);
        const double outside = std::fabs(line.offsets[i]) - std::fabs(bound);
        if (outside > 1e-6) {
            checks.insideCorridor = false;
            checks.corridorViolations = std::max(checks.corridorViolations, outside);
        }
    }

    // The grip: no station asks for more than the tyre has.
    checks.gripRespected = true;
    for (size_t i = 0; i < n; ++i) {
        const double curvature = std::fabs(line.curvature[i]);
        const double v = line.speed[i];
        const double use = (curvature > 1e-9) ? (v * v * curvature / (settings.grip * settings.gravity))
                                               : 0.0;
        checks.maxGripUse = std::max(checks.maxGripUse, use);
        if (use > 1.0001) checks.gripRespected = false;
    }

    // The acceleration and the braking: no station asks for more than the
    // kart has.
    checks.longitudinalRespected = true;
    for (size_t i = 0; i < n; ++i) {
        const size_t next = (i + 1) % n;
        const double ds = std::sqrt((line.positions[next].x - line.positions[i].x) *
                                        (line.positions[next].x - line.positions[i].x) +
                                    (line.positions[next].z - line.positions[i].z) *
                                        (line.positions[next].z - line.positions[i].z));
        if (ds < 1e-6) continue;
        const double dv = line.speed[next] - line.speed[i];
        const double use = std::fabs(dv * dv) / (2.0 * ds);
        checks.maxLongitudinalUse = std::max(checks.maxLongitudinalUse, use);
        const double limit = (dv >= 0.0) ? settings.acceleration : settings.braking;
        if (use > limit * 1.0001) checks.longitudinalRespected = false;
    }

    return checks;
}

} // namespace kartgib
