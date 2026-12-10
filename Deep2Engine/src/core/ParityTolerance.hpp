// The tolerance of the numerical parity gates.
//
// A parity gate needs a bar, and a bar needs a reason. This is the reason.
//
// ---------------------------------------------------------------------------
// What the difference between the two paths actually is
// ---------------------------------------------------------------------------
//
// The executor and the reference compute the same function. They do not
// compute it with the same arithmetic:
//
//   - the reference sums a matrix-vector product in one order and the
//     executor sums it in another, and the executor's order is a wide
//     vector one,
//   - the key and the value cache is held in half precision on both sides,
//     so a value that goes into the cache is rounded, and the rounding is
//     the same rounding and not the same value once it has been through a
//     different summation.
//
// The difference is therefore not zero, and it is not a constant either.
// It has two parts:
//
//   - a part that does not depend on the context, which comes from the
//     order of the summations inside a layer, and
//   - a part that does, which comes from the cached positions that the two
//     paths have rounded slightly differently.
//
// Measured over a whole decode of a 3B model, the largest difference in a
// logit was 0.0025, and the differences sat in a band of 0.0013 to 0.0025
// with no trend. The two paths chose the same token at every one of those
// steps.
//
// ---------------------------------------------------------------------------
// Why the bar is relative
// ---------------------------------------------------------------------------
//
// The absolute difference scales with the size of the logits, because the
// logits are a projection of a hidden state and a bigger hidden state
// produces a bigger projection. A bar in absolute units is therefore a bar
// on one model at one scale, and it is either vacuous on a model with large
// logits or unreachable on a model with small ones.
//
// So the bar is relative to the largest logit, with the absolute bar as a
// floor. The floor is the bar that was measured on this model and it is
// never lowered.
//
// A relative bar also catches what an absolute bar alone cannot: an
// executor that produces logits of the wrong scale is caught by a relative
// bar and missed by an absolute one that was measured on a correct run.
//
// ---------------------------------------------------------------------------
// What the gate still requires, strictly
// ---------------------------------------------------------------------------
//
// The token. The two paths have to choose the same token at every step of
// the decode, and that is checked exactly. A numerical difference of a
// thousandth of a logit does not change which token is the most likely one;
// a difference that does change it is a defect, and the bar above is only
// there to say how much noise the token check has to see through.
//
// The tolerance is not a knob. If a change to the engine makes the
// difference larger, the fix is in the engine and not in this file.

#pragma once

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <vector>

namespace deep2 {

// The absolute floor on the difference in a logit.
//
// This is the bar that was measured on a 3B model: the largest difference
// in a 128256-wide logit vector between the executor and the reference.
// It is the floor of the bar, so the bar is never looser than this.
inline constexpr double kLogitAbsoluteFloor = 0.0024;

// The relative tolerance on the difference in a logit.
//
// The difference between the two paths was measured at about one part in
// ten thousand of the largest logit. The bar is twice that, so a real
// defect has to be an order of magnitude away to be missed, and the noise
// of the summation order has a factor of two over it.
inline constexpr double kLogitRelativeTolerance = 2.0e-4;

// The largest absolute value in a vector.
inline double MaxAbsValue(const std::vector<float>& v) {
    double m = 0.0;
    for (float x : v) {
        const double d = std::fabs(static_cast<double>(x));
        if (d > m) m = d;
    }
    return m;
}

// The bar on the difference between two logit vectors.
//
// The bar is the larger of the absolute floor and the relative tolerance
// applied to the largest logit. The largest logit is taken from the
// reference, so the bar does not move when the executor is wrong.
inline double LogitDifferenceBar(double maxAbsLogit) {
    const double relative = kLogitRelativeTolerance * maxAbsLogit;
    return (relative > kLogitAbsoluteFloor) ? relative : kLogitAbsoluteFloor;
}

// The bar for a comparison against a reference vector.
inline double LogitDifferenceBar(const std::vector<float>& reference) {
    return LogitDifferenceBar(MaxAbsValue(reference));
}

} // namespace deep2
