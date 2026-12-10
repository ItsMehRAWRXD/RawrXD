#pragma once
// ============================================================================
// LayerLivenessMatrix.hpp — RAWRXD_DEEP2_LAYER_STREAMING_001
//
// Computes, for a layer-structured model, WHEN each weight's bytes are still
// needed — and therefore how large a single reusable buffer has to be.
//
// WHAT THIS IS NOT. It is not a way to let two live owners alias the same bytes.
// Two owners writing one allocation do not "share" it: the second write wins,
// silently, and every downstream number is wrong with no error raised. No read
// or write matrix makes that safe. If a design requires it, the design is wrong.
//
// WHAT THIS IS. The legitimate form of "use the same memory twice": hold ONE
// buffer and reuse it across layers, instead of holding every layer's weights
// simultaneously. For a decoder-only forward pass each layer's weights are read
// once, in order, and are dead immediately after that layer completes. So the
// resident set at any instant is a small window, not the whole model.
//
//   naive:      resident = layers 0..N-1 for the whole pass      (sum of all)
//   streamed:   resident = a sliding window of W layers          (peak window)
//
// That converts peak memory from O(total weights) to O(window x layer bytes),
// and it is the standard technique for executing a model larger than the
// device. It is also a prerequisite for the out-of-class Deep Flash path.
//
// HOW THE MATRIX WORKS. Each weight has a birth (the step it becomes readable)
// and a death (the last step that reads it). A layer executed at step t reads
// its own weights at t and writes the residual stream into t+1, so layer
// weights are dead at t. The peak resident set is then the maximum, over all
// steps, of the sum of live bytes -- which is what plan() computes.
//
// Realness rules honoured here:
//   - liveBytesAt() and peakBytes() are COMPUTED from the birth/death table.
//     There is no setter for a peak, so a schedule cannot flatter itself.
//   - markRead() beyond the declared last-read step is counted as a VIOLATION
//     rather than silently extending the lifetime, so a wrong schedule is
//     visible instead of merely costing memory.
//   - bytes() is derived from element count and element size, never asserted.
// ============================================================================
#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace Deep2 {

class LayerLivenessMatrix {
public:
    // A tensor's live interval within the pass, in step units.
    struct Entry {
        std::string    name;
        std::uint64_t  bytes = 0;
        std::int64_t   birthStep = -1;
        std::int64_t   deathStep = -1;   // -1 => still live at end of pass
        std::int64_t   lastObservedRead = -1;
        std::uint64_t  violationCount = 0;
    };

    // Declares one weight and the step range over which it is required.
    // Returns false for an empty name, zero bytes, or a death before its birth —
    // an interval that cannot be satisfied is refused, not stored.
    bool declare(const std::string& name, std::uint64_t bytes,
                 std::int64_t birthStep, std::int64_t deathStep) {
        if (name.empty() || bytes == 0) return false;
        if (deathStep >= 0 && deathStep < birthStep) return false;
        Entry e;
        e.name = name;
        e.bytes = bytes;
        e.birthStep = birthStep;
        e.deathStep = deathStep;
        entries_.push_back(e);
        index_[name] = entries_.size() - 1;
        return true;
    }

    std::size_t size() const noexcept { return entries_.size(); }
    const Entry* at(std::size_t i) const noexcept {
        return i < entries_.size() ? &entries_[i] : nullptr;
    }

    // Bytes for a standard linear weight: rows x cols x elementBytes.
    static std::uint64_t linearBytes(std::uint64_t rows, std::uint64_t cols,
                                    std::uint64_t elementBytes) {
        return rows * cols * elementBytes;
    }

    // Records that `name` was read at `step`. A read outside the declared
    // interval is a schedule error: it is counted, and the caller can detect it.
    // Returns false in that case so it cannot be ignored.
    bool markRead(const std::string& name, std::int64_t step) {
        auto it = index_.find(name);
        if (it == index_.end()) return false;
        Entry& e = entries_[it->second];
        if (step < e.birthStep || (e.deathStep >= 0 && step > e.deathStep)) {
            ++e.violationCount;
            return false;
        }
        e.lastObservedRead = step;
        return true;
    }

    bool isLiveAt(std::size_t i, std::int64_t step) const noexcept {
        if (i >= entries_.size()) return false;
        const Entry& e = entries_[i];
        if (step < e.birthStep) return false;
        if (e.deathStep >= 0 && step > e.deathStep) return false;
        return true;
    }

    // Total bytes of every declared weight -- what a naive loader holds.
    std::uint64_t totalBytes() const noexcept {
        std::uint64_t t = 0;
        for (const auto& e : entries_) t += e.bytes;
        return t;
    }

    // Live bytes at `step`, computed from the birth/death table.
    std::uint64_t liveBytesAt(std::int64_t step) const noexcept {
        std::uint64_t t = 0;
        for (std::size_t i = 0; i < entries_.size(); ++i)
            if (isLiveAt(i, step)) t += entries_[i].bytes;
        return t;
    }

    struct Plan {
        std::int64_t  firstStep = 0;
        std::int64_t  lastStep = 0;
        std::uint64_t peakLiveBytes = 0;   // max live at any single step
        std::int64_t  peakStep = -1;
        std::uint64_t totalBytes = 0;      // sum of all declared
        std::uint64_t peakEntries = 0;     // count live at the peak
        std::uint64_t violations = 0;
    };

    // Scans every step in [firstStep,lastStep] and reports the true peak.
    Plan plan(std::int64_t firstStep, std::int64_t lastStep) const {
        Plan p;
        p.firstStep = firstStep;
        p.lastStep = lastStep;
        p.totalBytes = totalBytes();
        for (const auto& e : entries_) p.violations += e.violationCount;
        if (lastStep < firstStep) return p;
        for (std::int64_t s = firstStep; s <= lastStep; ++s) {
            std::uint64_t live = 0, n = 0;
            for (std::size_t i = 0; i < entries_.size(); ++i) {
                if (!isLiveAt(i, s)) continue;
                live += entries_[i].bytes;
                ++n;
            }
            // Ties keep the EARLIEST peak: that is the tightest buffer.
            if (live > p.peakLiveBytes) {
                p.peakLiveBytes = live;
                p.peakStep = s;
                p.peakEntries = n;
            }
        }
        return p;
    }

    // Bytes a streaming loader could hand back to the OS, i.e. everything not
    // live at the peak. Computed, never asserted.
    std::uint64_t releasableAtPeak(const Plan& p) const noexcept {
        return p.totalBytes > p.peakLiveBytes ? p.totalBytes - p.peakLiveBytes : 0;
    }

private:
    std::vector<Entry> entries_;
    std::map<std::string, std::size_t> index_;
};

} // namespace Deep2
