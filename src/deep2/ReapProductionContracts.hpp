#pragma once

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <span>
#include <utility>
#include <vector>

namespace RawrXD::REAP::Production {

// 01 — Checked addition
inline bool addChecked(
    uint64_t a, uint64_t b, uint64_t& out) noexcept
{
    if (b > UINT64_MAX - a)
        return false;

    out = a + b;
    return true;
}

// 02 — Checked multiplication
inline bool multiplyChecked(
    uint64_t a, uint64_t b, uint64_t& out) noexcept
{
    if (a && b > UINT64_MAX / a)
        return false;

    out = a * b;
    return true;
}

// 03 — Physical range validation
struct Range {
    uint64_t offset{};
    uint64_t length{};

    bool valid(uint64_t capacity) const noexcept {
        return offset <= capacity &&
               length <= capacity - offset;
    }
};

// 04 — Explicit cancellation
class Cancellation {
    std::atomic<bool> requested_{false};

public:
    void request() noexcept {
        requested_.store(
            true, std::memory_order_release);
    }

    bool requested() const noexcept {
        return requested_.load(
            std::memory_order_acquire);
    }
};

// 05 — Atomic reconstruction budget
class Budget {
    const uint64_t limit_;
    std::atomic<uint64_t> used_{0};
    std::atomic<uint64_t> peak_{0};

public:
    explicit Budget(uint64_t limit)
        : limit_(limit) {}

    bool acquire(uint64_t bytes) noexcept {
        auto current = used_.load();

        for (;;) {
            if (current > limit_ ||
                bytes > limit_ - current)
                return false;

            const auto next = current + bytes;

            if (used_.compare_exchange_weak(
                    current, next)) {

                auto peak = peak_.load();

                while (peak < next &&
                       !peak_.compare_exchange_weak(
                           peak, next)) {}

                return true;
            }
        }
    }

    void release(uint64_t bytes) noexcept {
        used_.fetch_sub(bytes);
    }

    uint64_t used() const noexcept {
        return used_.load();
    }

    uint64_t peak() const noexcept {
        return peak_.load();
    }

    uint64_t limit() const noexcept {
        return limit_;
    }
};

// 06 — Exclusive budget reservation
class Reservation {
    Budget* owner_{};
    uint64_t bytes_{};

public:
    Reservation(Budget& budget, uint64_t bytes) {
        if (budget.acquire(bytes)) {
            owner_ = &budget;
            bytes_ = bytes;
        }
    }

    Reservation(const Reservation&) = delete;
    Reservation& operator=(const Reservation&) = delete;

    Reservation(Reservation&& other) noexcept
        : owner_(std::exchange(other.owner_, nullptr)),
          bytes_(std::exchange(other.bytes_, 0)) {}

    ~Reservation() {
        if (owner_)
            owner_->release(bytes_);
    }

    explicit operator bool() const noexcept {
        return owner_ != nullptr;
    }
};

// 07 — Exact byte comparison
inline bool byteExact(
    std::span<const uint8_t> a,
    std::span<const uint8_t> b) noexcept
{
    return a.size() == b.size() &&
           (a.empty() ||
            std::memcmp(
                a.data(), b.data(), a.size()) == 0);
}

// 08 — Reconstruction failure classification
enum class Result : uint8_t {
    Success,
    Cancelled,
    InvalidGeometry,
    BudgetExceeded,
    AllocationFailed,
    ReadFailed,
    DecodeFailed,
    ParityFailed,
    WriteFailed,
    IntegrityFailed,
    PublicationFailed
};

// 09 — Execution accounting
struct Receipt {
    Result result{Result::InvalidGeometry};

    uint64_t inputBytes{};
    uint64_t outputBytes{};
    uint64_t chunks{};
    uint64_t gpuOperations{};
    uint64_t cpuFallbacks{};
    uint64_t parityFailures{};
    uint64_t peakScratch{};

    bool passed() const noexcept {
        return result == Result::Success;
    }
};

// 10 — Validate contiguous tensor coverage
inline bool validateCoverage(
    std::span<const Range> ranges,
    uint64_t expectedBytes) noexcept
{
    uint64_t cursor = 0;

    for (const auto& range : ranges) {
        if (!range.length ||
            range.offset != cursor ||
            !range.valid(expectedBytes))
            return false;

        cursor += range.length;
    }

    return cursor == expectedBytes;
}

// 11 — Bounded streaming reconstruction
//
// decode(offset, destination) must reconstruct
// exactly the requested logical tensor range.
//
// sink(offset, bytes) writes to an unpublished
// staging destination.

template<class Decode, class Sink>
Receipt reconstruct(
    uint64_t totalBytes,
    size_t chunkBytes,
    Budget& budget,
    const Cancellation& cancel,
    Decode&& decode,
    Sink&& sink)
{
    Receipt receipt{};

    if (!chunkBytes || !totalBytes)
        return receipt;

    const auto capacity = static_cast<size_t>(
        std::min<uint64_t>(chunkBytes, totalBytes));

    Reservation reservation(budget, capacity);

    if (!reservation) {
        receipt.result = Result::BudgetExceeded;
        return receipt;
    }

    std::vector<uint8_t> scratch;

    try {
        scratch.resize(capacity);
    } catch (...) {
        receipt.result = Result::AllocationFailed;
        return receipt;
    }

    for (uint64_t offset = 0; offset < totalBytes;) {

        if (cancel.requested()) {
            receipt.result = Result::Cancelled;
            return receipt;
        }

        const auto count = static_cast<size_t>(
            std::min<uint64_t>(
                capacity, totalBytes - offset));

        std::span<uint8_t> output(
            scratch.data(), count);

        try {
            if (!decode(offset, output)) {
                receipt.result = Result::DecodeFailed;
                return receipt;
            }
        } catch (...) {
            receipt.result = Result::DecodeFailed;
            return receipt;
        }

        if (cancel.requested()) {
            receipt.result = Result::Cancelled;
            return receipt;
        }

        try {
            if (!sink(offset, output)) {
                receipt.result = Result::WriteFailed;
                return receipt;
            }
        } catch (...) {
            receipt.result = Result::WriteFailed;
            return receipt;
        }

        offset += count;
        receipt.outputBytes += count;
        ++receipt.chunks;
    }

    receipt.peakScratch = budget.peak();
    receipt.result = Result::Success;
    return receipt;
}

// 12 — Streaming integrity verification
//
// Hash must expose update(span) and finish().
// Bind to REAP's existing SHA-256 implementation.

template<class Read, class Hash, class Digest>
bool verifyIntegrity(
    uint64_t total,
    size_t chunkSize,
    Budget& budget,
    const Cancellation& cancel,
    Read&& read,
    Hash& hash,
    const Digest& expected)
{
    if (!chunkSize || !total)
        return false;

    const auto capacity = static_cast<size_t>(
        std::min<uint64_t>(chunkSize, total));

    Reservation reservation(budget, capacity);

    if (!reservation)
        return false;

    try {
        std::vector<uint8_t> buffer(capacity);

        for (uint64_t offset = 0; offset < total;) {
            if (cancel.requested())
                return false;

            const auto count = static_cast<size_t>(
                std::min<uint64_t>(
                    capacity, total - offset));

            std::span<uint8_t> bytes(
                buffer.data(), count);

            if (!read(offset, bytes))
                return false;

            hash.update(bytes);
            offset += count;
        }

        return !cancel.requested() &&
               hash.finish() == expected;

    } catch (...) {
        return false;
    }
}

// 13 — Unpublished output transaction
//
// Rollback must be noexcept and remove only
// the staging destination.

template<class Rollback>
class Publication {
    Rollback rollback_;
    bool committed_{false};

public:
    explicit Publication(Rollback rollback)
        : rollback_(std::move(rollback)) {}

    Publication(const Publication&) = delete;
    Publication& operator=(const Publication&) = delete;

    ~Publication() noexcept {
        if (!committed_)
            rollback_();
    }

    void commit() noexcept {
        committed_ = true;
    }
};

// 14 — Verified reconstruction publication
//
// publish() must perform an atomic publication
// or return false without replacing valid output.

template<class Decode, class Sink,
         class Verify, class Publish, class Rollback>
Receipt reconstructAndPublish(
    uint64_t total,
    size_t chunkSize,
    Budget& budget,
    const Cancellation& cancel,
    Decode&& decode,
    Sink&& sink,
    Verify&& verify,
    Publish&& publish,
    Rollback&& rollback)
{
    Publication transaction(
        std::forward<Rollback>(rollback));

    auto receipt = reconstruct(
        total, chunkSize, budget, cancel,
        std::forward<Decode>(decode),
        std::forward<Sink>(sink));

    if (!receipt.passed())
        return receipt;

    if (cancel.requested()) {
        receipt.result = Result::Cancelled;
        return receipt;
    }

    try {
        if (!verify()) {
            receipt.result = Result::IntegrityFailed;
            return receipt;
        }

        if (cancel.requested()) {
            receipt.result = Result::Cancelled;
            return receipt;
        }

        if (!publish()) {
            receipt.result = Result::PublicationFailed;
            return receipt;
        }

        transaction.commit();

    } catch (...) {
        receipt.result = Result::PublicationFailed;
    }

    return receipt;
}

// 15 — Memoryless execution contract
struct MemorylessReceipt {
    uint64_t persistentDecodedBytes{};
    uint64_t peakScratchBytes{};
    uint64_t scratchLimit{};
    uint64_t outstandingLeases{};
    uint64_t activeTickets{};
    uint64_t reconstructedBytes{};
    bool integrityVerified{};

    bool passed() const noexcept {
        return reconstructedBytes > 0 &&
               persistentDecodedBytes == 0 &&
               peakScratchBytes <= scratchLimit &&
               outstandingLeases == 0 &&
               activeTickets == 0 &&
               integrityVerified;
    }
};

} // namespace RawrXD::REAP::Production