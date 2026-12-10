#pragma once
// PC107-PC112 Increment 01: bounded, request-scoped diagnostic capture.
// Disabled by default. No global mutable state. No inference-math changes.
// Checked size arithmetic; budget exhaustion stops capture without corruption.
#include <cstdint>
#include <cstddef>
#include <span>
#include <vector>
#include <limits>
#include <filesystem>
#include <fstream>

namespace deep2::diagnostic {

struct CaptureRecord {
    std::uint32_t layer = 0;
    std::uint32_t tokenPosition = 0;
    std::uint32_t operation = 0;
    std::uint32_t elementType = 0;
    std::uint64_t elementCount = 0;
    std::uint64_t payloadBytes = 0;
    std::uint64_t payloadOffset = 0;
};

static_assert(sizeof(CaptureRecord) == 40);

class Capture {
    bool enabled_ = false;
    std::uint64_t limit_ = 0;
    std::uint64_t used_ = 0;
    bool truncated_ = false;
    std::vector<CaptureRecord> records_;
    std::vector<std::byte> payload_;
    std::filesystem::path exportPath_;

    static bool add(std::uint64_t& a, std::uint64_t b) noexcept {
        if (b > std::numeric_limits<std::uint64_t>::max() - a) return false;
        a += b; return true;
    }
    static bool mul(std::uint64_t a, std::uint64_t b, std::uint64_t& out) noexcept {
        if (a && b > std::numeric_limits<std::uint64_t>::max() / a) return false;
        out = a * b; return true;
    }

public:
    Capture() = default;
    explicit Capture(std::uint64_t byteLimit) : enabled_(true), limit_(byteLimit) {}

    bool enabled() const noexcept { return enabled_; }
    bool truncated() const noexcept { return truncated_; }
    std::uint64_t used() const noexcept { return used_; }
    std::uint64_t limit() const noexcept { return limit_; }
    const std::vector<CaptureRecord>& records() const noexcept { return records_; }
    std::span<const std::byte> payload() const noexcept { return payload_; }

    void setExportPath(const std::filesystem::path& p) { exportPath_ = p; }

    // Bounded binary export: magic "DCAP", u64 recordCount, u64 payloadBytes,
    // fixed CaptureRecord array, then raw payload bytes. Default-off (no path).
    bool exportTo(const std::filesystem::path& path) const {
        std::ofstream f(path, std::ios::binary | std::ios::trunc);
        if (!f) return false;
        const char magic[4] = {'D','C','A','P'};
        f.write(magic, 4);
        const std::uint64_t rc = records_.size();
        const std::uint64_t pb = payload_.size();
        f.write(reinterpret_cast<const char*>(&rc), 8);
        f.write(reinterpret_cast<const char*>(&pb), 8);
        for (const auto& r : records_)
            f.write(reinterpret_cast<const char*>(&r), sizeof(r));
        if (pb)
            f.write(reinterpret_cast<const char*>(payload_.data()),
                    static_cast<std::streamsize>(pb));
        return static_cast<bool>(f);
    }

    ~Capture() {
        if (!exportPath_.empty())
            exportTo(exportPath_);
    }

    // Returns false (and marks truncated) if the record exceeds the byte cap
    // or arithmetic overflows. Disabled capture is a no-op success.
    bool capture(std::uint32_t layer, std::uint32_t tokenPosition,
                 std::uint32_t operation, std::uint32_t elementType,
                 std::uint64_t elementCount, std::uint32_t elementSize,
                 std::span<const std::byte> values) {
        if (!enabled_) return true;
        if (truncated_) return false;
        if (elementSize == 0) { truncated_ = true; return false; }

        std::uint64_t payloadBytes = 0;
        if (!mul(elementCount, elementSize, payloadBytes)) { truncated_ = true; return false; }
        if (payloadBytes != values.size()) { truncated_ = true; return false; }

        const std::uint64_t header = sizeof(CaptureRecord);
        std::uint64_t needed = header;
        if (!add(needed, payloadBytes)) { truncated_ = true; return false; }
        if (needed > limit_ - used_) { truncated_ = true; return false; }

        CaptureRecord rec{};
        rec.layer = layer;
        rec.tokenPosition = tokenPosition;
        rec.operation = operation;
        rec.elementType = elementType;
        rec.elementCount = elementCount;
        rec.payloadBytes = payloadBytes;
        rec.payloadOffset = payload_.size();

        records_.push_back(rec);
        payload_.insert(payload_.end(), values.begin(), values.end());
        used_ += needed;
        return true;
    }
};

}