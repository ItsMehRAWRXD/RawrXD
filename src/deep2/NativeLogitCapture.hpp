#pragma once

#include <cstdint>
#include <cmath>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <string>
#include <utility>
#include <vector>

namespace RawrXD::Deep2::Parity {

static_assert(sizeof(float) == 4 && std::numeric_limits<float>::is_iec559,
              "IEEE754 binary32 is required for native logit capture");

inline constexpr std::uint32_t CaptureMagic = 0x474C5852u; // "RXLG" LE
inline constexpr std::uint32_t CaptureVersion = 1;

inline bool WriteU32(std::ostream& stream, std::uint32_t value) {
    const unsigned char bytes[4] = {
        static_cast<unsigned char>(value),
        static_cast<unsigned char>(value >> 8),
        static_cast<unsigned char>(value >> 16),
        static_cast<unsigned char>(value >> 24)};
    stream.write(reinterpret_cast<const char*>(bytes), sizeof(bytes));
    return static_cast<bool>(stream);
}

inline bool ReadU32(std::istream& stream, std::uint32_t& value) {
    unsigned char bytes[4]{};
    stream.read(reinterpret_cast<char*>(bytes), sizeof(bytes));
    if (!stream) return false;
    value = std::uint32_t(bytes[0]) | (std::uint32_t(bytes[1]) << 8) |
            (std::uint32_t(bytes[2]) << 16) | (std::uint32_t(bytes[3]) << 24);
    return true;
}

struct LogitFrame {
    std::uint32_t position = 0;
    std::uint32_t inputToken = 0;
    std::vector<float> values;
};

class CaptureWriter final {
public:
    CaptureWriter(const std::filesystem::path& path, std::uint32_t vocabulary,
                  std::uint32_t positions)
        : path_(path), vocabulary_(vocabulary), positions_(positions) {
        if (path.empty() || vocabulary == 0 || vocabulary > 1048576 || positions == 0) return;
        // A published capture is immutable release evidence. Never truncate it
        // while attempting a new capture, or publish an incomplete frame stream.
        std::error_code error;
        if (std::filesystem::exists(path_, error) || error) return;
        static std::atomic<std::uint64_t> serial{0};
        const auto tick = std::chrono::steady_clock::now().time_since_epoch().count();
        for (unsigned attempt = 0; attempt < 8; ++attempt) {
            pendingPath_ = path_;
            pendingPath_ += ".pending-" + std::to_string(tick) + "-" +
                            std::to_string(serial.fetch_add(1, std::memory_order_relaxed));
            error.clear();
            if (std::filesystem::exists(pendingPath_, error)) continue;
            if (error) return;
            stream_.open(pendingPath_, std::ios::binary | std::ios::trunc);
            if (stream_.is_open()) { ownsFile_ = true; break; }
            stream_.clear();
        }
        ready_ = ownsFile_ && WriteU32(stream_, CaptureMagic) &&
                 WriteU32(stream_, CaptureVersion) && WriteU32(stream_, vocabulary_) &&
                 WriteU32(stream_, positions_);
    }

    // Pending files are never valid evidence, even when Finish() fails.
    ~CaptureWriter() {
        if (stream_.is_open()) stream_.close();
        if (ownsFile_) {
            std::error_code ec;
            std::filesystem::remove(pendingPath_, ec);
        }
    }

    bool Append(std::uint32_t position, std::uint32_t inputToken,
                const std::vector<float>& logits) {
        if (!ready_ || written_ >= positions_ || position != written_ ||
            inputToken >= vocabulary_ || logits.size() != vocabulary_) {
            return false;
        }
        for (float value : logits) {
            if (!std::isfinite(value)) return false;
        }
        if (!WriteU32(stream_, position) || !WriteU32(stream_, inputToken)) {
            ready_ = false;
            return false;
        }
        unsigned char bytes[4096];
        for (std::size_t offset=0; offset<logits.size();) {
            const auto count=(std::min)(std::size_t{1024},logits.size()-offset);
            for(std::size_t i=0;i<count;++i) {
                std::uint32_t bits=0; std::memcpy(&bits,&logits[offset+i],4);
                for(unsigned j=0;j<4;++j) bytes[i*4+j]=static_cast<unsigned char>(bits>>(8*j));
            }
            stream_.write(reinterpret_cast<const char*>(bytes),static_cast<std::streamsize>(count*4));
            if(!stream_) { ready_=false; return false; }
            offset+=count;
        }
        ++written_;
        return true;
    }

    bool Finish() {
        if (!ready_ || written_ != positions_) return false;
        stream_.flush();
        const bool flushed = static_cast<bool>(stream_);
        stream_.close();
        const bool closed = !stream_.fail();
        ready_ = false;
        if (!flushed || !closed) return false;
        // Same-directory hard-link publication is atomic and never replaces
        // an existing filename, even if another writer raced our constructor.
        // Fail closed on filesystems that do not support this guarantee.
        std::error_code ec;
        std::filesystem::create_hard_link(pendingPath_, path_, ec);
        if (ec) return false;
        published_ = true;
        std::filesystem::remove(pendingPath_, ec);
        return true;
    }

private:
    std::filesystem::path path_;
    std::filesystem::path pendingPath_;
    bool ownsFile_ = false;
    bool published_ = false;
    std::ofstream stream_;
    std::uint32_t vocabulary_ = 0;
    std::uint32_t positions_ = 0;
    std::uint32_t written_ = 0;
    bool ready_ = false;
};

class CaptureReader final {
public:
    explicit CaptureReader(const std::filesystem::path& path)
        : sourcePath_(path), stream_(path, std::ios::binary) {
        std::uint32_t magic = 0;
        std::uint32_t version = 0;
        if (!ReadU32(stream_, magic) || !ReadU32(stream_, version) ||
            !ReadU32(stream_, vocabulary_) || !ReadU32(stream_, positions_)) {
            return;
        }
        if (magic != CaptureMagic || version != CaptureVersion || vocabulary_ == 0 ||
            vocabulary_ > 1048576 || positions_ == 0) {
            return;
        }
        const std::uint64_t expected = 16ull + std::uint64_t(positions_) *
            (8ull + 4ull * std::uint64_t(vocabulary_));
        stream_.seekg(0, std::ios::end);
        const auto bytes = stream_.tellg();
        if (bytes < std::streampos(0) ||
            expected > static_cast<std::uint64_t>((std::numeric_limits<std::streamoff>::max)()) ||
            static_cast<std::uint64_t>(static_cast<std::streamoff>(bytes)) != expected) return;
        stream_.seekg(16, std::ios::beg);
        ready_ = static_cast<bool>(stream_);
    }

    // A capture is evidence from one data source. Two file handles pointing
    // at the same inode/file ID, including via hard links or symlinks, are
    // NOT independent reference/native evidence. An identity lookup error
    // also fails closed instead of silently permitting a self-comparison.
    bool SharesSourceWith(const CaptureReader& other) const noexcept {
        if (sourcePath_.empty() || other.sourcePath_.empty()) return true;
        std::error_code error;
        const bool same = std::filesystem::equivalent(sourcePath_, other.sourcePath_, error);
        return static_cast<bool>(error) || same;
    }

    bool Ready() const noexcept { return ready_; }
    const std::filesystem::path& SourcePath() const noexcept { return sourcePath_; }
    std::uint32_t Vocabulary() const noexcept { return vocabulary_; }
    std::uint32_t Positions() const noexcept { return positions_; }
    std::uint32_t FramesRead() const noexcept { return read_; }
    bool Complete() const noexcept { return ready_ && read_==positions_; }

    bool Next(LogitFrame& output) {
        if (!ready_ || read_ >= positions_) return false;
        auto& pending = scratch_;
        if (!ReadU32(stream_, pending.position) || !ReadU32(stream_, pending.inputToken) ||
            pending.position != read_ || pending.inputToken >= vocabulary_) {
            ready_ = false;
            return false;
        }
        try { pending.values.resize(vocabulary_); }
        catch (...) { ready_=false;return false; }
        unsigned char bytes[4096];
        for(std::size_t offset=0;offset<pending.values.size();) {
            const auto count=(std::min)(std::size_t{1024},pending.values.size()-offset);
            stream_.read(reinterpret_cast<char*>(bytes),static_cast<std::streamsize>(count*4));
            if(!stream_) { ready_=false; return false; }
            for(std::size_t i=0;i<count;++i) {
                std::uint32_t bits=0;
                for(unsigned j=0;j<4;++j) bits|=std::uint32_t(bytes[i*4+j])<<(8*j);
                auto& value=pending.values[offset+i]; std::memcpy(&value,&bits,4);
                if(!std::isfinite(value)) { ready_=false; return false; }
            }
            offset+=count;
        }
        if(read_+1==positions_ && (stream_.peek()!=std::char_traits<char>::eof() || stream_.bad())) {
            ready_=false;return false;
        }
        ++read_;
        std::swap(output,pending);
        return true;
    }

private:
    std::filesystem::path sourcePath_;
    std::ifstream stream_;
    LogitFrame scratch_;
    std::uint32_t vocabulary_ = 0;
    std::uint32_t positions_ = 0;
    std::uint32_t read_ = 0;
    bool ready_ = false;
};

} // namespace RawrXD::Deep2::Parity
