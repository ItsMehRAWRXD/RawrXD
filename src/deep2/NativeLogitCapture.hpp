#pragma once

#include <cstdint>
#include <cmath>
#include <algorithm>
#include <atomic>
#include <string>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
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
        : vocabulary_(vocabulary), positions_(positions) {
        if (vocabulary == 0 || vocabulary > 1048576 || positions == 0 || path.empty()) return;
        // An existing accepted capture is immutable evidence. Opening it with
        // truncation before a replacement is complete would destroy the proof.
        path_ = path;
        std::error_code ec;
        if (std::filesystem::exists(path_, ec) || ec) return;
        // create_directory is exclusive across threads/processes. A private
        // same-filesystem staging directory prevents partial target exposure.
        static std::atomic<std::uint64_t> nextStage{0};
        for (unsigned attempt = 0; attempt < 64; ++attempt) {
            const auto serial = nextStage.fetch_add(1, std::memory_order_relaxed) + 1;
            auto dir = path_;
            dir += ".stage-" + std::to_string(serial);
            ec.clear();
            if (std::filesystem::create_directory(dir, ec)) {
                stageDirectory_ = std::move(dir);
                stagedPath_ = stageDirectory_ / "capture.rxl";
                break;
            }
            if (ec) return;
        }
        if (stagedPath_.empty()) return;
        stream_.open(stagedPath_, std::ios::binary | std::ios::trunc);
        ready_ = static_cast<bool>(stream_) && WriteU32(stream_, CaptureMagic) &&
                 WriteU32(stream_, CaptureVersion) && WriteU32(stream_, vocabulary_) &&
                 WriteU32(stream_, positions_);
    }

    // No final file is created before Finish; remove only our private staging
    // artifacts, never a previously published target.
    ~CaptureWriter() {
        if (stream_.is_open()) stream_.close();
        std::error_code ec;
        if (!stagedPath_.empty()) std::filesystem::remove(stagedPath_, ec);
        ec.clear();
        if (!stageDirectory_.empty()) std::filesystem::remove(stageDirectory_, ec);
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
        if (!flushed || !closed || stagedPath_.empty()) return false;
        // Exclusive hard-link publication: a second writer cannot replace or
        // remove a completed capture, including during a concurrent race.
        // Unsupported filesystems fail closed, without a false PASS receipt.
        std::error_code ec;
        std::filesystem::create_hard_link(stagedPath_, path_, ec);
        published_ = !ec;
        return published_;
    }

private:
    std::filesystem::path path_;
    std::filesystem::path stageDirectory_;
    std::filesystem::path stagedPath_;
    bool published_ = false;
    std::ofstream stream_;
    std::uint32_t vocabulary_ = 0;
    std::uint32_t positions_ = 0;
    std::uint32_t written_ = 0;
    bool ready_ = false;
};

class CaptureReader final {
public:
    explicit CaptureReader(const std::filesystem::path& path) : stream_(path, std::ios::binary) {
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

    bool Ready() const noexcept { return ready_; }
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
    std::ifstream stream_;
    LogitFrame scratch_;
    std::uint32_t vocabulary_ = 0;
    std::uint32_t positions_ = 0;
    std::uint32_t read_ = 0;
    bool ready_ = false;
};

} // namespace RawrXD::Deep2::Parity
