#pragma once

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>

#if defined(_WIN32)
#include <windows.h>
#endif

namespace Deep2::ReapDigestCache {

struct Record {
    std::string path;
    uint64_t size = 0;
    int64_t writeTime = 0;
    std::string digest;
    uint64_t bytesHashed = 0;
};

struct Counters {
    uint64_t hits = 0;
    uint64_t misses = 0;
    uint64_t bytesHashed = 0;
};

inline int64_t WriteTime(const std::filesystem::path& path) {
    std::error_code ec;
    const auto value = std::filesystem::last_write_time(path, ec);
    return ec ? 0 : static_cast<int64_t>(value.time_since_epoch().count());
}

inline std::string Key(const std::filesystem::path& path) {
    std::error_code ec;
    const auto absolute = std::filesystem::weakly_canonical(path, ec);
    return (ec ? path : absolute).generic_string();
}

class Store {
public:
    bool Load(const std::filesystem::path& path) {
        std::lock_guard<std::mutex> guard(mutex_);
        records_.clear();
        cachePath_ = path;
        std::ifstream in(path, std::ios::binary);
        if (!in) return true; // A cache miss is a valid first-run state.
        std::string schema;
        if (!std::getline(in, schema) || schema != "RAWRXD_REAP_DIGEST_CACHE_001")
            return false;
        while (in) {
            Record record;
            if (!(in >> std::quoted(record.path) >> record.size >> record.writeTime
                  >> record.bytesHashed >> record.digest))
                break;
            if (record.digest.size() != 64) return false;
            records_[record.path] = std::move(record);
        }
        return !in.bad();
    }

    bool Lookup(const std::filesystem::path& path, std::string& digest) {
        std::lock_guard<std::mutex> guard(mutex_);
        const std::string key = Key(path);
        const auto it = records_.find(key);
        std::error_code ec;
        const uint64_t size = std::filesystem::file_size(path, ec);
        if (ec || it == records_.end() || it->second.size != size ||
            it->second.writeTime != WriteTime(path)) {
            ++counters_.misses;
            return false;
        }
        digest = it->second.digest;
        ++counters_.hits;
        return true;
    }

    void RecordFresh(const std::filesystem::path& path,
                     const std::string& digest, uint64_t bytesHashed) {
        std::lock_guard<std::mutex> guard(mutex_);
        std::error_code ec;
        const uint64_t size = std::filesystem::file_size(path, ec);
        if (ec || digest.size() != 64) return;
        Record record;
        record.path = Key(path);
        record.size = size;
        record.writeTime = WriteTime(path);
        record.digest = digest;
        record.bytesHashed = bytesHashed;
        records_[record.path] = std::move(record);
        counters_.bytesHashed += bytesHashed;
        dirty_ = true;
    }

    Counters counters() const {
        std::lock_guard<std::mutex> guard(mutex_);
        return counters_;
    }

    bool Save() {
        std::lock_guard<std::mutex> guard(mutex_);
        if (!dirty_ || cachePath_.empty()) return true;
        std::error_code ec;
        std::filesystem::create_directories(cachePath_.parent_path(), ec);
        if (ec) return false;

        const auto lockPath = cachePath_.string() + ".lock";
        bool locked = false;
        for (int attempt = 0; attempt != 100; ++attempt) {
            if (std::filesystem::create_directory(lockPath, ec)) {
                locked = true;
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        if (!locked) return false;

        const auto tempPath = cachePath_.string() + ".tmp";
        bool ok = false;
        {
            std::ofstream out(tempPath, std::ios::binary | std::ios::trunc);
            if (out) {
                out << "RAWRXD_REAP_DIGEST_CACHE_001\n";
                for (const auto& item : records_) {
                    const auto& record = item.second;
                    out << std::quoted(record.path) << ' ' << record.size << ' '
                        << record.writeTime << ' ' << record.bytesHashed << ' '
                        << record.digest << '\n';
                }
                out.close();
                ok = static_cast<bool>(out);
            }
        }
        if (ok) {
#if defined(_WIN32)
            ok = MoveFileExW(std::filesystem::path(tempPath).wstring().c_str(),
                             cachePath_.wstring().c_str(),
                             MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
#else
            std::filesystem::rename(tempPath, cachePath_, ec);
            ok = !ec;
#endif
        }
        std::filesystem::remove(lockPath, ec);
        if (ok) dirty_ = false;
        return ok;
    }

private:
    mutable std::mutex mutex_;
    std::filesystem::path cachePath_;
    std::unordered_map<std::string, Record> records_;
    Counters counters_;
    bool dirty_ = false;
};

} // namespace Deep2::ReapDigestCache
