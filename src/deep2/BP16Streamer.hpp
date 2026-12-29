// ============================================================================
// BP16Streamer.hpp — Real BP16 weight file reader with zero-copy mapping
// Provides zero-copy mapped weight access from BP16 files.
// ============================================================================

#ifndef BP16_STREAMER_HPP
#define BP16_STREAMER_HPP

#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>
#include <memory>

#ifdef _WIN32
#include <windows.h>
#else
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#endif

class BP16Streamer {
public:
    struct Record {
        std::string name;
        std::vector<size_t> dimensions;
        int type = 0;  // GGMLType enum value (int to avoid header coupling)
        size_t byteSize = 0;
        uint64_t byteOffset = 0;  // file offset to tensor data
    };

    BP16Streamer() = default;
    ~BP16Streamer() { close(); }

    bool open(const char* path);
    void close();

    const char* error() const;

    size_t tensorCount() const;
    size_t fileSize() const;

    const Record* find(const std::string& name) const;
    const std::vector<Record>& records() const;

    bool map_tensor(const std::string& name, const uint8_t*& data, size_t& bytes);

private:
    std::vector<Record> records_;
    mutable std::string lastError_;
    bool opened_ = false;
    size_t fileSize_ = 0;

#ifdef _WIN32
    HANDLE hFile_ = INVALID_HANDLE_VALUE;
    HANDLE hMapping_ = nullptr;
    uint8_t* mappedData_ = nullptr;
#else
    int fd_ = -1;
    uint8_t* mappedData_ = nullptr;
#endif
};

#endif // BP16_STREAMER_HPP
