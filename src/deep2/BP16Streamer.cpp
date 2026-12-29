// ============================================================================
// BP16Streamer.cpp — Real BP16 weight file reader with zero-copy mapping
// ============================================================================

#include "BP16Streamer.hpp"

#include <cstring>
#include <iostream>

// BP16 file format magic: "BP16"
static const uint32_t kBP16Magic = 0x36315042; // "BP16" little-endian

struct BP16FileHeader {
    uint32_t magic;          // "BP16"
    uint32_t version;        // format version
    uint32_t tensorCount;    // number of tensor records
    uint32_t reserved;       // padding
};

// ============================================================================
// BP16Streamer Implementation
// ============================================================================

bool BP16Streamer::open(const char* path) {
    close();  // Clean up any previous state

#ifdef _WIN32
    hFile_ = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, nullptr,
                         OPEN_EXISTING, FILE_ATTRIBUTE_READONLY, nullptr);
    if (hFile_ == INVALID_HANDLE_VALUE) {
        lastError_ = "Failed to open file: " + std::string(path);
        return false;
    }

    LARGE_INTEGER fileSize;
    if (!GetFileSizeEx(hFile_, &fileSize)) {
        lastError_ = "Failed to get file size";
        CloseHandle(hFile_);
        hFile_ = INVALID_HANDLE_VALUE;
        return false;
    }
    fileSize_ = static_cast<size_t>(fileSize.QuadPart);

    hMapping_ = CreateFileMapping(hFile_, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (!hMapping_) {
        lastError_ = "Failed to create file mapping";
        CloseHandle(hFile_);
        hFile_ = INVALID_HANDLE_VALUE;
        return false;
    }

    mappedData_ = static_cast<uint8_t*>(MapViewOfFile(hMapping_, FILE_MAP_READ, 0, 0, 0));
    if (!mappedData_) {
        lastError_ = "Failed to map view of file";
        CloseHandle(hMapping_);
        hMapping_ = nullptr;
        CloseHandle(hFile_);
        hFile_ = INVALID_HANDLE_VALUE;
        return false;
    }
#else
    fd_ = open(path, O_RDONLY);
    if (fd_ < 0) {
        lastError_ = "Failed to open file: " + std::string(path);
        return false;
    }

    struct stat st;
    if (fstat(fd_, &st) < 0) {
        lastError_ = "Failed to stat file";
        close(fd_);
        fd_ = -1;
        return false;
    }
    fileSize_ = static_cast<size_t>(st.st_size);

    mappedData_ = static_cast<uint8_t*>(mmap(nullptr, fileSize_, PROT_READ, MAP_PRIVATE, fd_, 0));
    if (mappedData_ == MAP_FAILED) {
        lastError_ = "Failed to mmap file";
        close(fd_);
        fd_ = -1;
        return false;
    }
#endif

    // Parse header
    if (!mappedData_ || fileSize_ < sizeof(BP16FileHeader)) {
        lastError_ = "File too small to contain BP16 header";
        close();
        return false;
    }

    const BP16FileHeader* header = reinterpret_cast<const BP16FileHeader*>(mappedData_);
    if (header->magic != kBP16Magic) {
        lastError_ = "Invalid BP16 magic number";
        close();
        return false;
    }

    size_t offset = sizeof(BP16FileHeader);
    uint32_t count = header->tensorCount;

    for (uint32_t i = 0; i < count; ++i) {
        if (offset + sizeof(uint32_t) > fileSize_) {
            lastError_ = "Truncated tensor record (name length)";
            close();
            return false;
        }
        uint32_t nameLen = *reinterpret_cast<const uint32_t*>(mappedData_ + offset);
        offset += sizeof(uint32_t);

        if (offset + nameLen > fileSize_) {
            lastError_ = "Truncated tensor record (name)";
            close();
            return false;
        }
        std::string name(reinterpret_cast<const char*>(mappedData_ + offset), nameLen);
        offset += nameLen;

        if (offset + sizeof(uint32_t) > fileSize_) {
            lastError_ = "Truncated tensor record (dim count)";
            close();
            return false;
        }
        uint32_t dimCount = *reinterpret_cast<const uint32_t*>(mappedData_ + offset);
        offset += sizeof(uint32_t);

        Record rec;
        rec.name = name;
        rec.dimensions.reserve(dimCount);
        size_t elemCount = 1;
        for (uint32_t d = 0; d < dimCount; ++d) {
            if (offset + sizeof(size_t) > fileSize_) {
                lastError_ = "Truncated tensor record (dimension)";
                close();
                return false;
            }
            size_t dim = *reinterpret_cast<const size_t*>(mappedData_ + offset);
            offset += sizeof(size_t);
            rec.dimensions.push_back(dim);
            elemCount *= dim;
        }

        if (offset + sizeof(int32_t) > fileSize_) {
            lastError_ = "Truncated tensor record (type)";
            close();
            return false;
        }
        rec.type = *reinterpret_cast<const int32_t*>(mappedData_ + offset);
        offset += sizeof(int32_t);

        if (offset + sizeof(uint64_t) > fileSize_) {
            lastError_ = "Truncated tensor record (byte offset)";
            close();
            return false;
        }
        rec.byteOffset = *reinterpret_cast<const uint64_t*>(mappedData_ + offset);
        offset += sizeof(uint64_t);

        if (offset + sizeof(uint64_t) > fileSize_) {
            lastError_ = "Truncated tensor record (byte size)";
            close();
            return false;
        }
        rec.byteSize = *reinterpret_cast<const uint64_t*>(mappedData_ + offset);
        offset += sizeof(uint64_t);

        // Verify tensor data fits in file
        if (rec.byteOffset + rec.byteSize > fileSize_) {
            lastError_ = "Tensor data extends beyond file";
            close();
            return false;
        }

        records_.push_back(std::move(rec));
    }

    opened_ = true;
    return true;
}

void BP16Streamer::close() {
    if (mappedData_) {
#ifdef _WIN32
        UnmapViewOfFile(mappedData_);
        if (hMapping_) CloseHandle(hMapping_);
        if (hFile_ != INVALID_HANDLE_VALUE) CloseHandle(hFile_);
#else
        munmap(mappedData_, fileSize_);
        if (fd_ >= 0) close(fd_);
        fd_ = -1;
#endif
        mappedData_ = nullptr;
        hMapping_ = nullptr;
        hFile_ = INVALID_HANDLE_VALUE;
        fileSize_ = 0;
    }
    records_.clear();
    lastError_.clear();
    opened_ = false;
}

const char* BP16Streamer::error() const {
    return lastError_.c_str();
}

size_t BP16Streamer::tensorCount() const {
    return records_.size();
}

size_t BP16Streamer::fileSize() const {
    return fileSize_;
}

const BP16Streamer::Record* BP16Streamer::find(const std::string& name) const {
    for (const auto& rec : records_) {
        if (rec.name == name) return &rec;
    }
    return nullptr;
}

const std::vector<BP16Streamer::Record>& BP16Streamer::records() const {
    return records_;
}

bool BP16Streamer::map_tensor(const std::string& name, const uint8_t*& data, size_t& bytes) {
    data = nullptr;
    bytes = 0;

    if (!opened_ || !mappedData_) {
        lastError_ = "Streamer not opened";
        return false;
    }

    const Record* rec = find(name);
    if (!rec) {
        lastError_ = "Tensor not found: " + name;
        return false;
    }

    data = mappedData_ + rec->byteOffset;
    bytes = rec->byteSize;
    return true;
}
