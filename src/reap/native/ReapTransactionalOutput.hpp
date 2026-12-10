#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <filesystem>
#include <utility>

namespace rawrxd::reap::native {

class TransactionalOutput {

    std::filesystem::path staging_;
    std::filesystem::path destination_;

    bool owned_ = false;
    bool published_ = false;

public:

    TransactionalOutput(
        std::filesystem::path staging,
        std::filesystem::path destination)
        : staging_(std::move(staging)),
          destination_(std::move(destination))
    {}

    TransactionalOutput(
        const TransactionalOutput&) = delete;

    TransactionalOutput& operator=(
        const TransactionalOutput&) = delete;

    bool create()
    {
        if (owned_ || published_ ||
            staging_ == destination_)
            return false;

        HANDLE file = CreateFileW(
            staging_.c_str(),
            GENERIC_WRITE,
            0,
            nullptr,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            nullptr);

        if (file == INVALID_HANDLE_VALUE)
            return false;

        owned_ = true;
        CloseHandle(file);
        return true;
    }

    const std::filesystem::path& staging()
        const noexcept
    {
        return staging_;
    }

    bool publish()
    {
        if (!owned_ || published_)
            return false;

        HANDLE file = CreateFileW(
            staging_.c_str(),
            GENERIC_WRITE,
            0,
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            nullptr);

        if (file == INVALID_HANDLE_VALUE)
            return false;

        const BOOL flushed =
            FlushFileBuffers(file);

        CloseHandle(file);

        if (!flushed)
            return false;

        if (!MoveFileExW(
                staging_.c_str(),
                destination_.c_str(),
                MOVEFILE_WRITE_THROUGH))
            return false;

        published_ = true;
        owned_ = false;
        return true;
    }

    ~TransactionalOutput()
    {
        if (owned_ && !published_) {
            DeleteFileW(staging_.c_str());
        }
    }
};

}