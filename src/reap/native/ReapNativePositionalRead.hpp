#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>

namespace rawrxd::reap::native {

inline bool readExactAt(
    HANDLE file,
    uint64_t fileBytes,
    uint64_t offset,
    std::span<std::byte> output)
{
    if (file == INVALID_HANDLE_VALUE ||
        offset > fileBytes ||
        output.size() > fileBytes - offset)
        return false;

    HANDLE event = CreateEventW(
        nullptr, TRUE, FALSE, nullptr);

    if (!event)
        return false;

    size_t done = 0;
    bool success = true;

    while (done < output.size()) {

        ResetEvent(event);

        const uint64_t position =
            offset + done;

        const DWORD count =
            static_cast<DWORD>(
                std::min<size_t>(
                    output.size() - done,
                    16u * 1024u * 1024u));

        OVERLAPPED operation{};

        operation.Offset =
            static_cast<DWORD>(position);

        operation.OffsetHigh =
            static_cast<DWORD>(position >> 32);

        operation.hEvent = event;

        DWORD received = 0;

        BOOL ok = ReadFile(
            file,
            output.data() + done,
            count,
            &received,
            &operation);

        if (!ok &&
            GetLastError() == ERROR_IO_PENDING) {

            ok = GetOverlappedResult(
                file,
                &operation,
                &received,
                TRUE);
        }

        if (!ok || received != count) {
            success = false;
            break;
        }

        done += received;
    }

    CloseHandle(event);
    return success;
}

}