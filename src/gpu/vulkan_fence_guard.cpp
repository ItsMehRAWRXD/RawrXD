#include "vulkan_fence_guard.hpp"

#include <cstdio>
#include <vector>

namespace rawrxd::gpu {

namespace {

uint64_t QueryNowNs() noexcept {
    static LARGE_INTEGER freq = []() noexcept {
        LARGE_INTEGER f{};
        ::QueryPerformanceFrequency(&f);
        return f;
    }();
    LARGE_INTEGER now{};
    ::QueryPerformanceCounter(&now);
    if (freq.QuadPart <= 0) {
        return 0ULL;
    }
    // Avoid 64-bit overflow on uptime > ~180s: split seconds and remainder
    const uint64_t ticks = static_cast<uint64_t>(now.QuadPart);
    const uint64_t f = static_cast<uint64_t>(freq.QuadPart);
    const uint64_t secs = ticks / f;
    const uint64_t rem = ticks % f;
    return secs * 1'000'000'000ULL + (rem * 1'000'000'000ULL) / f;
}

bool FileExistsW(const std::wstring& path) noexcept {
    const DWORD attrs = ::GetFileAttributesW(path.c_str());
    return (attrs != INVALID_FILE_ATTRIBUTES) && ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0);
}

std::wstring SearchDirectoryRecursiveForExe(const std::wstring& root_dir, const wchar_t* target_name, int max_depth) {
    if (max_depth < 0 || root_dir.empty()) {
        return {};
    }

    std::wstring candidate = root_dir;
    if (candidate.back() != L'\\' && candidate.back() != L'/') {
        candidate.push_back(L'\\');
    }
    candidate += target_name;
    if (FileExistsW(candidate)) {
        return candidate;
    }

    if (max_depth == 0) {
        return {};
    }

    std::wstring pattern = root_dir;
    if (pattern.back() != L'\\' && pattern.back() != L'/') {
        pattern.push_back(L'\\');
    }
    pattern += L"*";

    WIN32_FIND_DATAW ffd{};
    HANDLE hFind = ::FindFirstFileW(pattern.c_str(), &ffd);
    if (hFind == INVALID_HANDLE_VALUE) {
        return {};
    }

    std::wstring found;
    do {
        if ((ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            if (wcscmp(ffd.cFileName, L".") == 0 || wcscmp(ffd.cFileName, L"..") == 0) {
                continue;
            }
            if (wcscmp(ffd.cFileName, L".git") == 0 || wcscmp(ffd.cFileName, L"CMakeFiles") == 0) {
                continue;
            }
            std::wstring sub = root_dir;
            if (sub.back() != L'\\' && sub.back() != L'/') {
                sub.push_back(L'\\');
            }
            sub += ffd.cFileName;
            found = SearchDirectoryRecursiveForExe(sub, target_name, max_depth - 1);
            if (!found.empty()) {
                break;
            }
        }
    } while (::FindNextFileW(hFind, &ffd) != 0);

    ::FindClose(hFind);
    return found;
}

} // namespace

FenceWaitDiagnostics WaitForFenceBounded(
    RawVkDevice device,
    RawVkFence fence,
    uint64_t requested_timeout_ns,
    PfnVkWaitForFences pfn_wait,
    PfnVkGetFenceStatus pfn_status) noexcept {
    FenceWaitDiagnostics diag{};
    diag.effective_timeout_ns = SanitizeFenceTimeoutNs(requested_timeout_ns);

    if (!device || fence == 0ULL || !pfn_wait) {
        diag.vk_result = kRawVkErrorDeviceLost;
        return diag;
    }

    // Fast path: non-blocking status check if available.
    // Handle VK_NOT_READY (1) by falling through to the bounded wait loop.
    if (pfn_status) {
        const RawVkResult st = pfn_status(device, fence);
        if (st == kRawVkSuccess) {
            diag.vk_result = kRawVkSuccess;
            diag.poll_iterations = 1;
            return diag;
        }
        if (st == kRawVkErrorDeviceLost) {
            diag.vk_result = kRawVkErrorDeviceLost;
            diag.device_lost = true;
            diag.poll_iterations = 1;
            return diag;
        }
        // VK_NOT_READY or any other value -> proceed to bounded wait loop below.
    }

    const uint64_t start_ns = QueryNowNs();
    const uint64_t deadline_ns = start_ns + diag.effective_timeout_ns;

    while (true) {
        ++diag.poll_iterations;
        const uint64_t now_ns = QueryNowNs();
        if (now_ns >= deadline_ns) {
            // Deadline reached: do a final status check before declaring timeout.
            // The fence may have been signaled between the last poll and now.
            if (pfn_status) {
                const RawVkResult st = pfn_status(device, fence);
                if (st == kRawVkSuccess) {
                    diag.elapsed_ns = QueryNowNs() - start_ns;
                    diag.vk_result = kRawVkSuccess;
                    return diag;
                }
                if (st == kRawVkErrorDeviceLost) {
                    diag.elapsed_ns = QueryNowNs() - start_ns;
                    diag.vk_result = kRawVkErrorDeviceLost;
                    diag.device_lost = true;
                    return diag;
                }
            }
            diag.elapsed_ns = now_ns - start_ns;
            diag.vk_result = kRawVkTimeout;
            diag.timed_out = true;
            break;
        }

        const uint64_t remaining_ns = deadline_ns - now_ns;
        const uint64_t slice_ns = (remaining_ns < kFencePollQuantumNs) ? remaining_ns : kFencePollQuantumNs;

        const RawVkResult res = pfn_wait(device, 1U, &fence, 1U, slice_ns);
        if (res == kRawVkSuccess) {
            diag.elapsed_ns = QueryNowNs() - start_ns;
            diag.vk_result = kRawVkSuccess;
            break;
        }
        if (res == kRawVkErrorDeviceLost) {
            diag.elapsed_ns = QueryNowNs() - start_ns;
            diag.vk_result = kRawVkErrorDeviceLost;
            diag.device_lost = true;
            break;
        }
        if (res != kRawVkTimeout && res != kRawVkNotReady) {
            diag.elapsed_ns = QueryNowNs() - start_ns;
            diag.vk_result = res;
            break;
        }
    }

    return diag;
}

FenceWaitDiagnostics SubmitAndWaitBounded(
    RawVkDevice device,
    RawVkQueue queue,
    uint32_t submit_count,
    const void* p_submits,
    RawVkFence fence,
    uint64_t requested_timeout_ns,
    PfnVkQueueSubmit pfn_submit,
    PfnVkWaitForFences pfn_wait,
    PfnVkResetFences pfn_reset,
    PfnVkGetFenceStatus pfn_status) noexcept {
    FenceWaitDiagnostics diag{};
    diag.effective_timeout_ns = SanitizeFenceTimeoutNs(requested_timeout_ns);

    if (!device || !queue || fence == 0ULL || !pfn_submit || !pfn_wait) {
        diag.vk_result = kRawVkErrorDeviceLost;
        return diag;
    }

    if (pfn_reset) {
        const RawVkResult rst_pre = pfn_reset(device, 1U, &fence);
        if (rst_pre != kRawVkSuccess) {
            diag.vk_result = rst_pre;
            diag.device_lost = (rst_pre == kRawVkErrorDeviceLost);
            return diag;
        }
    }

    const RawVkResult sub_res = pfn_submit(queue, submit_count, p_submits, fence);
    if (sub_res != kRawVkSuccess) {
        diag.vk_result = sub_res;
        diag.device_lost = (sub_res == kRawVkErrorDeviceLost);
        return diag;
    }

    diag = WaitForFenceBounded(device, fence, diag.effective_timeout_ns, pfn_wait, pfn_status);
    if (diag.vk_result == kRawVkSuccess && pfn_reset) {
        (void)pfn_reset(device, 1U, &fence);
    }
    return diag;
}

bool ResolveGlobalVulkanFenceProcs(
    PfnVkQueueSubmit* out_submit,
    PfnVkWaitForFences* out_wait,
    PfnVkResetFences* out_reset,
    PfnVkGetFenceStatus* out_status) noexcept {
    HMODULE hVk = ::GetModuleHandleW(L"vulkan-1.dll");
    if (!hVk) {
        hVk = ::LoadLibraryW(L"vulkan-1.dll");
    }
    if (!hVk) {
        return false;
    }

    auto submit = reinterpret_cast<PfnVkQueueSubmit>(::GetProcAddress(hVk, "vkQueueSubmit"));
    auto wait   = reinterpret_cast<PfnVkWaitForFences>(::GetProcAddress(hVk, "vkWaitForFences"));
    auto reset  = reinterpret_cast<PfnVkResetFences>(::GetProcAddress(hVk, "vkResetFences"));
    auto status = reinterpret_cast<PfnVkGetFenceStatus>(::GetProcAddress(hVk, "vkGetFenceStatus"));

    if (out_submit) *out_submit = submit;
    if (out_wait)   *out_wait   = wait;
    if (out_reset)  *out_reset  = reset;
    if (out_status) *out_status = status;

    return (submit != nullptr) && (wait != nullptr) && (reset != nullptr);
}

std::wstring LocateLlamaSimpleExecutable(const std::wstring& workspace_root) {
    // 1. Check PATH via SearchPathW
    wchar_t path_buf[MAX_PATH]{};
    const DWORD len = ::SearchPathW(nullptr, L"llama-simple.exe", nullptr, MAX_PATH, path_buf, nullptr);
    if (len > 0 && len < MAX_PATH) {
        return std::wstring(path_buf, len);
    }

    // 2. Check common build subdirectories under workspace_root
    const std::vector<std::wstring> probe_dirs = {
        workspace_root + L"\\build\\bin\\Release",
        workspace_root + L"\\build\\Release",
        workspace_root + L"\\third_party\\llama.cpp\\build\\bin\\Release",
        workspace_root + L"\\llama.cpp\\build\\bin\\Release",
        L"F:\\llama.cpp\\build\\bin\\Release",
        L"C:\\llama.cpp\\build\\bin\\Release"
    };

    for (const auto& dir : probe_dirs) {
        const std::wstring candidate = dir + L"\\llama-simple.exe";
        if (FileExistsW(candidate)) {
            return candidate;
        }
    }

    // 3. Bounded recursive search (depth <= 4) inside workspace_root
    return SearchDirectoryRecursiveForExe(workspace_root, L"llama-simple.exe", 4);
}

} // namespace rawrxd::gpu