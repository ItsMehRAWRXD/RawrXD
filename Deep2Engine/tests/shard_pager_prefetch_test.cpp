// The prefetch lifecycle of the paged weight store.
//
// The problem this suite exists for
// ---------------------------------
// The prefetch is fire-and-forget asynchronous I/O: a worker reads pages into
// the cache while the decode runs. A worker that throws - an allocation
// failure under a tight commit limit, or a read error - stores its exception
// in the std::future, and get() rethrows it.
//
// Two places called get() without guarding it, and both turned a background
// failure into a foreground crash:
//
//   * the destructor, where a throwing destructor calls std::terminate, so a
//     failed prefetch took the whole process down on the way out;
//   * prefetch() itself, which is the hot path, so a failed background read
//     raised an exception in the middle of a decode.
//
// The suite reproduces both. If the guard is removed, the process terminates
// or throws and the run fails loudly rather than silently.
//
// The output format matches the other suites in this tree:
//
//   RESULTS: <passed> passed, <failed> failed

#include "ShardPager.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool condition, const std::string& what)
{
    if (condition) {
        ++g_passed;
        std::cout << "PASS  " << what << "\n";
    } else {
        ++g_failed;
        std::cout << "FAIL  " << what << "\n";
    }
}

using deep2::PageCache;

} // namespace

int main()
{
    // 1. A prefetch worker that throws must not take the process down when
    //    the cache is destroyed.
    //
    //    This is the destructor case. Before the fix, the destructor called
    //    get() on a future whose worker had thrown, the destructor threw, and
    //    the process terminated. The test would die before it could report
    //    anything, so the check is that this code is reached at all.
    {
        PageCache cache(64u * 1024u * 1024u, 64u * 1024u);
        cache.setReader([](uint32_t, uint64_t, uint8_t*, size_t) -> bool {
            throw std::runtime_error("the read failed");
        });
        cache.prefetch(0, 0, 64u * 1024u);
        // Give the worker time to fail before the cache goes away.
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    check(true, "a prefetch worker that throws does not terminate the process when the cache is destroyed");

    // 2. A prefetch worker that throws must not raise into the caller of
    //    prefetch(), which is the hot path.
    {
        PageCache cache(64u * 1024u * 1024u, 64u * 1024u);
        cache.setReader([](uint32_t, uint64_t, uint8_t*, size_t) -> bool {
            throw std::runtime_error("the read failed");
        });

        bool threw = false;
        try {
            // The first call starts the worker. The second one reaps it, and
            // reaping a failed worker used to rethrow.
            for (int i = 0; i < 4; ++i) {
                cache.prefetch(0, static_cast<uint64_t>(i) * 64u * 1024u, 64u * 1024u);
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            }
        } catch (const std::exception&) {
            threw = true;
        }
        check(!threw, "a failed prefetch does not raise into the caller of prefetch()");
    }

    // 3. A prefetch that succeeds still makes the page resident.
    {
        std::atomic<int> reads{0};
        PageCache cache(64u * 1024u * 1024u, 64u * 1024u);
        cache.setReader([&reads](uint32_t, uint64_t, uint8_t* buf, size_t size) -> bool {
            ++reads;
            for (size_t i = 0; i < size; ++i) {
                buf[i] = static_cast<uint8_t>(i);
            }
            return true;
        });

        cache.prefetch(0, 0, 64u * 1024u);
        for (int i = 0; i < 20 && cache.pageCount() == 0; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        check(cache.pageCount() > 0, "a successful prefetch makes the page resident");
        check(reads.load() > 0, "the prefetch worker performed the read");
    }

    // 4. Replacing the reader while a prefetch is in flight must not race.
    //
    //    The swap assigns to a std::function, and a worker reads through it.
    //    Without the lock this is a data race on the function object. It is
    //    checked here as a smoke test: a reader is replaced many times while
    //    prefetches are in flight, and the run has to survive it. The
    //    authoritative check for this is a thread-sanitizer build.
    {
        std::atomic<int> reads{0};
        PageCache cache(64u * 1024u * 1024u, 64u * 1024u);
        cache.setReader([&reads](uint32_t, uint64_t, uint8_t* buf, size_t size) -> bool {
            ++reads;
            for (size_t i = 0; i < size; ++i) {
                buf[i] = 0;
            }
            return true;
        });

        std::atomic<bool> stop{false};
        std::thread swapper([&] {
            while (!stop.load()) {
                cache.setReader([&reads](uint32_t, uint64_t, uint8_t* buf, size_t size) -> bool {
                    ++reads;
                    for (size_t i = 0; i < size; ++i) {
                        buf[i] = 0;
                    }
                    return true;
                });
            }
        });

        for (int i = 0; i < 200; ++i) {
            cache.prefetch(0, static_cast<uint64_t>(i % 16) * 64u * 1024u, 64u * 1024u);
        }
        stop.store(true);
        swapper.join();
        check(true, "replacing the reader while prefetches are in flight survives the run");
    }

    std::cout << "\nRESULTS: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
