#include "deep2/RuntimeMemoryBudget.hpp"

#include <atomic>
#include <cassert>
#include <cstdlib>
#include <thread>
#include <vector>

int main() {
#if defined(_WIN32)
    _putenv_s("RAWRXD_RUNTIME_BUDGET_BYTES", "500");
#else
    setenv("RAWRXD_RUNTIME_BUDGET_BYTES", "500", 1);
#endif

    auto& budget = Deep2::ReapMemoryBudget::instance();
    std::atomic<unsigned> admitted{0};
    std::atomic<unsigned> attempted{0};
    std::atomic<bool> releaseGate{false};
    std::vector<std::thread> workers;
    for (unsigned i = 0; i < 10; ++i) {
        workers.emplace_back([&] {
            if (budget.reserve(100)) {
                admitted.fetch_add(1, std::memory_order_relaxed);
                attempted.fetch_add(1, std::memory_order_relaxed);
                while (!releaseGate.load(std::memory_order_acquire))
                    std::this_thread::yield();
                assert(budget.release(100));
            } else {
                attempted.fetch_add(1, std::memory_order_relaxed);
            }
        });
    }
    while (attempted.load(std::memory_order_acquire) != 10)
        std::this_thread::yield();
    releaseGate.store(true, std::memory_order_release);
    for (auto& worker : workers) worker.join();

    assert(admitted.load(std::memory_order_relaxed) <= 5);
    assert(budget.peak() <= 500);
    assert(budget.used() == 0);
    assert(budget.rejections() > 0);
    return 0;
}
