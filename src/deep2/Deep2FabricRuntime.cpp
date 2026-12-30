#include "Deep2FabricRuntime.hpp"

#include "Deep2FabricBridge.hpp"
#include "../fabric_infer/DeepseekRuntime.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <filesystem>

namespace Deep2 {
namespace fabric {

struct Runtime::Impl {
    fabric_infer::DeepseekRuntime rt;
};

namespace {
int64_t mapShared(const std::string& path) {
    uint64_t id = 0;
    return ShardId(path, id) ? static_cast<int64_t>(id) : -1;
}
}  // namespace

Runtime::Runtime() : m_impl(std::make_unique<Impl>()) {}
Runtime::~Runtime() = default;

bool Runtime::load(const std::string& firstShard, uint32_t maxContext, std::string& error, uint32_t concurrentModels) {
    if (!Enabled()) {
        error = "Fabric is not enabled";
        return false;
    }
    fabric_infer::RuntimeOptions o;
    o.shardMapper = mapShared;
    o.threads = 2;
    if (const char* t = std::getenv("RAWRXD_DEEP2_THREADS")) {
        const unsigned long n = std::strtoul(t, nullptr, 10);
        if (n >= 1 && n <= 256) o.threads = static_cast<unsigned>(n);
    }
    if (maxContext) o.maxContext = maxContext;
    // Parity runs against llama.cpp follow the GGUF routing metadata only.
    if (const char* g = std::getenv("RAWRXD_FABRIC_GGUF_ROUTING"); g && g[0] == '1') o.groupRouting = 0;
    // Attention holds two leases at once, so each window gets half the budget.
    const uint64_t budget = Snapshot().viewBudget;
    const uint64_t shares = 2ull * (std::max)(1u, concurrentModels);
    o.windowBytes = (std::min<uint64_t>)(64ull << 20, (budget / shares) & ~uint64_t(0xFFFF));
    if (const char* d = std::getenv("RAWRXD_FABRIC_TRACE_DIR"); d && *d) {
        std::error_code ec;
        std::filesystem::create_directories(d, ec);
        o.traceDir = d;
    }
    return m_impl->rt.load(firstShard, o, error);
}

void Runtime::reset() { m_impl->rt.reset(); }
void Runtime::setThreads(unsigned threads) { m_impl->rt.setThreads(threads); }
void Runtime::setLayerCallback(std::function<bool(uint32_t, uint32_t)> fn) {
    m_impl->rt.setLayerCallback(std::move(fn));
}
bool Runtime::forward(const std::vector<int32_t>& tokens, std::vector<float>& logits, std::string& error) {
    return m_impl->rt.forward(tokens, logits, error);
}
std::vector<int32_t> Runtime::encode(const std::string& text) const { return m_impl->rt.tokenizer().encode(text); }
std::string Runtime::decode(int32_t id) const { return m_impl->rt.tokenizer().decode(id); }
bool Runtime::isStop(int32_t id) const { return m_impl->rt.tokenizer().isStop(id); }
uint32_t Runtime::position() const { return m_impl->rt.position(); }
uint32_t Runtime::maxContext() const { return m_impl->rt.maxContext(); }
std::string Runtime::describe() const { return m_impl->rt.describe(); }

const char* Runtime::backend() const { return m_impl->rt.backend(); }
uint64_t Runtime::leasedBytes() const { return m_impl->rt.stats().weightBytes; }
uint64_t Runtime::kvBytes() const { return m_impl->rt.kvBytes(); }
uint64_t Runtime::activationBytes() const { return m_impl->rt.stats().peakActivationBytes; }

std::string Runtime::stats() const {
    const auto& s = m_impl->rt.stats();
    char buf[256];
    std::snprintf(buf, sizeof(buf),
                  "weight_bytes=%llu leases=%llu peak_lease=%llu lease_s=%.3f fault_s=%.3f kv=%llu backend=%s "
                  "masm_layers=%llu",
                  (unsigned long long)s.weightBytes, (unsigned long long)s.leases,
                  (unsigned long long)s.peakPinnedBytes, s.leaseSeconds, s.faultSeconds,
                  (unsigned long long)m_impl->rt.kvBytes(), m_impl->rt.backend(),
                  (unsigned long long)s.masmLayers);
    return buf;
}

}  // namespace fabric
}  // namespace Deep2
