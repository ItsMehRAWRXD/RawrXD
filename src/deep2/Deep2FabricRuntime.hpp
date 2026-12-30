#pragma once
// Deep2FabricRuntime.hpp - Fabric-leased deepseek2 inference for Deep2Engine.
// Every weight is read in place from a budgeted Fabric lease.
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace Deep2 {
namespace fabric {

class Runtime {
public:
    Runtime();
    ~Runtime();
    Runtime(const Runtime&) = delete;
    Runtime& operator=(const Runtime&) = delete;

    // concurrentModels divides the shared view budget between runtimes.
    bool load(const std::string& firstShard, uint32_t maxContext, std::string& error, uint32_t concurrentModels = 1);
    void reset();
    void setThreads(unsigned threads);
    void setLayerCallback(std::function<bool(uint32_t, uint32_t)> fn);
    bool forward(const std::vector<int32_t>& tokens, std::vector<float>& logits, std::string& error);

    std::vector<int32_t> encode(const std::string& text) const;
    std::string decode(int32_t id) const;
    bool isStop(int32_t id) const;
    uint32_t position() const;
    uint32_t maxContext() const;
    std::string describe() const;
    std::string stats() const;
    const char* backend() const;
    uint64_t leasedBytes() const;
    uint64_t kvBytes() const;
    uint64_t activationBytes() const;

private:
    struct Impl;
    std::unique_ptr<Impl> m_impl;
};

}  // namespace fabric
}  // namespace Deep2
