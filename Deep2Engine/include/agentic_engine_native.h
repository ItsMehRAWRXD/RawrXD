#pragma once

#include <string>
#include <memory>

/**
 * @class AgenticEngineNative
 * @brief Native C++20 interface for AgenticEngine (no Qt dependencies)
 *
 * Provides the subset of AgenticEngine functionality needed by AgenticExecutor,
 * using only standard C++ types.
 */
class AgenticEngineNative {
public:
    virtual ~AgenticEngineNative() = default;

    virtual std::string generateResponse(const std::string& prompt) = 0;
    virtual std::string generateCode(const std::string& specification) = 0;
    virtual bool isModelLoaded() const = 0;
    virtual std::string currentModelPath() const = 0;
};
