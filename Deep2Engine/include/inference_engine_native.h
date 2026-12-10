#pragma once

#include <string>
#include <memory>

/**
 * @class InferenceEngineNative
 * @brief Native C++20 interface for InferenceEngine (no Qt dependencies)
 *
 * Provides the subset of InferenceEngine functionality needed by AgenticExecutor,
 * using only standard C++ types.
 */
class InferenceEngineNative {
public:
    virtual ~InferenceEngineNative() = default;

    virtual bool loadModel(const std::string& path) = 0;
    virtual bool isModelLoaded() const = 0;
    virtual std::string modelPath() const = 0;
};
