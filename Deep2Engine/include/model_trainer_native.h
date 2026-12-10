#pragma once

#include <string>
#include <memory>

/**
 * @class ModelTrainerNative
 * @brief Native C++20 interface for ModelTrainer (no Qt dependencies)
 *
 * Provides the subset of ModelTrainer functionality needed by AgenticExecutor,
 * using only standard C++ types.
 */
class ModelTrainerNative {
public:
    virtual ~ModelTrainerNative() = default;

    virtual bool initialize(InferenceEngineNative* inference, const std::string& modelPath) = 0;
    virtual bool isTraining() const = 0;
};
