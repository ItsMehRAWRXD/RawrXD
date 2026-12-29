// ScreenPilotModelHub.h — Screen Pilot / Remote Control (Batch 6 C05)
#pragma once

#include <string>

namespace ScreenPilot {

class ModelHub {
public:
    static ModelHub& Instance();

    bool Connect(const std::string& endpoint);
    void Disconnect();
    bool IsConnected() const;
    bool SendControlCommand(const std::string& command, std::string& response,
                            std::string& error);

    // Vision / multimodal inference (OpenAI-compatible provider).
    // ListModels queries the provider's model catalogue (GET /v1/models).
    bool ListModels(std::string& modelsJson, std::string& error);
    // HasVisionModel discovers a vision-capable model id from the catalogue.
    // Returns false with error set when the provider is unreachable or no
    // vision-capable model is available (explicit rejection, never a silent
    // fallback).
    bool HasVisionModel(std::string& modelId, std::string& error);
    // SendVision encodes a captured PNG (base64) + prompt as a multimodal
    // chat completion and returns the model's text answer. Enforces the
    // provider timeout; cancellation is handled by the caller's process exit.
    bool SendVision(const std::string& pngBase64, const std::string& prompt,
                    std::string& answer, std::string& error);
    void SetModel(const std::string& model) { m_model = model; }

private:
    ModelHub() = default;
    bool m_connected = false;
    std::string m_endpoint;
    std::string m_model;
};

} // namespace ScreenPilot
