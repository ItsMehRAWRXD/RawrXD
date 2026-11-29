#pragma once

#include <functional>
#include <string>
#include <vector>

namespace RawrXD {
namespace Backend {

// Native adapter for the Colibri engine (OpenAI-compatible local server).
class ColibriClient {
public:
    bool StartServer(std::string& error);
    bool Generate(const std::string& prompt, int maxTokens,
                  std::string& response, double& tokensPerSecond,
                  std::string& error);
    // C02: dynamic model discovery (GET /v1/models).
    bool DiscoverModels(std::vector<std::string>& models, std::string& error);
    // C05: incremental SSE streaming chat; onToken fires per delta.
    bool StreamChat(const std::string& prompt,
                    const std::function<void(const std::string&)>& onToken,
                    std::string& answer, std::string& error);
    // C07: cancellation during active generation.
    void Cancel() { m_cancel = true; }
    void Stop();

private:
    bool m_started = false;
    bool m_cancel = false;
};

} // namespace Backend
} // namespace RawrXD