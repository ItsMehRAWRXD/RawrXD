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
    // C3: maxTokens > 0 adds an explicit "max_tokens" to the backend request so
    // the generation limit is enforced server-side (not by local truncation).
    // maxTokens == 0 preserves the historical unbounded behavior unless the
    // RAWRXD_COLIBRI_MAX_TOKENS acceptance override is set in the environment.
    bool StreamChat(const std::string& prompt,
                    const std::function<void(const std::string&)>& onToken,
                    std::string& answer, std::string& error,
                    int maxTokens = 0);
    // C07: cancellation during active generation.
    void Cancel() { m_cancel = true; }
    void Stop();

private:
    bool m_started = false;
    bool m_cancel = false;
};

} // namespace Backend
} // namespace RawrXD