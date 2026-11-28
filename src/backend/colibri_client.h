#pragma once

#include <string>

namespace RawrXD {
namespace Backend {

// Native adapter for the Colibri engine (OpenAI-compatible local server).
class ColibriClient {
public:
    bool StartServer(std::string& error);
    bool Generate(const std::string& prompt, int maxTokens,
                  std::string& response, double& tokensPerSecond,
                  std::string& error);
    void Stop();

private:
    bool m_started = false;
};

} // namespace Backend
} // namespace RawrXD