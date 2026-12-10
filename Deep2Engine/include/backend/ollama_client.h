#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include <functional>
#include <map>

namespace RawrXD {
namespace Backend {

// Callback types for streaming requests.
using StreamCallback   = std::function<void(const class OllamaResponse&)>;
using ErrorCallback    = std::function<void(const std::string&)>;
using CompletionCallback = std::function<void(const class OllamaResponse&)>;

// A single model entry from /api/tags.
struct OllamaModel {
    std::string name;
    std::string modified_at;
    std::uint64_t size = 0;
    std::string digest;
    std::string format;
    std::string family;
    std::string parameter_size;
    std::string quantization_level;
};

// Request for /api/generate.
struct OllamaGenerateRequest {
    std::string model;
    std::string prompt;
    bool stream = false;
    std::map<std::string, std::string> options;
};

// One chat message.
struct OllamaChatMessage {
    std::string role;
    std::string content;
};

// Request for /api/chat.
struct OllamaChatRequest {
    std::string model;
    std::vector<OllamaChatMessage> messages;
    bool stream = false;
};

// Response from /api/generate or /api/chat.
struct OllamaResponse {
    std::string model;
    std::string response;
    bool done = false;
    std::uint64_t total_duration = 0;
    std::uint64_t prompt_eval_count = 0;
    std::uint64_t eval_count = 0;
    std::uint64_t load_duration = 0;
    std::uint64_t prompt_eval_duration = 0;
    std::uint64_t eval_duration = 0;
};

// Client for the Ollama REST API (http://localhost:11434).
class OllamaClient {
public:
    explicit OllamaClient(const std::string& base_url = "http://localhost:11434");
    ~OllamaClient();

    void setBaseUrl(const std::string& url);

    // Connection checks.
    bool testConnection();
    std::string getVersion();
    bool isRunning();

    // Model listing.
    std::vector<OllamaModel> listModels();

    // Synchronous generate/chat.
    OllamaResponse generateSync(const OllamaGenerateRequest& request);
    OllamaResponse chatSync(const OllamaChatRequest& request);

    // Streaming generate/chat (callbacks invoked per chunk and on completion).
    bool generate(const OllamaGenerateRequest& request,
                  StreamCallback on_chunk,
                  ErrorCallback on_error,
                  CompletionCallback on_complete);

    bool chat(const OllamaChatRequest& request,
              StreamCallback on_chunk,
              ErrorCallback on_error,
              CompletionCallback on_complete);

    // Embeddings.
    std::vector<float> embeddings(const std::string& model, const std::string& prompt);

private:
    std::string m_base_url;
    int m_timeout_seconds = 300;

    std::string makeGetRequest(const std::string& endpoint);
    std::string makePostRequest(const std::string& endpoint, const std::string& json_body);
    bool makeStreamingPostRequest(const std::string& endpoint,
                                  const std::string& json_body,
                                  StreamCallback on_chunk,
                                  ErrorCallback on_error,
                                  CompletionCallback on_complete);

    // JSON helpers.
    std::string createGenerateRequestJson(const OllamaGenerateRequest& req);
    std::string createChatRequestJson(const OllamaChatRequest& req);

    OllamaResponse parseResponse(const std::string& json_str);
    std::vector<OllamaModel> parseModels(const std::string& json_str);
};

} // namespace Backend
} // namespace RawrXD
