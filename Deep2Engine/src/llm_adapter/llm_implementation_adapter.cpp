// AIImplementationAdapter - Real LLM Connectivity Implementation
// Bridges AIImplementation with real LLM APIs (Ollama, OpenAI, Anthropic, etc.)
#include "llm_implementation_adapter.h"
#include "ai_implementation.h"
#include "llm_http_client.h"
#include "logging/logger.h"
#include "response_parser.h"
#include <nlohmann/json.hpp>

using json = nlohmann::json;

AIImplementationAdapter::AIImplementationAdapter()
    : m_currentBackend(LLMBackend::OLLAMA)
    , m_lastHealthCheck(0)
    , HEALTH_CHECK_INTERVAL(60000)
{
}

AIImplementationAdapter::~AIImplementationAdapter() = default;

bool AIImplementationAdapter::initialize(
    LLMBackend backend,
    const HTTPConfig& config,
    const AuthCredentials& credentials)
{
    m_httpClient = std::make_shared<LLMHttpClient>();
    m_logger = std::make_shared<Logger>("AIImplementationAdapter");

    if (!m_httpClient->initialize(backend, config, credentials)) {
        m_logger->error("Failed to initialize LLM HTTP client");
        return false;
    }

    m_currentBackend = backend;
    m_logger->info("AIImplementationAdapter initialized for backend: " +
                   std::to_string(static_cast<int>(backend)));
    return true;
}

CompletionResponse AIImplementationAdapter::executeCompletion(const CompletionRequest& request)
{
    CompletionResponse resp;
    if (!m_httpClient) {
        resp.success = false;
        resp.errorMessage = "Adapter not initialized";
        return resp;
    }

    APIRequest apiRequest;
    apiRequest.backend = m_currentBackend;
    apiRequest.endpoint = "/api/generate";
    apiRequest.method = "POST";
    apiRequest.body = json{
        {"model", request.prompt},  // Ollama uses "model" field; prompt is in request.prompt
        {"prompt", request.prompt},
        {"stream", false}
    };
    apiRequest.stream = false;

    APIResponse response = m_httpClient->makeRequest(apiRequest);

    resp.success = response.success;
    if (response.success) {
        resp.completion = response.body.value("response", "");
        resp.totalTokens = static_cast<int>(response.body.value("eval_count", 0));
    } else {
        resp.errorMessage = response.error;
    }
    return resp;
}

CompletionResponse AIImplementationAdapter::executeStreamingCompletion(
    const CompletionRequest& request,
    std::function<void(const ParsedCompletion&)> chunkCallback)
{
    CompletionResponse resp;
    if (!m_httpClient) {
        resp.success = false;
        resp.errorMessage = "Adapter not initialized";
        return resp;
    }

    APIRequest apiRequest;
    apiRequest.backend = m_currentBackend;
    apiRequest.endpoint = "/api/generate";
    apiRequest.method = "POST";
    apiRequest.body = json{
        {"model", request.prompt},
        {"prompt", request.prompt},
        {"stream", true}
    };
    apiRequest.stream = true;

    APIResponse response = m_httpClient->makeStreamingRequest(apiRequest,
        [&](const StreamChunk& chunk) {
            ParsedCompletion parsed;
            parsed.text = chunk.content;
            parsed.isComplete = chunk.isComplete;
            parsed.tokenCount = chunk.tokenCount;
            parsed.confidence = 1.0;
            parsed.boundary = "END_OF_STREAM";
            if (chunkCallback) chunkCallback(parsed);
        });

    resp.success = response.success;
    if (response.success) {
        resp.completion = response.body.value("response", "");
    } else {
        resp.errorMessage = response.error;
    }
    return resp;
}

bool AIImplementationAdapter::testConnectivity()
{
    if (!m_httpClient) return false;
    return m_httpClient->testConnectivity();
}

json AIImplementationAdapter::getMetrics()
{
    json metrics;
    if (m_httpClient) {
        auto stats = m_httpClient->getStats();
        metrics["total_requests"] = stats.totalRequests;
        metrics["successful_requests"] = stats.successfulRequests;
        metrics["failed_requests"] = stats.failedRequests;
        metrics["total_retries"] = stats.totalRetries;
        metrics["total_latency_ms"] = stats.totalLatencyMs;
        metrics["total_tokens_processed"] = stats.totalTokensProcessed;
    }
    return metrics;
}

void AIImplementationAdapter::updateCredentials(const AuthCredentials& credentials)
{
    if (m_httpClient) {
        m_httpClient->setCredentials(credentials);
    }
}

json AIImplementationAdapter::listModels()
{
    if (!m_httpClient) return json::array();
    return m_httpClient->listAvailableModels();
}

APIRequest AIImplementationAdapter::buildRequestForBackend(const CompletionRequest& request)
{
    APIRequest apiRequest;
    apiRequest.backend = m_currentBackend;
    apiRequest.endpoint = "/api/generate";
    apiRequest.method = "POST";
    apiRequest.body = json{
        {"model", request.prompt},
        {"prompt", request.prompt},
        {"stream", false}
    };
    return apiRequest;
}

ParsedCompletion AIImplementationAdapter::parseStreamChunk(const StreamChunk& chunk)
{
    ParsedCompletion parsed;
    parsed.text = chunk.content;
    parsed.isComplete = chunk.isComplete;
    parsed.tokenCount = chunk.tokenCount;
    parsed.confidence = 1.0;
    parsed.boundary = "END_OF_STREAM";
    return parsed;
}

bool AIImplementationAdapter::validateResponse(const APIResponse& response)
{
    return response.success;
}

void AIImplementationAdapter::logRequest(const APIRequest& /*request*/)
{
    if (m_logger) m_logger->debug("LLM request dispatched");
}

void AIImplementationAdapter::logResponse(const APIResponse& response, int64_t /*latency*/)
{
    if (m_logger) {
        m_logger->info("LLM response: success=" + std::to_string(response.success) +
                       ", status=" + std::to_string(response.statusCode));
    }
}

// ============================================================================
// LLMClientFactory Implementation
// ============================================================================

std::unique_ptr<LLMHttpClient> LLMClientFactory::createOllamaClient(
    const std::string& endpoint,
    const std::string& /*model*/)
{
    auto client = std::make_unique<LLMHttpClient>();
    HTTPConfig config;
    config.baseUrl = endpoint;
    config.timeoutMs = 300000;
    config.maxRetries = 3;
    config.retryDelayMs = 1000;
    config.validateSSL = false;
    config.userAgent = "RawrXD-OllamaClient/1.0";

    AuthCredentials creds;
    creds.type = AuthType::NONE;

    if (!client->initialize(LLMBackend::OLLAMA, config, creds)) {
        return nullptr;
    }
    return client;
}

std::unique_ptr<LLMHttpClient> LLMClientFactory::createOpenAIClient(
    const std::string& apiKey,
    const std::string& /*model*/)
{
    auto client = std::make_unique<LLMHttpClient>();
    HTTPConfig config;
    config.baseUrl = "https://api.openai.com";
    config.timeoutMs = 120000;
    config.maxRetries = 3;
    config.retryDelayMs = 1000;
    config.validateSSL = true;
    config.userAgent = "RawrXD-OpenAIClient/1.0";

    AuthCredentials creds;
    creds.type = AuthType::BEARER_TOKEN;
    creds.token = apiKey;

    if (!client->initialize(LLMBackend::OPENAI, config, creds)) {
        return nullptr;
    }
    return client;
}

std::unique_ptr<LLMHttpClient> LLMClientFactory::createAnthropicClient(
    const std::string& apiKey,
    const std::string& /*model*/)
{
    auto client = std::make_unique<LLMHttpClient>();
    HTTPConfig config;
    config.baseUrl = "https://api.anthropic.com";
    config.timeoutMs = 120000;
    config.maxRetries = 3;
    config.retryDelayMs = 1000;
    config.validateSSL = true;
    config.userAgent = "RawrXD-AnthropicClient/1.0";

    AuthCredentials creds;
    creds.type = AuthType::BEARER_TOKEN;
    creds.token = apiKey;

    if (!client->initialize(LLMBackend::ANTHROPIC, config, creds)) {
        return nullptr;
    }
    return client;
}

std::unique_ptr<LLMHttpClient> LLMClientFactory::createAzureOpenAIClient(
    const std::string& endpoint,
    const std::string& apiKey,
    const std::string& /*model*/)
{
    auto client = std::make_unique<LLMHttpClient>();
    HTTPConfig config;
    config.baseUrl = endpoint;
    config.timeoutMs = 120000;
    config.maxRetries = 3;
    config.retryDelayMs = 1000;
    config.validateSSL = true;
    config.userAgent = "RawrXD-AzureClient/1.0";

    AuthCredentials creds;
    creds.type = AuthType::API_KEY;
    creds.apiKey = apiKey;
    creds.customHeader = "api-key";

    if (!client->initialize(LLMBackend::AZURE_OPENAI, config, creds)) {
        return nullptr;
    }
    return client;
}

std::unique_ptr<LLMHttpClient> LLMClientFactory::createHuggingFaceClient(
    const std::string& apiKey,
    const std::string& /*model*/)
{
    auto client = std::make_unique<LLMHttpClient>();
    HTTPConfig config;
    config.baseUrl = "https://api-inference.huggingface.co";
    config.timeoutMs = 120000;
    config.maxRetries = 3;
    config.retryDelayMs = 1000;
    config.validateSSL = true;
    config.userAgent = "RawrXD-HFClient/1.0";

    AuthCredentials creds;
    creds.type = AuthType::BEARER_TOKEN;
    creds.token = apiKey;

    if (!client->initialize(LLMBackend::HUGGINGFACE, config, creds)) {
        return nullptr;
    }
    return client;
}

HTTPConfig LLMClientFactory::createDefaultHTTPConfig()
{
    HTTPConfig config;
    config.timeoutMs = 30000;
    config.maxRetries = 3;
    config.retryDelayMs = 500;
    config.enableCompression = true;
    config.connectionPoolSize = 10;
    config.maxConcurrentRequests = 5;
    config.validateSSL = true;
    config.userAgent = "RawrXD-LLMClient/1.0";
    return config;
}

HTTPConfig LLMClientFactory::createSecureHTTPConfig()
{
    HTTPConfig config = createDefaultHTTPConfig();
    config.validateSSL = true;
    config.timeoutMs = 60000;
    return config;
}
