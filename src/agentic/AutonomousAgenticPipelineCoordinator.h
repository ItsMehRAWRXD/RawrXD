#pragma once
// AutonomousAgenticPipelineCoordinator — callback-driven pipeline coordinator
#include <string>
#include <functional>
#include <memory>

namespace RawrXD {

class AutonomousAgenticPipelineCoordinator {
public:
    using BuildPromptFn = std::function<std::string(const std::string&)>;
    using RouteLLMFn = std::function<std::string(const std::string&)>;
    using OnTokenFn = std::function<void(const std::string&, bool)>;
    using AppendRendererFn = std::function<void(const std::string&)>;
    using DequeueTaskFn = std::function<bool(std::wstring*, int*)>;

    AutonomousAgenticPipelineCoordinator() = default;
    ~AutonomousAgenticPipelineCoordinator() = default;

    void setBuildPrompt(BuildPromptFn fn) { m_buildPrompt = fn; }
    void setRouteLLM(RouteLLMFn fn) { m_routeLLM = fn; }
    void setOnToken(OnTokenFn fn) { m_onToken = fn; }
    void setAppendRenderer(AppendRendererFn fn) { m_appendRenderer = fn; }
    void setExternalAgentCoordinator(void* coord) { m_agentCoordinator = coord; }
    void setDequeueTaskFn(DequeueTaskFn fn) { m_dequeueTask = fn; }
    void setContextWindowSize(int size) { m_contextWindowSize = size; }

    bool processNextTask() {
        if (!m_dequeueTask || !m_buildPrompt || !m_routeLLM) return false;
        std::wstring task;
        int taskId = 0;
        if (!m_dequeueTask(&task, &taskId)) return false;
        const std::string narrow(task.begin(), task.end());
        const std::string prompt = m_buildPrompt(narrow);
        const std::string response = m_routeLLM(prompt);
        if (m_onToken) m_onToken(response, true);
        if (m_appendRenderer) m_appendRenderer(response);
        return true;
    }

    int contextWindowSize() const noexcept { return m_contextWindowSize; }

private:
    BuildPromptFn m_buildPrompt;
    RouteLLMFn m_routeLLM;
    OnTokenFn m_onToken;
    AppendRendererFn m_appendRenderer;
    DequeueTaskFn m_dequeueTask;
    void* m_agentCoordinator = nullptr;
    int m_contextWindowSize = 8192;
};

} // namespace RawrXD
