// ConnectionRegistry.cpp
//
// Single source of truth for launch-time connectivity of every RawrXD IDE
// panel, terminal, model provider, browser tool, and agentic subsystem.

#include "ConnectionRegistry.h"

#include <algorithm>
#include <chrono>
#include <iomanip>
#include <sstream>

namespace RawrXD {

ConnectionRegistry::ConnectionRegistry()
    : m_startMs(nowMs()) {}

ConnectionRegistry::~ConnectionRegistry() = default;

uint64_t ConnectionRegistry::nowMs() const {
    using namespace std::chrono;
    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch())
        .count();
}

uint64_t ConnectionRegistry::elapsedMs() const {
    return nowMs() - m_startMs;
}

ConnectionRegistry& ConnectionRegistry::instance() {
    static ConnectionRegistry registry;
    return registry;
}

void ConnectionRegistry::setProvenance(std::string sourceRevision,
                                       std::string executableHash) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_sourceRevision = std::move(sourceRevision);
    m_executableHash = std::move(executableHash);
}

bool ConnectionRegistry::registerComponent(const std::string& name) {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (m_components.find(name) != m_components.end()) {
        return false;
    }
    ComponentHealth h;
    h.name = name;
    h.state = ConnectionState::Uninitialized;
    h.lastCheckMs = elapsedMs();
    h.sourceRevision = m_sourceRevision;
    h.executableHash = m_executableHash;
    m_components.emplace(name, std::move(h));
    m_order.push_back(name);
    return true;
}

void ConnectionRegistry::setState(const std::string& name,
                                  ConnectionState state,
                                  std::string detail) {
    ConnectionState prev = ConnectionState::Uninitialized;
    bool found = false;
    bool changed = false;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_components.find(name);
        if (it == m_components.end()) {
            return;
        }
        auto& h = it->second;
        prev = h.state;
        found = true;
        if (prev == state) {
            h.detail = std::move(detail);
            h.lastCheckMs = elapsedMs();
            return;
        }
        h.state = state;
        h.detail = std::move(detail);
        h.lastCheckMs = elapsedMs();
        h.sourceRevision = m_sourceRevision;
        h.executableHash = m_executableHash;
        changed = true;
    }

    if (!found || !changed) {
        return;
    }

    // Snapshot callbacks while holding the lock, invoke outside.
    std::vector<StateChangedCallback> cbs;
    {
        std::lock_guard<std::mutex> snapLock(m_mutex);
        cbs.reserve(m_callbacks.size());
        for (auto& kv : m_callbacks) {
            cbs.push_back(kv.second);
        }
    }

    for (auto& cb : cbs) {
        try {
            cb(name, state, health(name).detail);
        } catch (...) {
            // Never let a callback throw out of the registry.
        }
    }
}

void ConnectionRegistry::setReady(const std::string& name,
                                  std::string detail) {
    setState(name, ConnectionState::Ready, std::move(detail));
}

void ConnectionRegistry::setFailed(const std::string& name,
                                   std::string detail) {
    setState(name, ConnectionState::Failed, std::move(detail));
}

void ConnectionRegistry::setUnavailable(const std::string& name,
                                        std::string detail) {
    setState(name, ConnectionState::Unavailable, std::move(detail));
}

ComponentHealth ConnectionRegistry::health(const std::string& name) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it = m_components.find(name);
    if (it == m_components.end()) {
        ComponentHealth h;
        h.name = name;
        h.state = ConnectionState::Uninitialized;
        h.lastCheckMs = elapsedMs();
        return h;
    }
    return it->second;
}

std::vector<ComponentHealth> ConnectionRegistry::snapshot() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    std::vector<ComponentHealth> out;
    out.reserve(m_order.size());
    for (const auto& name : m_order) {
        auto it = m_components.find(name);
        if (it != m_components.end()) {
            out.push_back(it->second);
        }
    }
    return out;
}

bool ConnectionRegistry::allRequiredReady() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    for (const auto& name : m_order) {
        if (m_optional.count(name)) continue;
        auto it = m_components.find(name);
        if (it == m_components.end()) return false;
        if (it->second.state != ConnectionState::Ready) return false;
    }
    return true;
}

void ConnectionRegistry::markOptional(const std::string& name) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_optional.insert(name);
}

size_t ConnectionRegistry::count(ConnectionState state) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    size_t n = 0;
    for (const auto& kv : m_components) {
        if (kv.second.state == state) ++n;
    }
    return n;
}

size_t ConnectionRegistry::requiredNotReady() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    size_t n = 0;
    for (const auto& name : m_order) {
        if (m_optional.count(name)) continue;
        auto it = m_components.find(name);
        if (it == m_components.end() || it->second.state != ConnectionState::Ready) {
            ++n;
        }
    }
    return n;
}

uint64_t ConnectionRegistry::onStateChanged(StateChangedCallback cb) {
    std::lock_guard<std::mutex> lock(m_mutex);
    uint64_t id = m_nextCallbackId++;
    m_callbacks.emplace(id, std::move(cb));
    return id;
}

void ConnectionRegistry::removeStateChangedCallback(uint64_t callbackId) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_callbacks.erase(callbackId);
}

namespace {
// Minimal JSON escaping for receipt output.
std::string jsonEscape(const std::string& s) {
    std::ostringstream os;
    for (char c : s) {
        switch (c) {
            case '"':  os << "\\\""; break;
            case '\\': os << "\\\\"; break;
            case '\b': os << "\\b"; break;
            case '\f': os << "\\f"; break;
            case '\n': os << "\\n"; break;
            case '\r': os << "\\r"; break;
            case '\t': os << "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    os << "\\u" << std::hex << std::setw(4) << std::setfill('0')
                       << static_cast<int>(static_cast<unsigned char>(c));
                } else {
                    os << c;
                }
                break;
        }
    }
    return os.str();
}
} // namespace

std::string ConnectionRegistry::toJson() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    std::ostringstream os;
    os << "{";
    os << "\"sourceRevision\":\"" << jsonEscape(m_sourceRevision) << "\",";
    os << "\"executableHash\":\"" << jsonEscape(m_executableHash) << "\",";
    os << "\"elapsedMs\":" << elapsedMs() << ",";
    os << "\"components\":[";
    for (size_t i = 0; i < m_order.size(); ++i) {
        const auto& h = m_components.at(m_order[i]);
        const char* stateStr = "Uninitialized";
        switch (h.state) {
            case ConnectionState::Uninitialized: stateStr = "Uninitialized"; break;
            case ConnectionState::Initializing: stateStr = "Initializing"; break;
            case ConnectionState::Ready: stateStr = "Ready"; break;
            case ConnectionState::Degraded: stateStr = "Degraded"; break;
            case ConnectionState::Unavailable: stateStr = "Unavailable"; break;
            case ConnectionState::Failed: stateStr = "Failed"; break;
        }
        if (i) os << ",";
        os << "{";
        os << "\"name\":\"" << jsonEscape(h.name) << "\",";
        os << "\"state\":\"" << stateStr << "\",";
        os << "\"detail\":\"" << jsonEscape(h.detail) << "\",";
        os << "\"lastCheckMs\":" << h.lastCheckMs;
        os << "}";
    }
    os << "]";
    os << "}";
    return os.str();
}

// ComponentScope implementation
ComponentScope::ComponentScope(std::string name, std::string detail)
    : m_name(std::move(name)) {
    ConnectionRegistry::instance().registerComponent(m_name);
    ConnectionRegistry::instance().setState(m_name, ConnectionState::Initializing,
                                            std::move(detail));
}

ComponentScope::~ComponentScope() {
    if (!m_done) {
        // If initialization left the component in Initializing (e.g. threw),
        // report it as Failed rather than silently treating it as working.
        ConnectionRegistry::instance().setFailed(m_name,
            "initialization did not reach a terminal state");
    }
}

void ComponentScope::set(ConnectionState state, std::string detail) {
    m_done = true;
    ConnectionRegistry::instance().setState(m_name, state, std::move(detail));
}

void ComponentScope::fail(std::string detail) {
    m_done = true;
    ConnectionRegistry::instance().setFailed(m_name, std::move(detail));
}

void ComponentScope::unavailable(std::string detail) {
    m_done = true;
    ConnectionRegistry::instance().setUnavailable(m_name, std::move(detail));
}

} // namespace RawrXD
