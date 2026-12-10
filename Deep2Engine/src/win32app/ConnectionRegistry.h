#pragma once

// ConnectionRegistry.h
//
// Single source of truth for launch-time connectivity of every RawrXD IDE
// panel, terminal, model provider, browser tool, and agentic subsystem.
// Every component registers here and only becomes Ready after its
// initialization *and* a minimum functional probe succeed. The status bar,
// diagnostics panel, agentic tool registry, and certification harness all
// read from this registry so contradictory panel status flags cannot appear.
//
// Thread-safe. Safe to call from any thread; UI-thread consumers should
// poll snapshot() or register a callback.

#ifndef RAWRXD_CONNECTION_REGISTRY_H
#define RAWRXD_CONNECTION_REGISTRY_H

#include <windows.h>

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <vector>

namespace RawrXD {

// Lifecycle states. A component is not reported as Ready until its
// initialization and minimum functional probe both succeed.
enum class ConnectionState {
    Uninitialized,   // registered, nothing started yet
    Initializing,    // startup in progress
    Ready,           // initialized and functionally probed
    Degraded,        // up but with reduced capability
    Unavailable,     // explicitly not present / not configured
    Failed,          // initialization or probe failed
};

struct ComponentHealth {
    std::string name;
    ConnectionState state = ConnectionState::Uninitialized;
    std::string detail;              // human-readable reason / diagnostic
    uint64_t lastCheckMs = 0;        // monotonic ms since registry start
    std::string sourceRevision;      // git revision of the build
    std::string executableHash;      // SHA-256 of the executable (short form)
};

// Callback invoked whenever a component's state changes. Registered via
// onStateChanged(). The callback must not block for long.
using StateChangedCallback = std::function<void(const std::string& /*name*/,
                                                ConnectionState /*state*/,
                                                const std::string& /*detail*/)>;

class ConnectionRegistry {
public:
    ConnectionRegistry(const ConnectionRegistry&) = delete;
    ConnectionRegistry& operator=(const ConnectionRegistry&) = delete;

    // Process-wide singleton. Safe to call before main() but the
    // sourceRevision/executableHash are only populated once setProvenance is
    // called from WinMain / Win32IDE startup.
    static ConnectionRegistry& instance();

    ~ConnectionRegistry();

    // Record the build provenance once at startup. Call before registering
    // components so every health entry carries the same revision/hash.
    void setProvenance(std::string sourceRevision, std::string executableHash);

    // Register a component with an initial Uninitialized state. Returns true
    // if newly added, false if already present (state left unchanged).
    bool registerComponent(const std::string& name);

    // Transition a component to a new state. No-op for unknown names.
    void setState(const std::string& name, ConnectionState state,
                  std::string detail = {});

    // Convenience: mark a component Ready with a detail string.
    void setReady(const std::string& name, std::string detail = {});

    // Convenience: mark a component Failed with a detail string.
    void setFailed(const std::string& name, std::string detail = {});

    // Convenience: mark a component Unavailable (e.g. Kilo without creds).
    void setUnavailable(const std::string& name, std::string detail = {});

    // Snapshot of all component health, in registration order.
    std::vector<ComponentHealth> snapshot() const;

    // Health for a single component. Returns Uninitialized with empty detail
    // if the name is unknown.
    ComponentHealth health(const std::string& name) const;

    // Whether every *required* component is Ready. Components are required by
    // default; call markOptional() to exclude.
    bool allRequiredReady() const;

    // Mark a component as optional (not required for full certification).
    void markOptional(const std::string& name);

    // Counts by state.
    size_t count(ConnectionState state) const;

    // The number of components that are required but not Ready.
    size_t requiredNotReady() const;

    // Register a state-change callback. Returns an id that can be passed to
    // removeStateChangedCallback.
    uint64_t onStateChanged(StateChangedCallback cb);

    void removeStateChangedCallback(uint64_t callbackId);

    // Monotonic milliseconds since registry construction.
    uint64_t elapsedMs() const;

    // Provenance accessors.
    const std::string& sourceRevision() const { return m_sourceRevision; }
    const std::string& executableHash() const { return m_executableHash; }

    // Snapshot serialized as a compact JSON object suitable for a receipt.
    std::string toJson() const;

private:
    ConnectionRegistry();

    uint64_t nowMs() const;

    mutable std::mutex m_mutex;
    std::map<std::string, ComponentHealth> m_components;   // name -> health
    std::vector<std::string> m_order;                      // registration order
    std::set<std::string> m_optional;                      // optional names
    std::map<uint64_t, StateChangedCallback> m_callbacks;
    uint64_t m_nextCallbackId = 1;
    uint64_t m_startMs = 0;

    std::string m_sourceRevision;
    std::string m_executableHash;
};

// RAII helper: registers a component and guarantees it leaves the registry
// in a non-Uninitialized state even if initialization throws.
class ComponentScope {
public:
    ComponentScope(std::string name, std::string detail = {});
    ~ComponentScope();

    void set(ConnectionState state, std::string detail = {});
    void fail(std::string detail);
    void unavailable(std::string detail);

private:
    std::string m_name;
    bool m_done = false;
};

} // namespace RawrXD

#endif // RAWRXD_CONNECTION_REGISTRY_H
