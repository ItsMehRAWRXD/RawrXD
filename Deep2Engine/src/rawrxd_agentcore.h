#pragma once
// Unified header for the RawrXD agent core (zero-Qt, C++20, Win32/Vulkan).
//
// This aggregates all agentcore subsystem headers so consumers can include
// one header instead of many. The agent core provides:
//   - ProcessRunner        (dependency-free process execution)
//   - Toolchain            (CMake/MSVC discovery and build driving)
//   - ZeroToExePipeline    (plan, generate, write, build, repair, run, verify)
//   - ToolContract / ToolReceipt / ToolSession
//   - AuthorizationGate    (tool authorisation for autonomous agents)
//   - MutationLedger       (append-only record of file mutations)
//   - HttpClient           (WinHTTP-based model server client)
//   - MSVC diagnostics parser
//
// All symbols live in namespace rawrxd::agentcore.

#include "agentcore/process_runner.hpp"
#include "agentcore/toolchain.hpp"
#include "agentcore/tool_contract.hpp"
#include "agentcore/authorization_gate.hpp"
#include "agentcore/mutation_ledger.hpp"
#include "agentcore/http_client.hpp"
#include "agentcore/zero_to_exe.hpp"
#include "agentcore/rawrxd_msvc_diagnostics.hpp"

#include <string>
#include <vector>
#include <memory>
