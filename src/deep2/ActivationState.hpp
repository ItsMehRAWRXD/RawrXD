// ============================================================================
// ActivationState.hpp — M05-D D02 activation ownership contract
//
// Behavior-neutral metadata foundation for device-resident activations. The
// executor today is host-mediated (host float vectors, host Q8 quantization,
// per-batch upload/download). This contract records, per intermediate tensor,
// where the authoritative bytes live and which completion identity guards them,
// so a later device-resident producer/consumer chain (D03+) can:
//   * keep a GPU producer's output device-valid (out_host == nullptr),
//   * let a GPU consumer inherit the producer's completion dependency,
//   * force a CPU consumer to wait + materialize only when necessary,
//   * forbid reclamation while a pending command still references the storage.
//
// Invariants (enforced by the D03+ implementation, not by this header alone):
//   - A GPU write invalidates any stale host representation (hostValid=false).
//   - A CPU write invalidates any stale device representation (deviceValid=false).
//   - GPU consumers inherit producer dependencies (completionId).
//   - CPU consumers wait and materialize only when necessary.
//   - Storage cannot be reclaimed while pending commands reference it.
//   - Immutable weights may be shared; mutable activations stay request-scoped.
//
// This header adds NO runtime behavior and allocates nothing. It is the typed
// contract the D03 device-resident chain binds to existing DeviceBuf/lease/queue
// ownership; it does not introduce a competing execution engine.
// ============================================================================
#pragma once

#include <cstdint>

namespace rawrxd {
namespace deep2 {

enum class ActivationLocation : uint32_t {
    Host = 0,     // authoritative bytes in host memory
    Device = 1,   // authoritative bytes in a device buffer (no host mirror)
    Mirrored = 2, // both valid; host mirror is a cache of the device bytes
};

struct ActivationState {
    uint64_t requestId   = 0;   // request-scoped ownership
    uint64_t tensorId    = 0;   // stable tensor identity within the request
    uint64_t generation  = 0;   // monotonically increasing per (request,tensor)
    uint64_t byteOffset  = 0;   // byte range within the owning storage
    uint64_t byteSize    = 0;
    uint64_t completionId = 0;  // submission/fence identity guarding the bytes
    uint32_t deviceId    = 0;   // device placement
    ActivationLocation location = ActivationLocation::Host;
    bool hostValid      = true; // host representation is current
    bool deviceValid    = false;// device representation is current
    bool producerPending = false;// producer command has not completed yet

    // A GPU write makes the device bytes authoritative and the host copy stale.
    void markGpuWritten(uint64_t completion) noexcept {
        deviceValid = true;
        hostValid = false;
        producerPending = true;
        completionId = completion;
        location = ActivationLocation::Device;
    }
    // A CPU write makes the host bytes authoritative and the device copy stale.
    void markCpuWritten() noexcept {
        hostValid = true;
        deviceValid = false;
        producerPending = false;
        location = ActivationLocation::Host;
    }
    // A producer command completed: the device bytes are now safe to consume.
    void markProducerComplete() noexcept { producerPending = false; }
    // A CPU consumer materialized the device bytes into the host mirror.
    void markHostMaterialized() noexcept {
        hostValid = true;
        location = ActivationLocation::Mirrored;
    }
    // Storage may be reclaimed only when no pending command references it.
    bool reclaimable() const noexcept { return !producerPending; }
};

}  // namespace deep2
}  // namespace rawrxd