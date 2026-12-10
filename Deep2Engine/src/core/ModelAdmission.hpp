// The model admission gate.
//
// A model that does not fit is not a model that fails later. It is a model
// that is refused at the door, with a number, before the engine has
// touched the file.
//
// The gate exists because the ROM path admits everything. The engine
// indexes the model, initializes the devices and returns true, and the
// footprint question is deferred to the resident placement, where the
// failure is an allocation error rather than a decision. A caller that
// wanted to know whether a 32B model can run on this host has to run it
// first to find out.
//
// ---------------------------------------------------------------------------
// What is counted
// ---------------------------------------------------------------------------
//
// The projection depends on the path, and the paths need different things:
//
//   the packed resident path   the weights stay in their packed form on
//                              the device, so the device needs the packed
//                              size and the host needs almost nothing;
//   the CPU path               the weights are read one layer at a time and
//                              expanded, so the host needs one expanded
//                              layer and the expanded token embedding, and
//                              not the whole model.
//
// Counting the expanded size of the whole model for the CPU path would be
// wrong: the layer-major loop never holds more than one layer. Counting
// the packed size for the host would be wrong in the other direction: the
// pager reads the file in windows, and the file is not the model in RAM.
//
// The key and the value cache is counted for the requested context, in
// half precision, which is the format the ring holds it in.
//
// A reserve is added on top, so that a model that fits exactly still
// leaves the host room to run.

#pragma once

#include "TensorROM.hpp"

#include <cstdint>
#include <string>

namespace deep2 {

// What a model needs, in one projection.
struct MemoryFootprint {
    // The weights as they sit in the model file.
    uint64_t packedWeightBytes = 0;
    // The weights expanded to f32.
    uint64_t expandedWeightBytes = 0;
    // The key and the value cache for the context that was asked for.
    uint64_t kvCacheBytes = 0;
    // The working set of one forward pass: the hidden states, the logits
    // and the per-layer temporaries.
    uint64_t scratchBytes = 0;
    // What the host keeps free for everything that is not this model.
    uint64_t reserveBytes = 0;

    uint64_t fixedBytes() const {
        return packedWeightBytes + expandedWeightBytes + scratchBytes + reserveBytes;
    }
    uint64_t totalBytes() const { return fixedBytes() + kvCacheBytes; }
};

// The host's commit ledger.
//
// The commit is what the model is charged against: the memory the host has
// promised to the whole machine, whether or not it is resident right now.
// A model that needs more commit than the host has left cannot be paged
// in, because paging it in is what would use the commit.
//
// The address space is not the commit. A 64-bit host has 128 terabytes of
// address space whatever it has committed, and a model checked against
// that number fits always.
struct HostMemory {
    // The commit ledger: the size of the promise and what is left of it.
    uint64_t totalCommitBytes = 0;
    uint64_t availableCommitBytes = 0;
    // The physical memory, for the report.
    uint64_t totalPhysicalBytes = 0;
    uint64_t availablePhysicalBytes = 0;
    // The address space, which is not a budget.
    uint64_t totalVirtualBytes = 0;
    uint64_t availableVirtualBytes = 0;
};

// The host's commit ledger, as the operating system reports it.
HostMemory QueryHostMemory();

// How much room to leave, and what to check against.
struct AdmissionPolicy {
    // The bytes the host keeps free for everything that is not this model.
    //
    // A model that is admitted with nothing left over is a model that will
    // fail the first time anything else asks for memory.
    uint64_t reserveBytes = 2ull * 1024ull * 1024ull * 1024ull;
    // The commit limit to check against. Zero means ask the host.
    uint64_t commitLimitBytes = 0;
    // A fraction of the free commit to hold back on top of the reserve.
    double freeCommitFraction = 0.0;
    // Whether the expanded form of the weights is counted against the host.
    //
    // It is not, for the packed resident path, and it is for the CPU path.
    // The engine sets this from the path it is about to take.
    bool countExpandedWeights = true;
};

// The answer.
struct AdmissionReport {
    bool admitted = false;
    // Why the model was refused. Empty when it was admitted.
    std::string reason;
    // What is worth knowing about a model that was admitted.
    //
    // A model that fits the machine and does not fit the memory that is
    // free at this moment is admitted, because another process taking a
    // megabyte is not a property of the model, and the warning is how the
    // caller learns that the load is tight.
    std::string warning;
    MemoryFootprint footprint;
    uint64_t commitLimitBytes = 0;
    uint64_t commitAvailableBytes = 0;
    // The context that was asked for.
    uint32_t requestedContext = 0;
    // The largest context that would fit. Zero when nothing fits.
    uint32_t maxContext = 0;
};

// Work out whether a model fits, and how much of it does.
//
// The packed weight size is what the model file holds, and the expanded
// size is what the weights would be as f32.
AdmissionReport EvaluateAdmission(const ModelGeometry& geometry,
                                  uint64_t packedWeightBytes,
                                  uint32_t requestedContext,
                                  const AdmissionPolicy& policy);

// The footprint of a model that has been indexed, without the host ledger.
MemoryFootprint EstimateFootprint(const ModelGeometry& geometry,
                                  uint64_t packedWeightBytes,
                                  uint32_t context,
                                  uint64_t reserveBytes);

} // namespace deep2
