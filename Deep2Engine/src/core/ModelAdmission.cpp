#include "core/ModelAdmission.hpp"

#include <algorithm>
#include <cmath>

#if defined(_WIN32)
#include <windows.h>
#endif

namespace deep2 {

HostMemory QueryHostMemory() {
    HostMemory memory;
#if defined(_WIN32)
    MEMORYSTATUSEX status{};
    status.dwLength = sizeof(status);
    if (GlobalMemoryStatusEx(&status)) {
        // The page file figures are the commit ledger: the size of the
        // promise the host has made to the whole machine, and what is left
        // of it.
        //
        // The virtual figures are the address space, which is 128 terabytes
        // on a 64-bit host whatever has been committed. A model checked
        // against that number fits always, and the check is worth nothing.
        memory.totalCommitBytes = static_cast<uint64_t>(status.ullTotalPageFile);
        memory.availableCommitBytes = static_cast<uint64_t>(status.ullAvailPageFile);
        memory.totalPhysicalBytes = static_cast<uint64_t>(status.ullTotalPhys);
        memory.availablePhysicalBytes = static_cast<uint64_t>(status.ullAvailPhys);
        memory.totalVirtualBytes = static_cast<uint64_t>(status.ullTotalVirtual);
        memory.availableVirtualBytes = static_cast<uint64_t>(status.ullAvailVirtual);
    }
#endif
    return memory;
}

MemoryFootprint EstimateFootprint(const ModelGeometry& geometry,
                                  uint64_t packedWeightBytes,
                                  uint32_t context,
                                  uint64_t reserveBytes) {
    MemoryFootprint footprint;
    footprint.packedWeightBytes = packedWeightBytes;
    footprint.reserveBytes = reserveBytes;

    const uint64_t hidden = geometry.hiddenDim;
    const uint64_t layers = geometry.numLayers;
    const uint64_t vocab = geometry.vocabSize;
    const uint64_t intermediate = geometry.intermediateDim;
    const uint64_t heads = geometry.numHeads ? geometry.numHeads : 1;
    const uint64_t kvHeads = geometry.numKVHeads ? geometry.numKVHeads : heads;
    const uint64_t headDim = heads ? (hidden / heads) : 0;
    const uint64_t kvWidth = kvHeads * headDim;

    // The token embedding, expanded, and the output projection.
    //
    // The embedding is the one weight the CPU path cannot stream: it is
    // needed for the logits of every position, and the tied output
    // projection is the same matrix.
    const uint64_t embeddingElements = vocab * hidden;
    const bool tied = true;  // a tied output is the common case and the larger
    footprint.expandedWeightBytes = embeddingElements * sizeof(float);

    // One layer, expanded.
    //
    // The layer-major loop holds one layer at a time, so this is what the
    // CPU path actually needs and not the whole model.
    const uint64_t layerElements =
        (hidden * hidden) +            // the query projection
        (kvWidth * hidden) * 2 +       // the key and the value projections
        (hidden * hidden) +            // the attention output projection
        (intermediate * hidden) * 2 +  // the gate and the up projections
        (hidden * intermediate) +      // the down projection
        (hidden * 2);                  // the two norms
    footprint.expandedWeightBytes += layerElements * sizeof(float) * layers;

    // The key and the value cache, in half precision, for the context.
    //
    // The ring holds a key and a value row per position per layer, and a
    // row is the key and value width wide.
    const uint64_t bytesPerPosition = layers * kvWidth * sizeof(uint16_t) * 2;
    footprint.kvCacheBytes = bytesPerPosition * context;

    // The working set of one forward pass: the hidden state of every
    // position, the logits, and the per-layer temporaries.
    const uint64_t logitsBytes = vocab * sizeof(float);
    const uint64_t hiddenStateBytes = hidden * sizeof(float);
    const uint64_t intermediateBytes = intermediate * sizeof(float);
    footprint.scratchBytes = logitsBytes + hiddenStateBytes * 4 + intermediateBytes * 4;

    (void)tied;
    return footprint;
}

AdmissionReport EvaluateAdmission(const ModelGeometry& geometry,
                                  uint64_t packedWeightBytes,
                                  uint32_t requestedContext,
                                  const AdmissionPolicy& policy) {
    AdmissionReport report;
    report.requestedContext = requestedContext;

    const HostMemory host = QueryHostMemory();
    report.commitLimitBytes = (policy.commitLimitBytes != 0)
                                  ? policy.commitLimitBytes
                                  : host.totalCommitBytes;
    report.commitAvailableBytes = host.availableCommitBytes;

    report.footprint = EstimateFootprint(geometry, packedWeightBytes, requestedContext,
                                          policy.reserveBytes);
    if (!policy.countExpandedWeights) {
        report.footprint.expandedWeightBytes = 0;
    }

    // What the model is measured against.
    //
    // The free commit is what the host has at this instant, and the host's
    // free memory is not a property of the machine: another process takes
    // a megabyte and the model is refused for it. A model that fits the
    // machine fits the machine, and the comparison is against the commit
    // limit, which is a property of the machine, with the reserve held
    // back from it.
    //
    // The free commit is still read and still reported, because a model
    // that fits the limit and does not fit the free memory right now is
    // worth knowing about before it is loaded. It is a warning and not a
    // refusal.
    const double fraction = (std::max)(0.0, (std::min)(1.0, policy.freeCommitFraction));
    const uint64_t heldBack = static_cast<uint64_t>(
        static_cast<double>(report.commitAvailableBytes) * fraction);
    const uint64_t availableAfterHoldback = (report.commitAvailableBytes > heldBack)
                                                ? (report.commitAvailableBytes - heldBack)
                                                : 0;
    const uint64_t limitAfterReserve = (report.commitLimitBytes > policy.reserveBytes)
                                          ? (report.commitLimitBytes - policy.reserveBytes)
                                          : 0;
    // The limit is what decides, and the free memory is what is reported.
    const uint64_t usable = limitAfterReserve;

    // The largest context that fits.
    //
    // The cache is the only part of the footprint that grows with the
    // context, so the largest context that fits is what is left over after
    // the fixed part, divided by the cost of one position.
    const uint64_t heads = geometry.numHeads ? geometry.numHeads : 1;
    const uint64_t kvHeads = geometry.numKVHeads ? geometry.numKVHeads : heads;
    const uint64_t headDim = heads ? (geometry.hiddenDim / heads) : 0;
    const uint64_t bytesPerPosition =
        geometry.numLayers * kvHeads * headDim * sizeof(uint16_t) * 2;
    if (bytesPerPosition > 0 && usable > report.footprint.fixedBytes()) {
        report.maxContext = static_cast<uint32_t>(
            (usable - report.footprint.fixedBytes()) / bytesPerPosition);
    }

    if (report.footprint.totalBytes() > usable) {
        report.admitted = false;
        report.reason = "the model needs " +
                        std::to_string(report.footprint.totalBytes() / (1024 * 1024)) +
                        " MB and the machine's commit limit leaves " +
                        std::to_string(usable / (1024 * 1024)) + " MB for it";
        return report;
    }

    // The model fits the machine. Whether it fits what is free right now is
    // another matter, and it is reported rather than decided: a run that is
    // refused because another process is holding memory is a run that fails
    // for a reason that has nothing to do with the model.
    if (report.footprint.totalBytes() > availableAfterHoldback) {
        report.warning = "the model needs " +
                         std::to_string(report.footprint.totalBytes() / (1024 * 1024)) +
                         " MB and the host has " +
                         std::to_string(availableAfterHoldback / (1024 * 1024)) +
                         " MB of commit free at the moment";
    }

    report.admitted = true;
    return report;
}

} // namespace deep2
