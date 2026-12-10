#pragma once

#include <cstdint>

namespace rawrxd::reap::native {

struct ExactTransformEvidence {

    uint64_t sourceTensors = 0;
    uint64_t transformedTensors = 0;
    uint64_t verifiedTensors = 0;

    uint64_t sourceBytes = 0;
    uint64_t verifiedBytes = 0;
    uint64_t physicalOutputBytes = 0;

    uint64_t mismatches = 0;
    uint64_t mappedPayloadBytes = 0;

    uint64_t peakScratchBytes = 0;
    uint64_t scratchBudgetBytes = 0;

    bool uniqueTensorCoverage = false;
    bool providerPathReached = false;
    bool canonicalWriterReached = false;
    bool independentReaderReached = false;
    bool sourceIdentityVerified = false;
    bool outputIdentityVerified = false;
    bool publicationComplete = false;
};

inline bool certifyExactTransform(
    const ExactTransformEvidence& e) noexcept
{
    return

        e.sourceTensors > 0 &&

        e.transformedTensors ==
            e.sourceTensors &&

        e.verifiedTensors ==
            e.sourceTensors &&

        e.sourceBytes > 0 &&

        e.verifiedBytes ==
            e.sourceBytes &&

        e.physicalOutputBytes > 0 &&

        e.mismatches == 0 &&

        e.mappedPayloadBytes == 0 &&

        e.scratchBudgetBytes > 0 &&

        e.peakScratchBytes > 0 &&

        e.peakScratchBytes <=
            e.scratchBudgetBytes &&

        e.uniqueTensorCoverage &&
        e.providerPathReached &&
        e.canonicalWriterReached &&
        e.independentReaderReached &&
        e.sourceIdentityVerified &&
        e.outputIdentityVerified &&
        e.publicationComplete;
}

}