#pragma once

#include "Deep2GenerationState.hpp"
#include "KVCacheBank.hpp"

namespace rawrxd::deep2 {

struct SequenceExecutionContext {
    uint64_t sequenceId = 0;
    uint64_t modelIdentity = 0;
    ResumableSequenceState* state = nullptr;
    Deep2::ScopedKVCacheLease* cacheLease = nullptr;
    bool cancellationRequested = false;

    Deep2::KVCache* cache() const noexcept {
        return cacheLease ? cacheLease->get() : nullptr;
    }
    std::size_t position() const noexcept {
        return state ? state->decode.currentPosition() : 0;
    }
    bool valid() const noexcept {
        return sequenceId != 0 && state && cacheLease && static_cast<bool>(*cacheLease) &&
               state->sequenceId == sequenceId && state->active();
    }
};

} // namespace rawrxd::deep2
