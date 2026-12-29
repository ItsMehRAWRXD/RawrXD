// ============================================================================
// DualLaneStreamHook.hpp — generateStream bind; real entry points, no stubs.
// ============================================================================
#pragma once
#include <cstdint>

extern "C" int RawrLaneGenerateStream(void* engine, const char* prompt,
                                      uint32_t maxTok, uint32_t* tokensOut);
extern "C" int RawrLaneStreamIsLive(void);

// No /alternatename linker redirection — these are real entry points.
// Implementations must be provided in DualLaneStreamHook.cpp.
