# BOT12 Sprint 01 — build graph integrity

Date: 2026-12-06  Branch: codex/nc-vulkan-certification

BUILD_CHECKOUT_MATCH = YES (CMAKE_HOME_DIRECTORY=E:/rawrxd-nc-integration)
PROVIDER_HEADER_DEPENDENCY_VERIFIED = NO
  => NO compiled TU #includes Deep2TensorProvider.hpp (orphaned in build-nc).
  => only Deep2TiledGemv.hpp #includes Deep2TensorLease.hpp.
  => B02-02 (TensorProvider virtuals) NOT compiled/verified.
  => 'ninja: no work to do' explained: header not in build graph.

CONSEQUENCE: the LIVE Vulkan weight consumer in build-nc does NOT use
  Deep2TensorProvider. B02-01 trace (Deep2TensorLease::read) is a NON-BUILT path.
  The actual live consumer must be re-traced from the compiled forward
  (forwardTokenAllLayers/tryGpuTokenForward -> the REAL weight load path).

NEXT: identify the actual compiled weight-resolution TU (the one the standalone
  forward uses), then connect device acquisition THERE.
