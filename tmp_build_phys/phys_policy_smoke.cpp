#include "reap/ReapPhysicalPolicy.hpp"
#include <cstdio>
int main() {
  RawrXD::Reap::PhysicalTopology t{};
  t.originalBytes = 621245224864ull;
  t.expertBytes = 612907352064ull;
  t.sharedBytes = t.originalBytes - t.expertBytes;
  t.originalExpertsPerLayer = 384;
  t.moeLayerCount = 60;
  t.logicalExpertSlices = 384ull * 60ull;
  RawrXD::Reap::PhysicalSelection s{};
  const bool ok = RawrXD::Reap::BuildDeterministicPhysicalSelection(t, 8, s);
  std::printf("ok=%d status=%s repack=%llu prune=%llu\n", ok?1:0, s.status.c_str(),
    (unsigned long long)s.estimatedRepackBytes,
    (unsigned long long)s.prunedParameterApprox);
  return ok ? 0 : 4;
}
