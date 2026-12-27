# Isolated REAP verification

This subproject intentionally builds only the currently tracked, Fabric-independent
`CompactPostingIndex` component. It avoids configuring the repository-wide IDE,
Vulkan, Deep2, and MASM dependency graph.

From the repository root:

```sh
cmake -S cmake/reap-only -B build/reap-only -DCMAKE_BUILD_TYPE=Release
cmake --build build/reap-only --config Release --parallel 2
ctest --test-dir build/reap-only --build-config Release --output-on-failure
```

## Explicit boundaries

- `CompactPostingIndex`: built and tested by this subproject.
- `RidxPostingStore`: not built here. The current branch's implementation depends
  on the FabricPhysical C ABI, but `src/fabric/fabric_physical.asm` is absent from
  the tracked tree. Do not treat this smoke test as disk-backed persistence proof.
- `reap_production_contracts`: not built. Its implementation source/target is not
  present in the current checkout.
- Historical tensor/quant/MoE/resume/calibration test counts are not re-certified
  by this workflow; their current source and fixture inventory must be restored
  before they can become current-commit CI evidence.

The bounded smoke test does not run the multi-million-record stress workload in
`tests/CompactPostingTest.cpp`. This keeps routine CI predictable and avoids
conflating a small correctness gate with a memory-scale benchmark.
