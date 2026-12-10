# Deep2 integration checklist

Use this before calling an optimized backend authoritative.

- [ ] Compile deterministic authority TU without fast-math reassociation
- [ ] Stable argmax tie rule matches every backend
- [ ] Per-row GEMV stage emits same semantic stage/element count
- [ ] Rank IDs are logical and stable across runs
- [ ] Rank merge occurs in fixed declared order
- [ ] No floating-point atomics on authority reductions
- [ ] Captured schedule signature is checked before replay
- [ ] Model/path change invalidates old capture
- [ ] Speculative draft cannot mutate verifier authority state
- [ ] Verifier state clone includes KV cache position and all recurrent state
- [ ] Mismatch commits the authority step, not the draft token
- [ ] Full accepted draft commits only verified trial state
- [ ] Scratch/workspace lifetime outlives async backend work
- [ ] Async device work is synchronized before host reduction reads it
- [ ] Exactness record includes tensor/token/schedule fingerprints
- [ ] Serial-vs-parallel regression is bit-identical where promised
- [ ] CPU-vs-GPU comparison only compares semantically identical checkpoints
