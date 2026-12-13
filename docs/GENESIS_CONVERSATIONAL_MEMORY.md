# Genesis native conversational memory — CM01–CM15 implementation slice

Base: 1f4e56097632ae7ebd149dce2a57f3aa3365e94a. Integrates the shipped rawr_run entry point, existing SHA-256, and actual CPU-only Beaconism ResidencyScheduler. No network or model is invoked for model name genesis. The monolith is unchanged. The older RAMF v2 format has exactly six sections; GCM1 is a distinct companion record format, not a claim of Genesis_Save/Load integration.

Usage (quotes preserve the objective):
- rawr run genesis "remember qa: IDE blocker => sample dependency absent" --conversation project-a
- rawr run genesis "recall blocker" --conversation project-a
- rawr run genesis "remember preference: output => live progress" --conversation project-a
- rawr run genesis "continue where we left off" --conversation project-a
- rawr run genesis "forget <displayed 64-hex id>" --conversation project-a
- rawr run genesis "compact memory" --conversation project-a
- Use --all-conversations explicitly for project-wide recall, --workspace to choose scope, --memory-dir for an isolated local store.
- --remember-turn opts in to saving an unsupported objective. No automatic raw transcript or secret capture. Do not put credentials in memory; storage is local plaintext, not a credential vault.
- Unknown engineering objectives report BLOCKED, with relevant memories if found. No autonomous editing or tool execution is enabled by a remembered statement.

Storage: one record per stable project/conversation/kind/question identity. Header binds version, lengths, metadata and payload SHA-256. Replacing a key increments generation after validating the old record. OS lock serializes cooperating runner processes; checked atomic replace and readback. Default storage is in the local user's data directory outside the checkout. Local filesystem/account permissions are the trust boundary, not multi-tenant authentication. Checksums detect corruption, not malicious local writers. Forget removes a live record, not backups, exports, prior terminal output or forensic remnants. Compaction removes abandoned transaction files; redundant identical keys are coalesced. ASCII cue tokenization is bounded lexical association, not full NLP or a million-token reasoning proof.

Recall indexes metadata, scores scoped cue intersections, exact questions and recency, and reads only selected payloads. Actual Beaconism host admission, recordAccess, generation release and retirement are exercised by the new path; prediction hints are reported, not used for speculative I/O. Admission counters measure payload bytes, not whole-process memory. No fixed million-token payload buffer is allocated. Metadata/index growth and resident memory still require scale certification.

Acceptance: build tools/rawrxd_parity_final with CMake and run ctest --output-on-failure. The new rawr_genesis_memory_lifecycle test invokes the shipped runner in distinct processes to exercise identity, scoped append, Q/A, associations, update, cross-conversation opt-in, project isolation, preferences, continuation, explicit capture, Beaconism retirement, forgetting, compaction and corruption rejection. The tests have not yet been executed in the user's Windows environment. Production MASM RAMF integration, broader semantic graph relationships, actual predictive prefetch, full 1M-token effective context, HexMag swarm, general conversational intent/execution, and native IDE wiring remain open.

Winning strategy: correctness and authorization before speed; scope and provenance on every memory; restore, reuse, independently verify, measure comparable workloads, select a verified winner, persist it. No hardcoded acceptance, force-push or release promotion.

## Acceptance tightening

The built-in --genesis-memory-self-test uses the shipped store to verify the existing SHA-256 implementation against a known-answer vector, stable-key deduplication, derived generation, and same-length payload/metadata corruption rejection. The multi-process CTest additionally exercises scoped listing, unauthorized cross-conversation forgetting, and non-persistence of ordinary unsupported requests unless explicitly opted in. Test workspaces are uniquely created under the CTest build directory. Existing POSIX memory directories must already be privately owned; their permissions are not changed. Windows directory reparse points are rejected; local account ACLs remain the access boundary.

A branch-specific hosted Windows/Linux CI workflow has been registered. CI registration is not proof of a passing build or test.
