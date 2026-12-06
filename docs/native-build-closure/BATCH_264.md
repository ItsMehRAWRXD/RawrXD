# Batch 264 — build-graph handoff and integration gate

The source inventory is a triage aid. Before changing target membership:
1. Configure each supported build option set.
2. Capture CMake's generated target/source graph.
3. Compare generated membership with the literal inventory and explicit manifest.
4. Resolve BackendModifiers declarations and definitions from the actual checkout.
5. Apply only proven source ownership changes.
6. Run the full native build and CTest before integration.

No production target membership was modified in this batch. No native Windows build or CTest pass is claimed.
