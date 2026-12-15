# Batch 256 — unresolved symbol closure

For each linker diagnostic, trace the declaration, definition, namespace, signature, compile guard and target membership.

Acceptance:
- Every unresolved symbol has a recorded owning translation unit or an explicit external-library owner.
- ABI/signature mismatches are fixed at the declaration/definition boundary.
- No empty function bodies, fake definitions, weak aliases or fallback stubs are added to silence the linker.
- Re-run the exact failing target after each correction.

This batch defines the closure protocol; it does not claim that the current BackendModifiers symbols are fixed.
