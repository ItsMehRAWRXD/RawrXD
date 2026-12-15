# Batch 253 — linker ownership diagnostics

Added `tools/native_build_closure.py link-log` to extract and deduplicate MSVC LNK2001/LNK2019 and GNU undefined-reference diagnostics.

Acceptance:
- Deterministic JSON output.
- Preserves symbol, diagnostic code, original line and optional referencing function.
- Exit 1 when unresolved symbols remain; exit 2 on input/parse errors.
- Does not guess which translation unit owns a symbol or change source membership.

The reported BackendModifiers methods remain unresolved until their real declarations, definitions and owning source files are located in the canonical checkout.
