# Batch 262 — target-specific source manifest

Batch 254's explicit manifest check remains available:

```powershell
python tools/native_build_closure.py manifest build-closure.json --root .
```

The manifest can pin required files and the CMake files expected to register them. Missing files and missing registration are fail-closed. The manifest is an auditable contract and must be populated from authoritative target ownership, not guessed from unresolved symbol names.
