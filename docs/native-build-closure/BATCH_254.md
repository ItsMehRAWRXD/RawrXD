# Batch 254 — explicit target source membership

Added manifest validation to `tools/native_build_closure.py manifest`. Each target declares required source paths and the CMake files that must register them.

Acceptance:
- Missing translation units fail closed.
- Existing but unregistered sources fail closed.
- Missing CMake manifests fail closed.
- Output is machine-readable and explicitly diagnostic-only.

Do not add speculative BackendModifiers.cpp paths: establish the actual definition location before recording a production manifest.
