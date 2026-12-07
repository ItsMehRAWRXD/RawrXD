# Batch 255 — direct Deep2 linkage reconciliation

Use the manifest validator to enumerate every target that compiles `src/deep2/vulkan_compute.cpp` directly rather than consuming `deep2_engine_lib`.

Required audit:
- Record each direct target and its complete source list.
- Compare shared implementation ownership (including MoEPlaceLive counters) across targets.
- Prefer a single shared library where architecture permits; otherwise explicitly register every required implementation source.
- Keep Vulkan and non-Vulkan configurations distinct.

No CMake target was silently rewritten by this diagnostic batch.
