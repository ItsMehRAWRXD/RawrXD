# Deep2 direct-Vulkan linkage invariant

## Ownership

`src/deep2/vulkan_compute.cpp` calls `Deep2::MoEPlaceLive()`. The single
definition and reset accessor are owned by
`src/deep2/MoEPlaceLiveCounters.cpp`; declarations are in
`src/deep2/MoEPlaceLiveCounters.hpp`.

Targets that link `deep2_engine_lib` receive the production implementation
through that library's source graph. Standalone tools and fixtures that compile
`src/deep2/vulkan_compute.cpp` directly must also compile the counter
translation unit.

## CMake enforcement

The root `CMakeLists.txt` performs a post-declaration audit over directory
targets. For every target whose source list resolves to
`src/deep2/vulkan_compute.cpp`, it:

1. Detects whether the counter translation unit is already present.
2. Adds the canonical source path only when it is absent.
3. Fails configuration if the defining source is unavailable.
4. Re-reads the target source property and fails configuration if the source
   was not retained.
5. Prints the affected target names in the configure summary.

This avoids target-by-target omissions and prevents duplicate compilation of
the counter implementation. It does not replace or stub the implementation.

## Verification

On the Windows/MSVC Release checkout:

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release --target deep2_parity_trace deep2_strata_chat
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

A successful configure is only evidence that CMake attached the source. A
successful target link is required to close the LNK2001. Full-build and CTest
results must be recorded separately; this change alone does not certify either.
