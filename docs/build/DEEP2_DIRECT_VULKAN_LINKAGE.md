# Deep2 direct-Vulkan linkage invariant

## Ownership

`src/deep2/vulkan_compute.cpp` calls `Deep2::MoEPlaceLive()`. The single
implementation is owned by `src/deep2/MoEPlaceLiveCounters.cpp`; declarations
are in `src/deep2/MoEPlaceLiveCounters.hpp`.

Targets that link `deep2_engine_lib` receive the production implementation
through that library's source graph. Standalone tools and fixtures that compile
`src/deep2/vulkan_compute.cpp` directly must also compile the counter
translation unit.

## CMake enforcement

The root `CMakeLists.txt` includes
`cmake/Deep2DirectVulkanLinkage.cmake` after declaring the root-directory
targets and calls `rawrxd_close_deep2_direct_vulkan_linkage()`.

For each target in that directory whose source list resolves to
`src/deep2/vulkan_compute.cpp`, the helper:

1. Detects whether `MoEPlaceLiveCounters.cpp` is already present.
2. Adds the canonical owner source only when it is absent.
3. Fails configuration if either required production source is missing.
4. Re-reads the target source property and fails if exactly one owner source
   cannot be verified.
5. Prints the affected direct-source targets in the configure summary.

Targets that do not compile the Deep2 Vulkan implementation are not modified.
The helper does not replace the implementation, introduce a stub, or change
runtime behavior. The audit is scoped to targets declared in the root CMake
directory; nested-directory targets need their own invocation if they compile
the Deep2 implementation directly.

## Isolated regression fixture

With `RAWRXD_BUILD_TESTS=ON`, CTest registers
`deep2_direct_vulkan_linkage_contract`. Its isolated project builds three
targets:

- A direct-Vulkan target missing the counter TU; the helper must add it.
- A direct-Vulkan target already containing the counter TU; no duplicate is
  allowed.
- An unrelated target; it must remain untouched.

The fixture asserts exactly one counter TU on each direct-Vulkan target,
checks that unrelated targets remain untouched, calls the closure twice to
prove idempotence, and exercises a nested CMake directory. It builds and runs
the missing-owner, existing-owner, unrelated, and nested executables through
CTest. A separate negative configure deliberately adds the owner TU twice and
requires the helper to reject that target with the duplicate-source diagnostic.
The fixture uses small isolated implementations and does not link or
impersonate the production engine.

A second CTest, `deep2_linkage_registration_audit`, checks the production root
CMake file: the shared module must be included, invoked after the final direct
Vulkan source declaration, and must name the canonical owner translation unit.
This is a structural ordering check, not a substitute for compiling the
production targets.

Manual invocation from a configured build tree:

```powershell
ctest --test-dir build -C Release -R deep2_direct_vulkan_linkage_contract --output-on-failure
```

## Production verification

On the Windows/MSVC Release checkout:

```powershell
cmake -S . -B build -DRAWRXD_BUILD_TESTS=ON
cmake --build build --config Release --target deep2_parity_trace deep2_strata_chat
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

The isolated fixture verifies the CMake source-ownership rule and its positive,
negative, idempotence, and nested-directory behavior. It does not prove that
the production targets compile or link. A successful production target
link is required to close the original LNK2001. Full-build, CTest, physical GPU,
and real-model results must be recorded separately. No result is certified by
this source change alone.
