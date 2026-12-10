# KartGib — External Reference Survey

What was looked at on GitHub, what was taken, and what was deliberately left
alone. Fetched 2026-10-21.

---

## 1. KhronosGroup/Vulkan-Samples — **adopted**

`Apache-2.0` · 5.4k stars · C++

The canonical reference for Vulkan graphics. The immediate need was the
instancing path, because KartGib's first implementation put the instance data
in a **storage buffer** indexed by `gl_InstanceIndex`.

That approach requires the `vertexPipelineStoresAndAtomics` feature, which
is not available on every device. The sample uses the portable alternative:

```cpp
// samples/api/instancing/instancing.cpp
binding_descriptions = {
    // Binding point 0: mesh vertex layout at per-vertex rate
    vkb::initializers::vertex_input_binding_description(0, sizeof(Vertex), VK_VERTEX_INPUT_RATE_VERTEX),
    // Binding point 1: instanced data at per-instance rate
    vkb::initializers::vertex_input_binding_description(1, sizeof(InstanceData), VK_VERTEX_INPUT_RATE_INSTANCE)};
```

and the shader declares both sets of attributes side by side, distinguished
only by which binding they come from:

```glsl
// shaders/instancing/glsl/instancing.vert
layout (location = 0) in vec3 inPos;      // Per-Vertex
layout (location = 1) in vec3 inNormal;   // Per-Vertex
layout (location = 2) in vec2 inUV;       // Per-Vertex
layout (location = 3) in vec3 instancePos;  // Per-Instance
layout (location = 4) in vec3 instanceRot;  // Per-Instance
layout (location = 5) in float instanceScale; // Per-Instance
```

**What was taken:** KartGib's renderer was refactored from the storage-buffer
path to a second vertex buffer with `VK_VERTEX_INPUT_RATE_INSTANCE`:

| Location | Source | Attribute |
|---|---|---|
| 0 | binding 0 (per-vertex) | position |
| 1 | binding 0 (per-vertex) | normal |
| 2 | binding 0 (per-vertex) | uv |
| 3 | binding 0 (per-vertex) | colour |
| 4–7 | binding 1 (per-instance) | model matrix rows 0–3 |
| 8 | binding 1 (per-instance) | instance tint |

This removed the `vertexPipelineStoresAndAtomics` requirement, removed
descriptor set 2 entirely, and made the renderer work on hardware without
that feature.

**Also relevant in the same repo, for later:**

| Sample | Use |
|---|---|
| `api/dynamic_uniform_buffers` | the per-frame uniform update pattern |
| `api/hdr` | HDR framebuffer and tone mapping |
| `api/texture_loading` | texture upload and mip generation |
| `api/swapchain_recreation` | resize handling |
| `api/terrain_tessellation` | terrain LOD |
| `performance/` | GPU capture and pipeline statistics |

---

## 2. ocornut/imgui — **identified, not yet integrated**

`MIT` · 76.8k stars · C++

The HUD needs a text renderer: lap counter, position, speedometer, kill feed,
minimap, and the Hackup pickup cards. Dear ImGui is the obvious candidate,
and it has a mature Vulkan backend.

`backends/imgui_impl_vulkan.h` provides `ImGui_ImplVulkan_Init`, `NewFrame`,
`RenderDrawData` and `ImGui_ImplVulkan_CreateFontsTexture`.

**Plan:** add ImGui as the HUD layer once the HUD milestones are reached. It
must not become a dependency of the gameplay or certification binaries —
those stay dependency-free so the gates run anywhere.

---

## 3. Native C++ compiler references — **identified, for the RawrXD track**

These matter for the separate RawrXD native C++20 toolchain work, not for
KartGib.

| Repo | Stars | License | Why it is useful |
|---|---|---|---|
| `rui314/chibicc` | 11.9k | MIT | A complete C11 compiler in about 10k lines. The clearest possible reference for: x86-64 codegen, the Win64 ABI, ELF and COFF writers, and the standard-library subset. The best starting point for RawrXD's backend. |
| `rui314/8cc` | 6.4k | MIT | A C compiler with a different IR design (a stack-machine intermediate representation). Useful as a second opinion on IR structure. |
| `fuhsnn/slimcc` | 337 | MIT | A very small C compiler. Good for understanding the minimum viable set of passes. |
| `vnmakarov/mir` | 2.7k | MIT | A large, more complete C compiler. Useful for the standard-library and preprocessor behaviour that chibicc skims. |
| `sunshaoce/rvcc` | 366 | MIT | A Rust C compiler with an accompanying book. Useful for a second implementation strategy. |
| `keiichiw/constexpr-8cc` | 814 | MIT | `constexpr` evaluation specifically — directly relevant to RawrXD's C++20 `constexpr` gate. |

**What to take from them, and what not to:**

The RawrXD gate philosophy applies here too. A compiler is not certified
because it compiles its own source; that proves very little. The gates that
matter are the ones already listed in the RawrXD certification plan: C01–C16,
with C14 ("KartGib builds, launches, and passes functional tests") as the
product milestone.

The most valuable single artefact is **chibicc's x86-64 code generator and
COFF writer**, because those are the two pieces RawrXD cannot shortcut: the
Windows x64 ABI contract and the PE/COFF object format are fixed by the
platform, not by the implementation.

**What was deliberately not taken:** none of these are vendored. They are
references to read. Copying a compiler's code without understanding its
licensing and attribution obligations would be a mistake, and the RawrXD
compiler is meant to be its own work.

---

## 4. NVIDIA-Omniverse/PhysX — **not adopted**

`BSD-3-Clause` · 4.8k stars

KartGib's kart handling is arcade, not simulation: drift, mini-turbos, and
instagib respawns. A rigid-body solver would fight that rather than serve
it. The `KartPhysics` model in `src/gameplay/kart_physics.h` already encodes
the arcade behaviour directly.

Noted for later only if the handling ever needs to be physically credible
rather than arcade-tuned.

---

## 5. What the survey changed in the code

| Change | Reason |
|---|---|
| Instance data moved from a storage buffer to an instance-step-rate vertex buffer | Removes the `vertexPipelineStoresAndAtomics` requirement; descriptor set 2 deleted |
| `VulkanRenderer::InstanceData` split into a CPU-side record and a `InstanceVertex` GPU record | The GPU record is a plain row-of-vec4s, which is what the vertex input expects |
| Shader instance attributes read as four `vec4` rows | Matches the CPU's column-major matrix layout exactly |
| `CreateDescriptorPool` no longer reserves storage buffers | Nothing uses them any more |
| `vertexPipelineStoresAndAtomics` feature request removed | No longer needed |

---

## 6. Still to be looked at

- **Vulkan-Guide** (`KhronosGroup/Vulkan-Guide`) — synchronisation and
  memory-model best practice. Relevant to the readback path and to any
  future compute culling.
- **DirectX-Headers** (`microsoft/DirectX-Headers`) — needed for the D3D12
  backend behind the `Renderer` interface.
- **A glTF importer** — for the kart and world asset pipeline. The asset
  pipeline todo (native mesh/material/texture packaging) needs one.
- **An audio library** — the audio todo needs a mixer and a decoder set.
