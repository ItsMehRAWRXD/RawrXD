# 07 — GPU, Vulkan & Multi-GPU

In this repository, `FG081`–`FG090` (GPU and multi-GPU gates) and many `deep2_*` CTest tests run real code on physical GPUs. Earlier audit notes said `"R9700 unavailable"` because those audits were written in a **Linux-hosted shell** — **on this physical Windows machine there IS an AMD Radeon AI PRO R9700 AND an AMD Radeon RX 7800 XT** (confirmed by Vulkan enumeration output!). Always check actual hardware on the machine running the test rather than trusting stale `"BLOCKED (GPU unavailable)"` text from another shell.

Real Vulkan enumeration output from this host:
```
Found device 0: AMD Radeon AI PRO R9700 (Vendor: 0x1002, Score: 100)
Found device 4: AMD Radeon RX 7800 XT (Vendor: 0x1002, Score: 100)
Found device 2: AMD Radeon(TM) Graphics (Vendor: 0x1002)   <- integrated graphics!
Selected device: AMD Radeon AI PRO R9700
```

Notice **`Vendor: 0x1002`** = PCI vendor ID for **AMD**. `Score: 100` is the test's device ranking heuristic (discrete GPUs score higher than Microsoft's Basic Render Driver `Vendor: 0x1414, Score: 0` — `0x1414` = Microsoft!).

---

## Structured entries

### GPU, VRAM, Compute vs Graphics Pipeline
- **Aliases**: GPU, graphics card, VRAM, GPU compute, GPGPU
- **Casual**: GPU = Graphics Processing Unit (the video card). VRAM = video memory on the graphics card.
- **Programming**: A GPU is a processor built to run thousands of tiny arithmetic operations simultaneously. While originally built to draw triangles in games, modern **GPGPU** (General-Purpose computing on GPU) uses GPUs for AI matrix multiplication and data crunching via compute pipelines without drawing a single pixel.
- **VRAM**: fast dedicated RAM chips physically on the GPU board (e.g. R9700 has 32 GB VRAM — GDDR6). Distinct from system RAM (DDR5 memory sticks on the motherboard). Copying tensors from system RAM to VRAM goes over **PCIe** bus bandwidth (~16–64 GB/s) which is **much slower** than reading VRAM directly (~500–1,000+ GB/s).
- **Example**: "Resident on GPU" means weights/KV pages live inside **VRAM**, not system RAM (`FG085 — GPU memory residency measurement`).

### Vulkan vs DirectX/D3D12 vs ROCm vs CUDA
- **Aliases**: Vulkan, D3D12, Direct3D 12, ROCm, CUDA
- **Casual**: Vulkan sounds like Vulcan from Star Trek (Mr. Spock's home planet — named after the fire god!). CUDA sounds like "Canada" mispronounced.
- **Programming**: Low-level APIs to program GPUs:
  - **Vulkan**: cross-vendor, open standard GPU API supported by AMD, NVIDIA, Intel on Windows and Linux (Linux Vulkan drivers = Mesa/RADV; Windows AMD = Adrenalin). Used extensively by `src/deep2/vulkan_compute.cpp`.
  - **Direct3D 12 (D3D12)**: Microsoft's Windows-only low-level graphics/compute API (notice `Microsoft Direct3D12 (AMD Radeon AI PRO R9700)` in device list — that's the D3D12 layer, not Vulkan!). `Microsoft Basic Render Driver` (`0x1414`) is Microsoft's **software CPU-emulated graphics driver** with no hardware acceleration — tests ignore it via score 0!
  - **ROCm**: AMD's compute stack (analogous to NVIDIA's CUDA).
  - **CUDA**: NVIDIA's proprietary GPU compute platform (cannot run native CUDA binaries on an AMD R9700!).

### Vulkan Instance, Physical Device, Logical Device & Queue Family
- **Aliases**: VkInstance, VkPhysicalDevice, VkDevice, compute queue family
- **Casual**: Instance = one example of a thing ("an instance of rudeness"); Queue = a line of people waiting at a store checkout.
- **Programming**:
  - **Instance (`VkInstance`)**: handle to the Vulkan loader/driver library itself.
  - **Physical Device (`VkPhysicalDevice`)**: handle representing a physical GPU chip available on the machine (enumerated via `vkEnumeratePhysicalDevices` — produces the `"Found device 0..."` list!).
  - **Logical Device (`VkDevice`)**: your program's **open connection/context** to one chosen physical GPU ("Selected device: AMD Radeon AI PRO R9700"). You must create a `VkDevice` to allocate buffers or submit work.
  - **Queue Family**: GPUs organize work submission into queues by type (graphics, compute, transfer). Compute Queue Family `0` means GPU work (shaders) is submitted to queue index 0.
  - **Command buffer**: a recorded list of GPU instructions (`vkCmdBindPipeline`, `vkCmdDispatch`, etc.) recorded once on the CPU and submitted to a queue for the GPU to execute asynchronously.

### SPIR-V, `.spv`, `.comp` and `glslc`
- **Aliases**: SPIR-V, `.spv` file, `.comp` shader, `glslc`, GLSL compute shader
- **Casual**: SPV sounds like a special license plate or sparkling wine (Spumante!). `.comp` looks like a `.com` website URL!
- **Programming**:
  - **GLSL compute shader source (`.comp`)**: human-readable C-like shader code (`#version 450`, `layout(local_size_x = ...) in; void main() { ... }`).
  - **SPIR-V (Standard Portable Intermediate Representation)**: Khronos's standard **binary intermediate bytecode** for GPU shaders — like `.obj` machine-independent assembly for GPUs.
  - **`.spv` file**: compiled SPIR-V binary file (starts with magic `0x07230203`!). Vulkan's `vkCreateShaderModule` takes SPIR-V **binary code**, **not** `.comp` text.
  - **`glslc.exe`**: Google's GLSL-to-SPIR-V compiler (part of the Vulkan SDK at `C:\VulkanSDK\...\Bin\glslc.exe`). Flags like `--target-env=vulkan1.2` and `-O` (optimize) produce `.spv` binaries. `glslangValidator.exe` is the alternate reference compiler.
- **Real example from our session**: `deep2_argmax_fixtures` failed with `Failed to open SPIR-V file: F:\rawrxd\tools\shaders\quant_dot.spv`. The **GPU hardware was present and working fine** — only the compiled `.spv` binary file had never been built from `quant_dot.comp` on this checkout! Compiling `quant_dot.comp`, `deep2_argmax.comp`, and `deep2_argmax_summary.comp` (plus the other CMake-listed shaders) with `glslc.exe` made `deep2_argmax_fixtures` **pass 23/23 checks on the real R9700 GPU**!

### Dispatch vs Draw & Workgroups
- **Aliases**: dispatch, `vkCmdDispatch`, draw call, workgroup, local work size
- **Casual**: Dispatch = sending police cars to an emergency ("dispatch the police!"). Workgroup = a team of coworkers.
- **Programming**: **Dispatch** in compute shaders means telling the GPU to launch **thousands of parallel invocations** of a shader program (unlike a `draw` command which renders triangles). Work is organized into **workgroups** (a 3D grid `X × Y × Z` of workgroups, each containing `local_size_x` shader threads sharing fast on-chip "shared memory").
- **Example**: `[A08] rows=200064` in `deep2_argmax_fixtures` dispatches a compute kernel across a tensor of 200,064 rows to find the maximum value (`argmax`) on GPU — and the GPU result is compared against a **CPU reference (`ref`)**.

### Shader vs Kernel vs Pipeline (Compute Pipeline)
- **Aliases**: compute shader, kernel, `VkPipeline`, compute pipeline, descriptor set
- **Casual**: Shader sounds like "shader" from sunshine (blocking sunlight)! Pipeline = a metal pipe carrying oil or water. Descriptors = adjectives describing nouns.
- **Programming**:
  - **Shader**: the small program running per thread/workgroup on the GPU.
  - **Compute pipeline (`VkPipeline`)**: compiled/linked GPU execution state combining shader modules, pipeline layout, and fixed-function compute settings, created via `vkCreateComputePipelines`.
  - **Descriptor set / descriptor**: GPU-side "pointers/handles" binding specific buffers and textures to numbered shader slots (`binding = 0`, `binding = 1`) so the shader knows which GPU buffer holds input weights and where to write output. ("Unable to initialize shared quant descriptor system" in our test output meant the argmax test couldn't set up its shared quantized weight buffer descriptors **because** the `quant_dot.spv` shader module failed to load first!)

### Buffer, Uniform, Storage & Host/Device Memory (Staging Buffer)
- **Aliases**: `VkBuffer`, `VkDeviceMemory`, UBO (uniform buffer), SSBO (storage buffer), staging buffer, host-visible vs device-local memory
- **Casual**: Buffer = cushion between two things; Staging = setting up stage props for a play.
- **Programming**:
  - **UBO (Uniform Buffer Object)**: small read-only constant parameters for shaders (matrices, row counts, dimensions).
  - **SSBO (Storage Buffer Object)**: large read/write arrays of data (tensors, output vectors).
  - **Host-visible memory**: GPU memory heap mapped so the **CPU** can read/write it directly via a pointer (`vkMapMemory`).
  - **Device-local memory**: fastest VRAM on the graphics card, often **not** directly CPU-readable. To move data from CPU to device-local VRAM fast, you copy into a **staging buffer** (CPU-visible temporary buffer) and record a GPU copy command (`vkCmdCopyBuffer`) into device-local memory.

### Fence, Semaphore, Event & Queue Synchronization
- **Aliases**: fence (`VkFence`), semaphore (`VkSemaphore`), `vkWaitForFences`, `VK_SUCCESS`
- **Casual**: A fence is a wooden or chain-link barrier around your yard! A semaphore is waving colored flags to signal ships.
- **Programming**: GPUs run **asynchronously** — `vkQueueSubmit` returns on the **CPU immediately** before the GPU has finished crunching! **Fences and semaphores** are synchronization objects used to make CPU and GPU wait correctly:
  - **Fence (`VkFence`)**: signals **CPU ↔ GPU**. CPU submits work then calls `vkWaitForFences(..., timeout)` to block until GPU finishes — fence status becomes **`VK_SUCCESS`** (Vulkan's enum value `0` meaning *no error*, **not** a numeric count!). FG089 explicitly checks fence `VK_SUCCESS`!
  - **Semaphore (`VkSemaphore`)**: signals **GPU ↔ GPU** work ordering (e.g., don't start compute pass 2 until compute pass 1's queue submission signals its semaphore).
- **Example**: Without waiting on a fence before reading GPU output memory, the CPU reads half-written garbage — a classic race condition causing wrong argmax results (`gpu=(4294967295,0)` or random numbers instead of `ref`).

### Barriers (Memory Barriers / Pipeline Barriers)
- **Aliases**: pipeline barrier, memory barrier, `vkCmdPipelineBarrier`
- **Casual**: A barrier is a fence or obstacle blocking a road.
- **Programming**: GPU commands in a command buffer may run **in parallel or out of order** unless explicitly ordered. A **pipeline barrier** tells the GPU "make sure previous shader writes to memory are visible before later shader reads begin" (memory visibility + cache flush ordering between shader stages).

### TDR, Device Lost, Device Reset & Hang Recovery
- **Aliases**: TDR (Timeout Detection and Recovery), device lost, `VK_ERROR_DEVICE_LOST`, TDR simulation, code 31 / code 43
- **Casual**: TDR sounds like a company acronym; Device lost sounds like you dropped your phone in the toilet ("lost device")!
- **Programming**: On Windows, the graphics driver (**WDDM**) enforces a watchdog **TDR (Timeout Detection and Recovery)** — by default ~**2 seconds** — that detects when the GPU stops responding to a job (e.g., an infinite loop in a compute shader). Windows resets the graphics card so the whole PC doesn't freeze.
- **To Vulkan applications**: a GPU reset appears as **`VK_ERROR_DEVICE_LOST`** returned from queue/fence operations. Robust engines (`GpuDeviceLostReset.cpp`, `FG086 — GPU device lost / reset recovery`) catch this, clean up invalid handles, and either **reinitialize Vulkan cleanly** or **terminate the GPU session with an explicit exit code + log** — never hanging forever or silently returning garbage.
- **Code 31 / Code 43**: Windows Device Manager problem codes. **Code 31** = "This device is not working properly because Windows cannot load the drivers required for this device." **Code 43** = device reported a hardware/driver failure and Windows stopped it. Tools like `deep2_gpu_code31_pnp_probe` and `deep2_gpu_code31_reset_smoke` test how the engine behaves under GPU driver failure injection (PnP = Plug and Play — Windows hot-plugging/unplugging hardware devices).

### Multi-GPU: Layer Split, Row Split, Tensor Parallelism vs Pipeline Parallelism
- **Aliases**: layer split, row split, multi-GPU layer plan, dual GPU, heterogeneous scheduling
- **Casual**: Split = dividing a pizza in half; Heterogeneous = Greek for "different kinds" (hetero- = different, homo- = same).
- **Programming**: Distributing one big model's work across two GPUs:
  - **Layer split (pipeline parallelism)**: put layers `0..15` on GPU 0 and layers `16..23` on GPU 1. Tensor activations travel GPU 0 → GPU 1 between layers. Good for fitting a model that doesn't fit in one GPU's VRAM.
  - **Row split (tensor parallelism)**: within a **single matrix multiply**, split rows of the weight matrix across both GPUs (each GPU computes half the output rows simultaneously) and combine results. Requires fast GPU-to-GPU communication.
  - **Heterogeneous scheduling**: when the two GPUs have **different speeds** (e.g., R9700 vs RX 7800 XT — R9700 is faster for compute!), assigning **more layers** to the faster GPU so both finish around the same time (FG090: *"layer count on fast GPU ≥ slow GPU"*).
- **What hardware this machine actually has for FG083**: This machine has **one Radeon AI PRO R9700 + one Radeon RX 7800 XT** (two AMD GPUs, plus an integrated AMD GPU!). The gate text mentions `"2×R9700"` because the audit expected two *identical* R9700 cards — dual-GPU tests on this host must be run and measured on the **actual R9700 + RX 7800 XT pair** rather than marked `BLOCKED` purely from a Linux audit's `"2×R9700 unavailable"` note, though parity/acceptance criteria for specific topologies still need real measured runs.

### Unified Memory / Zero-Copy vs Discrete Copy
- **Aliases**: zero-copy, unified memory, coherent memory, resizable BAR (ReBAR)
- **Casual**: Copy = photocopying a sheet of paper; Zero-copy = not making photocopies (sharing the original!).
- **Programming**: Passing memory pointers/buffers directly between CPU, GPU, or two layers without copying whole gigabyte arrays back and forth. On integrated GPUs, CPU and GPU share physical RAM; on discrete GPUs, **Resizable BAR** lets CPU map large chunks of GPU VRAM directly so writes go straight to VRAM.

### Quant Descriptor System (`quant_dot.spv` shared quant descriptors)
- **Aliases**: quant descriptors, quant_dot dispatch
- **Casual**: Quant = analyst; descriptors = describing words.
- **Programming**: In Deep2's GPU quantized matrix-multiply path (`quant_dot_dispatch.cpp`), a shared Vulkan descriptor set binds the quantized weight buffers and scale tables once so multiple compute kernels (like `argmax` fused with dot-product) can reuse them instead of rebinding per call. If `quant_dot.spv` is missing from disk, loading that shared shader module fails and **every** downstream fixture (`A01`–`A18` — 23 checks in `deep2_argmax_fixtures`) reports `dispatch reported success` failing because `ok=0`.
- **Example**: That is why fixing one missing `.spv` file flipped **21 failures → 0 failures** in `deep2_argmax_fixtures` without changing any C++ argmax code — the C++ code was already correct; its **GPU bytecode dependency** had never been compiled on this tree!

### CPU vs GPU Reference Comparison & Parity Fixtures
- **Aliases**: ref, golden reference, CPU reference, argmax fixture IDs (`A01`, `A02`...)
- **Casual**: Reference = citing a book in an essay; Fixture = bathroom sink installed in your house.
- **Programming**: In GPU unit tests, a **CPU reference** computes the exact mathematically expected answer on the CPU (trusted ground truth), and a **fixture** is a named test case with specific shapes/edge cases:
  - `A01 rows=1`: single row edge case.
  - `A02 rows=256`: power-of-two size (shader workgroup size boundary!).
  - `A03 rows=257`: non-multiple of workgroup size (tests boundary guards — off-by-one bugs!).
  - `A06 rows=4096`, `A07 rows=32000`, `A08 rows=200064`: large tensors (multiple dispatches / multi-block reduction!).
  - `A11b` / `A14a` `ref=(..., inf)` and `A12` `ref=(..., -3.40282e+38)` (**`-FLT_MAX`**!): numerical extreme tests checking correct behavior on infinity and maximum float values.
  - `A16 zero-length ArgmaxDevice ok=0 (expect 0)`: empty-input negative test — must return failure/0 cleanly, **not crash**!
  - `A18 concurrent dispatch`: runs two argmax requests **A** and **B** at the same time to verify GPU descriptor state doesn't mix up request A's results with request B's (**isolation test**)!
- **Real evidence**: In our failed run before compiling `.spv`, `A01` had `gpu=(4294967295,0)` — `4294967295` is `0xFFFFFFFF` (`-1` unsigned sentinel meaning "no valid result because dispatch never ran") while `ref=(0, 0.722136)` was the correct CPU result.
