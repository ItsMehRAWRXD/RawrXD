# KARTGIB_VERTICAL_SLICE_001

**Status:** PASS (16/16)
**Date:** 2026-10-21
**Harness:** `build/Release/KartGibCertify.exe` (headless, deterministic, no GPU)
**Evidence:** `certification/evidence/kartgib-vertical-slice-001.txt`

---

## What this gate proves

KartGib has crossed from *an architecture implementation* into *a playable native
game vertical slice*. The simulation is deterministic, runs headless, and is
verified by a gate that can fail.

```
seed: 1337 | world: islands | track: certification_01
racers: 8 | laps: 3 | combat: instagib
simulated duration: 300 s (18000 steps @ 0.0167 s)
```

## Result

```
  [PASS] G02_TRACK_GENERATED                158 segments, 2456m
  [PASS] G02_TRACK_FEATURES                 sniper=8 tunnel=5 ramp=7 boostpad=10
  [PASS] G07_CHECKPOINTS                    2 checkpoints
  [PASS] G01_RESPAWN_ANCHORS                2 anchors
  [PASS] G04_KART_DRIVE                     max speed 80 m/s
  [PASS] G05_DRIFT                          drift frames 41873
  [PASS] G06_BOOST                          boost frames 8785
  [PASS] G09_RAILGUN_HITS                   60 kills
  [PASS] G10_INSTAGIB                       60 deaths
  [PASS] G11_RESPAWN                        8/8 alive
  [PASS] G07_CHECKPOINT_PROGRESS            max lap 4, progress 0.999991
  [PASS] NO_NONFINITE_PHYSICS
  [PASS] G14_EIGHT_RACERS                   8 racers
  [PASS] G08_LAPS                           max lap 4, completed 4
  [PASS] G20_RACE_COMPLETION                laps 4/3, finishers 1, winner 8
  [PASS] G12_BOT_RACING

 RESULT: 16/16 checks passed
```

## Telemetry

```
frames=136431  grounded=126252 (93%)
drift req=67373 act=41873
boost req=495   act=8785
fire  req=1449
offtrack respawns=12
segments visited: straight=72482 corner=40589 hairpin=9671 ramp=4266 tunnel=6809
```

---

## Defects found and fixed during this pass

Every one of these was found by the gate, not by inspection.

| # | Defect | Symptom | Root cause |
|---|--------|---------|------------|
| 1 | `src/core/math.h` shadowed the CRT `<math.h>` | Build failed inside MSVC's own `<cmath>`/`<cstdlib>` with "acosf is not a member of global namespace" | `src/core` was on the include path, so the standard library's `#include <math.h>` resolved to *our* header and the C declarations never existed. **This looked like a C++23 namespace change and was not.** |
| 2 | Quaternion→vector rotation mapped the wrong axes | `forward()` returned the zero vector; karts never accelerated, steered, drifted, or completed a lap | `Quat p(0, v.x, v.y, v.z)` placed the vector in (y,z,w) instead of (x,y,z,w) |
| 3 | `Quat(1,0,0,0)` used as identity in 11 places | Karts drove backwards | The constructor is `(x,y,z,w)`; that literal is a 180° rotation about X |
| 4 | BVH leaves assumed contiguous segment indices | Ground detection and every LOS test returned the wrong segments | SAH reorders segments; leaves now reference a range in `bvh_indices` |
| 5 | Physics state rebuilt every frame | Smoothed inputs, drift charge and ground contact were discarded | `KartPhysicsState` now persists per kart in `GameWorld` |
| 6 | AI steering sign inverted | Karts spiralled off the racing line | `forward.x*dir.z - forward.z*dir.x` is the negation of the right-signed angle in this basis |
| 7 | All karts spawned at the same point | The whole field deleted itself at the countdown | No starting grid, no spawn protection |
| 8 | Railgun hit distance uninitialised | Every hit farther than stack garbage was rejected | `float hit_dist;` compared against an indeterminate value |
| 9 | Segment tracking integrated from forward speed | A kart that slid once never recovered and fell for good | Progress is now derived from the kart's actual position |
| 10 | Road height was a per-segment constant | Karts sank below the road on every ramp and stopped being grounded | Height is interpolated between the segment's two nodes |
| 11 | Respawning on the start/finish line counted as a lap | Lap counter inflated by every death | The checkpoint latch is set on respawn |
| 12 | `laps_completed` never advanced | Race never reported a finish | Race state now follows the kart's own lap counter |
| 13 | The circuit's geometry did not close | The kart drove off the end of the track into empty space | `CloseLoop()` closes the geometry, and the combat circuit is laid out as a balanced rounded rectangle |
| 14 | Logger did not understand `{:.0f}` | Telemetry printed literal braces | The formatter now handles width, precision and hex specs |
| 15 | BVH depth telemetry reported the root's depth | Reported `depth ~0` for a 63-node tree | Now reports the tree height |

---

## Build recovery — the ordering that was used

This followed the recommended order, and it is worth recording because the
alternative (a precompiled header first) would have hidden defect #1.

```
PASS 1  MATH CORRECTNESS
        src/core/kmath.hpp owns <cmath>/<algorithm>/<limits>
        every standard call is std::-qualified
        the header is NOT named math.h -- it would shadow the CRT's

PASS 2  PLATFORM ISOLATION
        core/track/gameplay headers contain ZERO windows.h and ZERO vulkan.h
        HWND does not escape the platform layer (NativeWindowHandle is void*)
        Vk* types do not escape the renderer layer (abstract Renderer)

PASS 3  HEADER CERTIFICATION
        certify_headers.ps1 compiles all 15 public headers standalone
        under /std:c++20 and /std:c++latest

PASS 4  COMPLETE BUILD, no PCH
        KartGib.exe and KartGibCertify.exe both build and link

PASS 5  PCH
        not yet applied -- it is a build-speed optimisation, not a
        correctness requirement, and the build is already green without it
```

### Header certification

```
  PASS  core\kmath.hpp                     [/std:c++20]  [/std:c++latest]
  PASS  core\keys.h                        [/std:c++20]  [/std:c++latest]
  PASS  core\log.h                         [/std:c++20]  [/std:c++latest]
  PASS  core\input.h                       [/std:c++20]  [/std:c++latest]
  PASS  core\window.h                      [/std:c++20]  [/std:c++latest]
  PASS  track\track_data.h                 [/std:c++20]  [/std:c++latest]
  PASS  track\track_builder.h              [/std:c++20]  [/std:c++latest]
  PASS  gameplay\kart_physics.h            [/std:c++20]  [/std:c++latest]
  PASS  gameplay\combat_system.h           [/std:c++20]  [/std:c++latest]
  PASS  gameplay\world.h                   [/std:c++20]  [/std:c++latest]
  PASS  renderer\types.h                   [/std:c++20]  [/std:c++latest]
  PASS  renderer\renderer.h                [/std:c++20]  [/std:c++latest]
  PASS  renderer\track_renderer.h          [/std:c++20]  [/std:c++latest]
  PASS  renderer\vulkan_renderer.h         [/std:c++20]  [/std:c++latest]
  PASS  platform\win32\win32_window.h      [/std:c++20]  [/std:c++latest]

  Header certification: 30 passed, 0 failed
```

### A note on `/std:c++23`

MSVC 19.44 does **not** support `/std:c++23`. It silently degrades to a
pre-C++17 mode, which makes every header appear to fail on missing
`std::clamp` and inline variables. `/std:c++latest` is the toolset's
forward-looking mode and is used in its place. This was verified directly, not
assumed.

---

## Architecture boundary now enforced

```
                    KartGib
                       │
       ┌───────────────┼────────────────┐
       │               │                │
      Core           Track           Gameplay
       │               │                │
       └───────────────┴────────────────┘
                       │
               Engine Interfaces
                  ┌────┴────┐
                  │         │
               Platform   Renderer
                  │         │
               Win32     Vulkan / D3D12
```

- `core/` — math, keys, input, window interface. No Win32, no Vulkan.
- `track/` — graph, segments, anchors, queries. No Win32, no Vulkan.
- `gameplay/` — physics, combat, world. No Win32, no Vulkan.
- `platform/win32/` — the only place that includes `<windows.h>` for windowing.
- `renderer/` — `types.h` and `renderer.h` are API-agnostic; `vulkan_renderer.h`
  owns `<vulkan/vulkan.h>` and is included only by the entry point.

Verified mechanically: no `windows.h`, `vulkan.h`, `HWND` or `Vk*` appears in
any gameplay-facing header.

---

## What is NOT yet proven

This gate covers **gameplay simulation only**. It does not cover rendering.

- `KartGib.exe` opens a window, initialises Vulkan on the R9700, runs the
  simulation at ~144 FPS and shuts down cleanly with **zero validation-layer
  messages**. The swapchain, render pass, depth buffer, command buffers,
  semaphores and fences are all correct.
- But the graphics pipeline is not yet implemented. `CreatePipelines()` loads
  the SPIR-V modules and creates the pipeline layout, but does not build a
  graphics pipeline or issue draw calls, so the frame reports
  `draw calls: 0` and the screen shows only the cleared background.
- No D3D12 backend exists yet. The `Renderer` abstraction is in place so one
  can be added without touching gameplay.
- No frame-time measurement under load, no device-loss test.

The next milestone is the graphics pipeline, then the first pixels on screen.
After that, the `KARTGIB_100` gate (100 racers, reproducible course, full race
completion, deterministic replay) and the 10,000-seed generation sweep.

---

## Renderer defects found and fixed during this pass

Found by running the game under `--validate` (Vulkan validation layers).

| # | Defect | Symptom |
|---|--------|---------|
| 16 | Descriptor sets written before the uniform buffers existed | Descriptor pointed at a null `VkBuffer` |
| 17 | `GenerateMeshes` read the builder's private `nodes_` from a fresh builder | Access violation (out-of-bounds on an empty vector) |
| 18 | `vkAcquireNextImageKHR` overwrote `current_frame_` | Frame-in-flight index collided with the swapchain image index; fences indexed out of bounds -> access violation |
| 19 | Render pass declared a depth attachment, framebuffers provided one | Attachment count mismatch |
| 20 | Render-finished semaphore signalled per frame instead of per image | "may still be in use by VkSwapchainKHR" |
| 21 | `vkDestroyDevice` never called | Device leaked at instance destruction |
| 22 | Device layers requested (unsupported since Vulkan 1.0) | Validation error on `vkCreateDevice` |
| 23 | Swapchain used concurrent sharing with a bad family index | Queue family validation error; now prefers a combined graphics+present family |

**Result: 0 validation messages, exit code 0, 143 FPS.**

---

---

# KARTGIB_CAMERA_001

**Status:** PASS (8/8)
**Harness:** `build/Release/KartGibCameraCertify.exe`
**Evidence:** `certification/evidence/kartgib-camera-001-{chase,fixed,fixed2}.ppm`

A renderer that draws a road but never shows a kart is not a racing game. This
gate checks the camera contract end to end.

```
  [PASS] chase_sees_player_kart         2094 yellow pixels
  [PASS] chase_sees_field_karts         37891 red pixels
  [PASS] chase_has_horizon              sky top 307200, road bottom 213802
  [PASS] fixed_frames_the_grid          807 yellow, 7567 red
  [PASS] fixed_has_horizon              sky top 306720, road bottom 7980
  [PASS] fixed_camera_deterministic     two runs from one state
  [PASS] validation_errors              0 errors
  [PASS] ndc_center_is_centre           a point straight ahead lands at the centre
  [PASS] ndc_right_is_positive_x        the camera's right maps to positive ndc x
  [PASS] ndc_above_is_negative_y        above the camera maps to negative ndc y
```

## The camera contract

Three explicit modes, in `src/gameplay/camera.h`:

| Mode | Behaviour |
|---|---|
| `Chase` | Critically damped spring behind a subject kart, speed-reactive FOV |
| `Spectator` | Further back and higher, for observing the field |
| `FixedCertification` | A pose derived from the start segment, so it frames the starting grid on *any* track rather than one hard-coded layout |

The camera is a **pure consumer** of simulation state. It reads the karts and
the track and produces a pose; it never writes back. The physics position is
never adjusted to suit the camera.

`GameWorld::SetPaused()` freezes the simulation while continuing to render,
which is what makes the determinism check meaningful: two renders of the same
state must produce identical pixels.

## Defects found by this gate

| # | Defect | Symptom |
|---|--------|---------|
| 24 | The camera used a right-handed look-at while the karts use a left-handed body frame (`forward=+Z, right=+X, up=+Y`) | The whole world rendered **mirrored**: steering left moved the kart right on screen. `cross(forward, up)` gives -X for a +Z forward, so the camera's right was the opposite of the kart's. Fixed by taking `side = cross(up, forward)`. |
| 25 | The view matrix was **transposed** | The camera was tilted, the scene slid off the sides of the frame, and almost nothing rendered. In column-major storage `(M*v)[r] = sum_c m[c][r] * v[c]`, so the *rows* are the basis vectors, not the columns. |
| 26 | `vkCmdDrawIndexed` passed `firstInstance = 0` | Every mesh read the **first** instance records in the buffer, so the karts were drawn with the track's transforms -- they appeared as a white blob on the start line and the player's yellow tint never appeared anywhere. |
| 27 | The frustum was extracted from the view-projection matrix | A left-handed camera with a 0..1 depth range has different near and far planes from a right-handed one, so the extraction culled the entire world. The frustum is now derived **directly from the camera basis**, which has no convention dependency. |
| 28 | Front-face winding | Flipping the camera handedness flipped the winding, so back-face culling discarded the road. Now `VK_FRONT_FACE_COUNTER_CLOCKWISE`. |
| 29 | The gate's pixel classifier used a hue test | The road is lit mostly by the cool ambient term, so it renders blue-grey and was classified as sky. The classifier now compares against the **actual clear colour**, sampled from the corner of the frame. |

### Why the earlier math test did not catch #24 and #25

Both were transposes, and a transposed matrix still produces plausible numbers.
The original test only used **axis-aligned** rotations, where every
off-diagonal term is zero and the transpose is invisible. The test now
includes:

- an **oblique** rotation axis (`Normalize(1,2,3)`) and a composite rotation
- an **oblique** look-at (eye and target both off-axis)
- an explicit check that the camera's right vector matches the body's right
  vector

Those additions are what turned the camera from "renders something" into
"renders the right thing".

---

# KARTGIB_DRAW_001

**Status:** PASS (12/12)

```
  [PASS] swapchain_present            presented without error
  [PASS] command_list_recorded        one command buffer per frame
  [PASS] graphics_pso_bound           92 binds
  [PASS] vertex_buffer_bound          92 binds
  [PASS] index_buffer_bound           92 binds
  [PASS] draw_calls                   92
  [PASS] submitted_primitives         1552 triangles
  [PASS] depth_target_valid           depth attachment bound
  [PASS] framebuffer_nonclear         921600 of 921600 pixels
  [PASS] visible_geometry_pixels      921600
  [PASS] frame_capture                kartgib-draw-001.ppm
  [PASS] validation_errors            0 errors, 0 warnings
```

The pixel check reads the presented image back and counts the pixels that
differ from the clear colour, so a non-zero draw-call count cannot be
satisfied by a draw that produces nothing.

---

# Reproducing

```
cd build
cmake --build . --config Release --parallel
cd Release
.\KartGibCertify.exe 300        # 300 s simulated race; exit 0 = pass
.\KartGibDrawCertify.exe 180 <evidence_dir>
.\KartGibCameraCertify.exe 120 <evidence_dir>
.\KartGib.exe --validate --frames 300   # windowed run under validation layers
```

Or all of it:

```
pwsh -File certify_all.ps1
```

Header certification:

```
pwsh -File certify_headers.ps1
```

---

# KARTGIB_WORLD_DRESS_001

**Status:** PASS (11/11)
**Harness:** `build/Release/KartGibDressCertify.exe`
**Evidence:** `certification/evidence/kartgib-world-dress-001-{chase,spectator,fixed}.ppm`

The dressing is **static** visual geometry derived from the TrackGraph. It is a
separate layer from the gameplay effect renderer, and it must never become
responsible for gameplay-specific effects.

```
  [PASS] dressing_is_deterministic          hash 2542608832532382301 over 4664 props
  [PASS] seed_changes_dressing              different seed, different hash
  [PASS] dressing_has_content               4664 props, built in 0.41 ms
  [PASS] props_reference_valid_segments     0 invalid references
  [PASS] props_respect_collision_geometry   0 of 4664 props misplaced
  [PASS] dressing_does_not_modify_track      track segments unchanged after compiling
  [PASS] camera_mode_renders_chase          61 draws, 4729 instances, 1 sky
  [PASS] camera_mode_renders_spectator      61 draws, 4729 instances, 1 sky
  [PASS] camera_mode_renders_fixed          71 draws, 4739 instances, 1 sky
  [PASS] performance_reported               draw calls, instances, build and frame time
  [PASS] validation_clean                   0 errors over 300 frames
```

### The three layers

```
TrackGraph             authoritative physical geometry and collision
WorldDressCompiler     deterministic STATIC visual geometry derived from it
GameplayEffectRenderer dynamic presentation of Hackups and temporary effects
```

The compiler **reads** the graph and produces a manifest. It never writes to
the graph and never touches simulation state -- the gate proves both by
snapshotting the track's authoritative fields before and after compiling.

### What the compiler produces

| Prop | Placement |
|---|---|
| Centre dashes | every 4 m along the centreline |
| Edge lines | solid, inset 0.45 m from each road edge |
| Kerbs | alternating red/white, on both edges of every corner |
| Barriers | posts every 4 m with a rail between, 1.6 m outside the road edge |
| Chevron signs | on the outside of corners, facing back down the track |
| Start gantry | two posts and a beam over the start line |
| Checkpoint gates | two posts and a banner at each checkpoint |

Every prop records the **segment it came from**, the step along that segment,
and a **per-prop seed** derived from `(seed, segment, step)`. The seed is
per-prop rather than per-manifest so that adding a new kind of prop cannot
reshuffle the existing ones.

### The collision-geometry rule

The rule differs by prop kind, and getting it wrong is a collision hazard:

```
road markings   must be ON the road
kerbs            straddle the road edge
barriers/signs   must be OUTSIDE the road edge
overhead gantries and banners are exempt -- they are meant to span the road
```

The first version of this check applied one rule to everything and failed on
886 kerbs, which were sitting exactly where a kerb should be. The gate was
wrong, not the dressing.

### Performance

```
draw calls/frame     61
instances/frame     4725
triangles/frame     56928
sky draws/frame     1
dress build time    0.41 ms cold / 0.42 ms warm
frame time          6.88 ms cpu (145 fps)
gpu frame time      not instrumented (timestamp queries pending)
```

---

# KARTGIB_RENDER_CONVENTIONS_001

**Status:** PASS (15/15)
**Harness:** `build/Release/KartGibConventionsCertify.exe`

Defects #24-#29 were all convention errors, and **every one produced
plausible output rather than an error**. A transposed matrix still returns
numbers. A mirrored camera still renders a scene. A draw with the wrong
`firstInstance` still issues a draw call. So the conventions are tested
explicitly, once, and the tests stay.

```
  [PASS] body_is_left_handed                right = cross(up, forward) = +X
  [PASS] wrong_handedness_is_detectable      cross(forward, up) = -X, the mirror bug
  [PASS] translation_is_in_the_last_column   point + translation
  [PASS] basis_is_in_the_rows               rows scale the axes
  [PASS] oblique_rotation_preserves_length   rotating about an oblique axis
  [PASS] oblique_matrix_matches_quaternion   Mat4Cast agrees on an oblique axis
  [PASS] composite_matrix_matches_quaternion two rotations composed
  [PASS] ndc_depth_is_zero_to_one           near z=0.000000, far z=1.000000
  [PASS] ndc_x_is_left_negative_right_positive
  [PASS] ndc_y_is_top_negative
  [PASS] front_face_winding_survives_culling 15500 red, 15500 green pixels
  [PASS] world_right_appears_on_screen_right red quad centre x=847 of 1280
  [PASS] world_left_appears_on_screen_left   green quad centre x=432
  [PASS] per_instance_offsets_are_distinct    415px apart
  [PASS] validation_clean                     0 errors
```

### The invariants, stated

```
Body and world       left-handed: forward = +Z, right = +X, up = +Y
                     right = cross(up, forward)      NOT cross(forward, up)
Matrix storage       m[column][row]
Matrix product       (M*v)[r] = sum_c m[c][r] * v[c]
                     so the ROWS are the basis vectors
                     and a translation lives in the last COLUMN
Vulkan NDC depth     0 at the near plane, 1 at the far plane
Vulkan NDC x         -1 left, +1 right
Vulkan NDC y         -1 top,  +1 bottom   (framebuffer y runs down)
Front face           VK_FRONT_FACE_COUNTER_CLOCKWISE in framebuffer space
```

### Image-based checks test SPATIAL RELATIONSHIPS

Not colour counts. The test places two quads of the same mesh at +X and -X
with different tints, and checks that:

* both are visible at all (so the winding survives culling),
* the one at +X appears on the **right** of the image and the one at -X on the
  **left** -- a mirrored camera reverses these, and
* they are far enough apart to prove the per-instance offsets are distinct.

A draw with the wrong `firstInstance` reads the wrong instance records, so
both quads collapse onto one another and the last two checks fail.

---

# Gate summary

| Gate | Status | Checks |
|---|---|---|
| BUILD | PASS | 0 warnings |
| HEADER CERTIFICATION | PASS | 136/136 standalone, c++20 + c++latest |
| MATH CONVENTIONS | PASS | 24/24 incl. oblique rotations, oblique look-at, camera handedness |
| VERTICAL SLICE GATE | PASS | 16/16, 300 s simulated race |
| KARTGIB_DRAW_001 | PASS | 12/12 |
| KARTGIB_WORLD_DRESS_001 | PASS | 11/11 |
| KARTGIB_CAMERA_001 | PASS | 8/8 |
| KARTGIB_RENDER_CONVENTIONS_001 | PASS | 15/15 |
| VULKAN VALIDATION RUN | PASS | 300 frames, 0 messages |
| SCAFFOLD | PASS | 14 implemented / 39 scaffolded / 0 missing |