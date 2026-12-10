# KartGib Scaffold System

The roadmap is ~120 subsystems. Writing them by hand one at a time is the
slowest possible way to get a shared vocabulary in place, and it produces
inconsistent shapes: every author names the same concept differently, every
cross-reference is a typo waiting to happen, and no two subsystems share a
house style.

`tools/scaffold.py` turns the roadmap into a machine-readable spec and emits
compiling, self-contained, certified scaffolding for it.

## The rule that makes this safe

**A scaffolded subsystem is not an implemented subsystem, and the tooling
never pretends otherwise.**

```
IMPLEMENTED  - no scaffold markers left; real logic
SCAFFOLDED   - compiles, but the body is a marked stub
MISSING      - declared in the spec, not present on disk
```

Status is derived by counting `TODO(impl)` markers in the generated source.
It is not a cached flag, and it cannot be set by hand. `certify_all.ps1`
prints it as part of the certification run, so a reader always sees the
split.

A generator that emitted stubs and then reported them as done would be worse
than no generator, because it converts a gate into a rubber stamp.

## Usage

```
cd tools
py scaffold.py generate            # write scaffolding for missing subsystems
py scaffold.py generate --force    # rewrite everything from the spec
py scaffold.py status              # report implementation status
py scaffold.py check               # exit 1 if anything is missing or stubbed
py scaffold.py --area mech status  # limit to one area
```

From CMake:

```
cmake --build build --target scaffold
cmake --build build --target scaffold_status
```

## The spec

`tools/subsystems.py` is the machine-readable form of the roadmap. It
declares, for each subsystem: the area, the kind, the documentation, the
fields, the methods, the parameters, and any real implementation bodies.

```python
Subsystem(
    name="SpeedhackHackup",
    area="hackups",
    kind="class",
    doc="SPEEDHACK -- Extreme acceleration and top speed",
    fields=[
        F("acceleration_multiplier", "float", "1.8f", "Acceleration scale"),
        F("handling_penalty", "float", "0.7f", "Grip scale while active"),
    ],
    methods=[],
    headers=[ref("hackups", "Hackup")],
    base="Hackup",
)
```

`ref(area, name)` returns the header path the generator will produce. Using
it instead of a literal path means a cross-reference cannot drift away from
the file that is actually written.

## What the generator guarantees

| Property | How |
|----------|-----|
| Self-contained headers | Every project-local and core type referenced is included; standard library headers are inferred from the types used |
| No include cycles | A type used only as a by-reference parameter is forward declared instead of included |
| Matching class-key | Forward declarations record whether the type is a `class` or a `struct`, because `class X;` and `struct X;` are different types |
| Type-name safety | A header is never named `math.h`; see the note below |
| Deterministic output | The same spec always produces byte-identical files |
| Honest status | Derived from marker counts in the source |

### The `math.h` trap

`src/core/kmath.hpp` is deliberately **not** named `math.h`. An earlier
revision used `math.h` and put `src/core` on the include path, which meant
the standard library's own `#include <math.h>` resolved to *our* header. The
CRT's `acosf`, `expf` and friends were never declared, and MSVC's `<cmath>`
failed with

```
error C2039: 'acosf': is not a member of '`global namespace''
```

which looks exactly like a C++23 namespace change and is not one. It took a
bisecting probe to find. The generator will never reintroduce the problem,
and the header certification would catch it.

## Current state

```
total=53  implemented=14  scaffolded=39  missing=0
```

The 14 implemented are the pure-data types (configs, enums, state structs)
that have no logic to get wrong. The 39 scaffolded are the behavioural
systems.

## Adding a subsystem

1. Add it to `tools/subsystems.py`.
2. `py scaffold.py generate`.
3. Fill in the bodies. Every stub is marked `TODO(impl)`.
4. `py scaffold.py status` -- it moves from SCAFFOLDED to IMPLEMENTED on its
   own once the markers are gone.

Step 4 is the important one: the status is not something you maintain, it is
something the tool observes.

## Certification integration

`certify_all.ps1` runs, in order:

```
BUILD                       the project links
HEADER CERTIFICATION        136 headers, standalone, c++20 + c++latest
VERTICAL SLICE GATE         16/16 gameplay checks, 300 s simulated race
VULKAN VALIDATION RUN       300 frames under validation layers, 0 messages
SCAFFOLD                    implementation status report
```

The header certification discovers headers by globbing `src/`, so a newly
generated header is certified automatically. It is not a maintained list,
because a maintained list is a list that will drift.
