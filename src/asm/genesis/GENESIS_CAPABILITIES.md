# Genesis capability boundary

Genesis is a symbolic knowledge-graph runtime written in x64 MASM. It stores typed
relations extracted from text, persists them, and answers questions from those
relations. It is not a neural language model.

## Build

`cmake --build <dir> --config Release --target genesis_tests` builds every module in
this directory with `/W3 /WX` and links with `/NODEFAULTLIB` against Kernel32 only.
`ctest --test-dir <dir> -C Release -L genesis` runs the acceptance suite.

The one exception is `genesis_beaconism_bridge.asm`, which forwards to the C++ Deep2
residency scheduler in `src/deep2/beaconism_residency.cpp`. Its test,
`genesis_beaconism_bridge_test`, links the C++ runtime and is written outside the
zero-CRT output directory.

## What Genesis retains

- Concepts: lowercased word tokens of up to 63 bytes.
- Relations: `is-a`, `has-part`, `causes`, `requires`, `defines`, `calls`,
  `references` and `contradicts`, recognized from fixed English keywords.
  Adjacent words also get `transition` edges.
- Provenance: one SHA-256 record per ingested file.
- Creative properties: up to 16 typed records, such as an object color.

Capacity per context is fixed at 8,192 concepts, 8,192 triples, 16,384 edges,
8,192 provenance records and 128 KiB of lexicon.

## What Genesis infers

- `is-a SOURCE TARGET` proofs: direct (one hop) or derived (two hops). Anything
  else abstains. A proof is published only when the stored triples confirm each edge.
- Conversation answers: relations reachable from the named concepts, one to six
  hops depending on the flash mode.
- Color questions: the nearest known color word attached through `is-a`,
  inherited through `is-a` parents.
- Unknown concepts or missing relations produce an abstention.

## What Genesis generates

- Text answers assembled from stored relations.
- Animated SVG inside an HTML page for seven object kinds: flamingo, bicycle,
  octopus, tractor, giraffe, skateboard and sunset. A stored color property for
  an object kind overrides its default color.
- Integer results from the bounded execution-graph language, which supports
  assignment, arithmetic, assertions and output.

## Input and output contracts

| Contract | Input | Output |
|---|---|---|
| `Genesis_LearnText` | UTF-16 path to a text file | status code |
| `Genesis_LearnBuffer` | UTF-8 bytes, length, provenance id | status code |
| `Genesis_QueryProof` | UTF-16 query, length, 64-byte proof record | proof class and evidence |
| `Genesis_QueryResponse` | UTF-16 query, length, 32-byte response descriptor | UTF-8 text in caller buffer |
| `GenesisConvSubmit` | session, UTF-16 query, length | UTF-8 text read with `GenesisConvResponseRead` |
| `Genesis_CreativeGenerate` | UTF-16 prompt and output path | HTML file and status code |
| `Genesis_Save` / `Genesis_Load` | UTF-16 path | RAMF state file or restored context |
| `Genesis_RamfV4Save` / `Genesis_RamfV4Load` | UTF-16 path | RAMF v4 file including creative properties |

These contracts use plain byte and UTF-16 buffers, so a caller can connect any
text producer or consumer. Status `0` means success for the `Genesis_*` graph
calls; other values are the `GEN_ERR_*` codes in `genesis_g19.inc`.

## Limits and failure behavior

- Ingested files larger than 16 MiB are rejected with `GEN_ERR_CAPACITY`.
- Filling an arena returns `GEN_ERR_CAPACITY`. Triples recorded before the limit
  remain in the context.
- Conversation input of 1,024 or more code units is rejected.
- Proof queries longer than 4,096 code units, response queries longer than 512,
  and creative prompts of 1,024 or more are rejected.
- RAMF v4 files are limited to 64 MiB.
- Loads validate checksums and structure before changing the live context, so a
  corrupted or truncated file leaves the current state intact.
- Short file reads and writes are reported as I/O errors.

## Regression criteria

The held-out set in `fixtures/sg002_heldout.txt` has 12 proof queries. Every one
must return the expected class and depth. Repeated identical queries must produce
identical bytes. The full `genesis` CTest label must pass.

## Not supported

- Free-form language understanding beyond the keyword relations above.
- Proofs deeper than two hops.
- Image input, vision, raster text-to-image and video. Creative output is limited
  to the seven procedural SVG objects.
- Code synthesis, general arithmetic expression parsing and synthesis snapshot
  export or replay.
- Growth beyond the fixed arena capacities.
