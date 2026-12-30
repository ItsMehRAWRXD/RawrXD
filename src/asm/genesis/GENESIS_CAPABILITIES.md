# Genesis capability boundary

Genesis is a symbolic knowledge-graph runtime written in x64 MASM. It stores typed
relations extracted from text, persists them, and answers questions from those
relations. Its V3 layer adds arithmetic, program synthesis, repository indexing
and a small byte-level sequence model for experiments.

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

## V3 capabilities

`v3/` holds modules recovered from `codex/genesis-v3-convergence` and the root
copies, plus a freestanding C layer (`gv3_*.c`) for evaluation, ingestion and the
command line. `v3/PROVENANCE.tsv` records each module's origin, hashes and changes.
They build into `rawrxd_genesis_v3` with the same zero-CRT, Kernel32-only rules.

`genesis.exe` runs up to 64 of these options in the order given, after `--creative`
and before `--certify`. Any failure exits with a nonzero code.

| Option | Behavior |
|---|---|
| `--eval <expr>` | Signed 64-bit arithmetic with `+ - * / %`, unary signs, parentheses, `min max abs add sub mul div mod` and learned skills. |
| `--train <file>` | Fits one program per `skill` block from `train`, `test` and optional `check` lines. |
| `--emit <skill> <asm>` | Writes the skill as MASM source exporting `genesis_generated(x, y)`. |
| `--snapshot <file>` | Saves all skills through a temporary file. |
| `--replay <file>` | Restores skills from a snapshot. |
| `--ingest <dir> <index>` | Builds an on-disk symbol index of a source tree. |
| `--lookup <index> <symbol>` | Lists where a symbol is defined, called and referenced. |
| `--chat <corpus> <question>` | Answers from a corpus through the V3 executive. |
| `--solve <request>` | Runs a synthesis, skill, planning or prediction request. |

**Expressions.** Input is limited to 4,096 bytes and 64 nesting levels. Overflow,
division by zero and malformed input are errors. Legacy forms such as `min 20 9`
go through `ExprParse`. `gx_calc` accepts only postfix input, so it is not used here.

**Synthesis.** A training file contains blocks like:

```
skill fstep 2
train 2 3 8
train 4 2 12
train 0 7 0
train 5 5 30
test 7 9 70
test 1 8 9
check 6 7 48
```

Each block takes 2 to 8 `train` lines, 1 to 8 `test` lines and up to 8 `check`
lines. The search covers programs of up to 7 postfix instructions over `x`, `y`,
constants 0 to 2, and `add sub mul xor and or min max`, modulo 2^64 with unsigned
comparisons. A program that fails a `test` line is discarded. A `check` line that
disagrees joins the training set and the program is refitted.

**Snapshots.** Up to 256 skills are stored in a `GSKILLS1` file with a version and
an FNV-1a checksum. Loading rebuilds every entry through the registry validator
before replacing live state. The checksum detects corruption and is not a signature.

**Repository index.** Files are read in 64 KiB chunks into fixed buffers of about
6 MiB. Relations are stored in 32 KiB pages inside 8 MiB shard files, and
`index.gix` maps 1,024 hash buckets to page chains, so a lookup reads one chain.
Extraction is line-based and heuristic for C-family, assembly, Python, PowerShell
and shell sources. Calls and references are recorded once per enclosing function,
references only for distinctive identifiers, and lines are cut at 1,024 bytes.
`.git`, build output, nested worktrees, dependency directories, reparse points and
binary files are skipped and counted. A lookup prints up to 40 relations per kind
and adds up to 8 per kind to the in-memory graph.

**Chat.** Short statements such as `otter eat clam` and `A x is a y.` become facts
(up to 256). Other accepted lines become passages (up to 512), and the rest are
counted in `CHAT_SKIPPED`. `CHAT_STATUS` is 0 unknown, 1 supported, 2 retrieved
passage, 3 result of a postfix `calc 6 7 *`, or 4 unverified continuation for
`continue <text>`.

**Solve requests.**

- `fit x,y,o x,y,o | x,y,o`
- `run <skill> x [y]` and `chain x y <skill> <skill> ...`
- `grid <64 digits>><64 digits> ... | <pair> <64 digits>`
- `plan <from> <goal> <horizon> s,a,t[,count] ...`
- `next <text> <prefix>`
- `raw <op> <infile> <outbytes> <outfile>` for a binary `genesis_solve` request
  of up to 70,000 bytes, such as the causal and counterfactual operations.

**Other engines.** `genesis_closure_test` runs the 13 V3 self-test groups. The
Frontier, epistemic and side-table engines have their own hosts, and
`tests/genesis_v3_engines.py` checks every engine against independent expectations
through `rawrxd_genesis_v3_api.dll`. The Frontier, semantic, truth, inquiry,
routing, checkpoint, epistemic and side-table engines are available through that
library interface only, as is mapping, whose 67,592-byte model can be trained
only there. Epistemic containers get structural validation; their
SHA-256 fields are not computed.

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
identical bytes. `tests/genesis_sg002_oracle.py` compares 223 further answers on
seeded graphs, 120 of them unknown queries, with an independent reference.
The full `genesis` CTest label must pass.

## Not supported

- Free-form language understanding beyond the keyword relations above.
- Proofs deeper than two hops.
- Image input, vision, raster text-to-image and video. Creative output is limited
  to the seven procedural SVG objects.
- Floating-point expressions, and synthesis beyond the bounded search above.
- Growth of the in-memory graph beyond the fixed arena capacities.
