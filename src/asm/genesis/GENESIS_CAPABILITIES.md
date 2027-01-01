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
  hops depending on the flash mode. The shared thinking ceilings are Flash 1 hop,
  Low 2, Medium 3, High 4, Extreme 5 and Ultra 6.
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
and before `--certify`, except for graph restores noted below. Any failure exits with a nonzero code.

| Option | Behavior |
|---|---|
| `--eval <expr>` | Signed 64-bit arithmetic with `+ - * / %`, unary signs, parentheses, `min max abs add sub mul div mod` and learned skills. |
| `--train <file>` | Fits one program per `skill` block from `train`, `test` and optional `check` lines. |
| `--emit <skill> <asm>` | Writes the skill as MASM source exporting `genesis_generated(x, y)`. |
| `--snapshot <file>` | Saves all skills through a temporary file. |
| `--replay <file>` | Restores skills from a snapshot. |
| `--ingest <dir> <index>` | Builds an on-disk symbol index of a source tree. |
| `--refresh <dir> <index>` | Rebuilds the index only when it is missing or the tree has changed. |
| `--lookup <index> <symbol>` | Lists where a symbol is defined, called and referenced. |
| `--chat <corpus> <question>` | Answers from a corpus through the V3 executive. |
| `--solve <request>` | Runs a synthesis, skill, planning or prediction request. |
| `--ramf <store> <command>` | Reads or changes a versioned, audited store. |
| `--engine <script>` | Runs a script against the recovered V3 engines. |
| `--session <journal> <script>` | Runs an engine script whose state persists across runs. |
| `--skills` | Lists the loaded skills and their programs. |
| `--lang <store> <request>` | Runs one bounded language request against a persistent native store. |
| `--mind <root> <request>` | Runs one bounded request against an explicit session. Prefix with `session <name>` to select a named session; otherwise the process uses `default`. `think flash\|low\|medium\|high\|extreme\|ultra` sets the session thinking ceiling. Conversation `flash_mode` 0–5 uses the same hop ceilings. |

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

`stamp.gix` records a hash of the name, size and modification time of every
source file. `--refresh` compares it with the tree and rebuilds when it differs
or when `index.gix` is missing or damaged. A damaged shard shows up only on lookup.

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

**Versioned RAMF store.** `--ramf <store> "<command>"` works on a single-file
store (`v3/gv3_ramf.c`, C interface `RAMF_*` in `v3/gv3.h`).

- `init <versions> <bytes>` sets retention for a new store (default 16 versions
  and 16 MiB, at most 256 and 64 MiB). Give it in the same run as the first write.
- `put k v`, `putfile k file`, `get k [v]`, `getfile k file [v]`, `del k`,
  `incr k`, `keys [v]`, `versions`.
- `begin`, `commit`, `abort` group up to 255 changes. A transaction left open is
  discarded and the run fails.
- `rollback v` publishes the content of version `v` as a new head.
- `as actor provenance` labels later writes. `audit [n]` lists them with UTC
  time, actor, provenance, process id and the SHA-256 of the data.
- `expert add id kind caps name [budget [provenance]]`, `expert find caps`,
  `expert remove id`, and `expert skills`, which registers the loaded skills.
  Kinds are `neural cognitive constructive hybrid`. Capabilities are `arith
  reason synth language plan neural` or a numeric mask. The record keeps the
  persistent fields of the HexMag `HX_EXPERT` descriptor.
- `savegraph k` and `loadgraph k [v]` store and restore the knowledge graph.
  Leading `--ramf` options up to the last `loadgraph` run before `--save`,
  `--verify` and `--prove`.
- `saveskills k` and `loadskills k [v]` store and restore learned skills.
- `backup` copies the store to `<store>.bak`, and later commits keep that copy
  current. `recover` restores a damaged or missing store from it and keeps the
  damaged file as `<store>.corrupt`. It refuses an intact store or a damaged
  backup. A process killed between the commit and the copy leaves the backup one
  version behind.

Every change writes a new version and its audit entries in one atomic file
replacement. A named mutex serializes threads and processes. Old versions are
evicted by count and size, and the newest 4,096 audit entries are kept in a
SHA-256 chain. The checksums detect corruption; anyone who can write the file
can recompute them. Keys, values and paths on the command line contain no spaces.

**Engine scripts.** `--engine <script>` runs one command per line against the
recovered engines. `#` starts a comment. The first rejected command stops the
script and reports `ENGINE_LINE`. Words are interned as symbols.

| Engine | Commands |
|---|---|
| Semantics | `teach query\|assert\|retract pred s o : words`, `parse words` |
| Truth | `fact s r o`, `forget s r o`, `hypothesis out left right neg\|- min threshold`, `drop out left right`, `recheck` |
| Inquiry | `candidate skill...`, `probe x,y...`, `ask`, `observe x,y v`, `predict x,y` |
| Mapping | `example xs ys`, `map xs` (comma-separated values from 0 to 1) |
| Routing | `feedback family route correct total`, `route family min [mask]` |
| Neural | `learn text [epochs]`, `next prefix` |
| Checkpoint | `save file`, `load file` (model, semantics, hypotheses, routing) |
| Causal | `var parents\|- p,p...`, `infer q evidence\|- do\|-` |
| Counterfactual | `cause noise parents\|- bits`, `whatif q evidence\|- do\|-` |
| Depth | `know s r o`, `derive left right out`, `holds s r o` |
| Frontier 1 | `claim s [!]r o [score [source]]`, `rule left right out [penalty]`, `query s r o` |
| Frontier 2 | `entity word [alias...]`, `relation word [alias...]`, `read sentence` |
| Frontier 3 | `believe s [!]r o source score`, `belief s r o` |
| Frontier 4 | `world state budget`, `action name need forbid set clear cost`, `goal id need forbid priority`, `plan` |
| Side tables | `propose id s r o conf`, `check id hyp expected observed`, `evidence prov file`, `strategy id ok fail`, `records`, `clear` |
| Persistence | `seal file`, `unseal file` (SHA-256 container), `store file`, `restore file` |

Causal variables are numbered in order and assignments look like `0=1,2=0`.
Tables list one entry per parent assignment, lowest variable first. A
counterfactual table adds the variable's own noise bit as the highest bit.
`tests/genesis_v3_test.py` (`t_engine`) has a working example of each engine.

**Sessions.** `--session` keeps a journal of up to 1 MiB of the commands that
changed engine state. Each run replays it silently and then runs the new script.
The journal is replaced atomically, and only when the whole script succeeds.
`reset` discards it. `load`, `unseal`, `restore` and `evidence` depend on outside
files and are refused. Skills named by `candidate` must be loaded again on every
run. A journal that cannot be replayed fails with `SESSION_LINE`.

**Epistemic containers.** `GenesisEpistemicBuild` fills the SHA-256 of the
payload and of the whole image. Validation checks both digests and the section
directory, and reopening requires the exact file size. Containers written before
these digests existed are rejected.

**Other engines.** `genesis_closure_test` runs the 13 V3 self-test groups. The
Frontier, epistemic and side-table engines have their own hosts, and
`tests/genesis_v3_engines.py` checks every engine against independent expectations
through `rawrxd_genesis_v3_api.dll`.

## IDE integration

The Win32 IDE's Genesis menu and command palette run `genesis.exe` in the
background (`src/win32app/Win32IDE_Genesis.cpp`). It is found through
`RAWRXD_GENESIS_EXE`, beside the IDE, or in the same build tree.

- Find Symbol and Go to Definition refresh the workspace index and open the
  chosen location. Rebuild Symbol Index forces a full rebuild.
- Evaluate Expression computes an integer expression and can call trained skills.
- Train Skills from Document fits skills from the selection or the document and
  stores them with the workspace's knowledge. Show Skills lists them and opens
  generated assembly for the chosen one.
- Run Engine Session runs the selection, or commands typed with `;` between
  them, in the workspace's persistent session.
- Create Scene generates an animated scene and opens its HTML.
- Learn from Document adds the selection or the whole document to the
  workspace's knowledge. Ask answers questions, or proves `is-a x y`. Knowledge
  History restores an earlier version. Every change keeps a backup, and Recover
  Knowledge restores a damaged or missing store from it.
- Run Command passes any arguments to `genesis.exe`. Cancel stops the running task.

State lives under `genesis\<workspace hash>` in the IDE user profile.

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

- Unrestricted conversation, frontier multilingual translation, and open-ended language understanding. `--lang` covers bounded interpretation, grounded answering, learned translation and constrained generation, and abstains otherwise.
- Unrestricted deduction, algebra, software engineering, and multimodal intelligence. `--mind` covers bounded premise chaining, integer patterns, repository walks, example-fitted MASM/C emission, PPM/BMP raster operations and isolated session files, and abstains otherwise.
- Proofs deeper than two hops on the original graph path. `--mind` deduction is a separate bounded triple chainer.
- JPEG, PNG, compressed images, general OCR, spoken-language recognition and speech synthesis. `--mind` can inspect PPM P6 and uncompressed 24-bit BMP, match simple 5x7 glyphs, edit those rasters, and read a directory of PPM frames.
- Image input, vision, raster text-to-image and video on the original creative path. Creative SVG output remains limited to the seven procedural objects.
- A full MASM rewrite of the V3 C core. The shipped V3 command line still mixes MASM engines with freestanding C.
- Complete GP21–GP120 intelligence. Named `--mind` interfaces call shared session primitives; several remain partial or unsupported, including thermal control, full visual composition, deterministic execution, and unrestricted creation. Command availability is not capability proof.
- Genuine reasoning-quality differences across thinking modes remain unproven. Thinking changes allocated effort and ceilings; it does not by itself establish intelligence scores.
- Floating-point expressions, and synthesis beyond the bounded search above.
- Growth of the in-memory graph beyond the fixed arena capacities.
