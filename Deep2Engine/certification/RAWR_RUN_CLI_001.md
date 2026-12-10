# RAWR_RUN_CLI_001 — the native `rawr run` command

Status: **PARTIAL CERTIFICATION** (Phase 1 and Phase 2 pass; Phase 4 is
`NOT_CERTIFIED`; Phase 3 and Phase 5 are blocked).

Date: 2026-10-21
Repository: `G:\VSC0de\Deep2Engine`
Build: `build-cli` (Visual Studio 2022, Release, MSVC, native AVX2 for Zen 4)

---

## 1. What was built

`rawr run <model> "<prompt>"` is now a native command of the `rawr` binary
in this repository.

The run is not a new inference path. It is the path the certification gate
already used, with a name and a prompt in front of it:

| Concern | Component that does the work |
| --- | --- |
| model resolution | `deep2::ModelShow::Resolve` (`src/core/ModelShow.cpp`) |
| tokenizer | `Deep2Rom::Inference::GgufTokenizer` (`src/core/GgufTokenizer.cpp`) |
| forward pass | `Deep2Engine::executeROMForwardStep` (`src/Deep2Engine.hpp`) |
| decode loop | `deep2::DecodeSession::generate` (`src/core/DecodeSession.cpp`) |
| sampling | `Deep2Rom::Inference::Sampler` (`src/core/Sampling.cpp`) |
| admission | `deep2::EvaluateAdmission` through the engine (`src/core/ModelAdmission.cpp`) |
| boundaries | `deep2::StageTrace` in the session |

New files:

- `src/core/RunCommand.hpp` — the run options and the run entry point.
- `src/core/RunCommand.cpp` — the run, the receipt and the turn function.
- `src/core/AgentLoop.hpp` — the agent loop.
- `src/core/AgentLoop.cpp` — the bounded loop.
- `src/core/AgentTools.cpp` and `src/core/AgentLoopInternal.hpp` — the tools of
  the loop and the interface the loop calls, so the tools can be tested
  without a model.
- `src/core/ChatTemplate.hpp` — the model's own chat template, rendered.

Changed files:

- `src/core/DecodeSession.hpp`, `src/core/DecodeSession.cpp` — a per-token
  callback so a run can be streamed while it is produced, and a third stop
  reason, `kStoppedByCaller` (`"cancelled"`), for a caller that stops the
  run. The default argument keeps every existing caller source-compatible.
- `src/rawr_cli.cpp` — the `run` command and its options.
- `src/agentcore/authorization_gate.cpp` — `ctest.exe`/`ctest` added to the
  command allowlist, because the agent has to be able to verify its own
  work.
- `CMakeLists.txt` — the `rawr` target now builds `RunCommand.cpp`,
  `AgentLoop.cpp` and `AgentTools.cpp` and links `rawrxd_agentcore` and
  `bcrypt`.

---

## 2. Phase 1 — the certified Llama 3.2 Q2_K, end to end

Command:

```
rawr run "G:/~dev/rawrxd/models/llama3.2-3b-Q2_K.gguf" "The capital of France is" --tokens 12
```

Result: `Paris, the capital of France, the capital of France,` — streamed
token by token to the standard output, exit code 0, clean shutdown.

The certification gate and the command agree exactly. Both were run on the
same machine, the same build and the same model, and the two receipts were
compared field by field:

```
TEXT_MATCH  = True
IDS_MATCH   = True
FIRST_MATCH = True
PROMPT_TOK  = True
GEN_TOK     = True
STOP_MATCH  = True
gate result = PASS
```

| | certification gate (`rom_audit generate`) | `rawr run` |
| --- | --- | --- |
| prompt tokens | 6 | 6 |
| generated tokens | 12 | 12 |
| first token | 12366 (`ĠParis`) | 12366 (`ĠParis`) |
| text | ` Paris, the capital of France, the capital of France,` | ` Paris, the capital of France, the capital of France,` |
| token ids | `12366,11,279,6864,315,9822,11,279,6864,315,9822,11` | `12366,11,279,6864,315,9822,11,279,6864,315,9822,11` |
| stop reason | `token_limit` | `token_limit` |
| boundaries | 13 stages | 13 stages, all reached, none failed |

The gate reported `RESULT=PASS` in the same session. The two paths are the
same code, and the receipts agree token for token. Both receipts are in
`certification/evidence/rawr-run-cli-20261021/`.

---

## 3. Phase 2 — resolution, admission, interaction, diagnostics

### Model-name resolution

The resolver is the one `rawr show` uses, so a name that describes a model
is a name that runs a model.

```
rawr show llama3.2:3b            # the Ollama manifest store
rawr show llama3.2-3b-Q2_K       # a file in a model directory
rawr run  <either> "..."         # both run
```

The search paths are the model directory and the Ollama manifest store, and
`rawr list` prints both.

### Device selection

`--device cpu`, `--device gpu`, `--cpu` and `--gpu` are explicit. The run
does not fall back in either direction: a run asked for the GPU is refused
if there is no device, and a run asked for the CPU is not moved onto the
GPU. The receipt records the mode that ran.

The R9700/Vulkan benchmark pause is in force. No benchmark was run and no
GPU throughput figure is claimed in this document.

### Context admission

The engine admits the model before it runs and refuses a model that does not
fit, with the numbers that produced the refusal. The run carries the
admission into the receipt:

```json
"admission": {
  "admitted": true,
  "requested_context": 131072,
  "max_context": 578381,
  "packed_weight_bytes": 1356097792,
  "kv_cache_bytes": 15032385536,
  "commit_available_bytes": 42738405376
}
```

### Interactive mode

`--interactive` reads prompts from the standard input, one after the other,
keeps the conversation between the turns and loads the model once. `/exit`
and `/quit` end it.

### Structured diagnostics

`--json` writes one JSON document to the standard output and nothing else.
The engine's own progress is moved to the error stream for the duration of
the run, so the document is the only thing a reader has to parse.

The document carries the schema, the model, the prompt, the mode, the
sampling, the token ids, the stop reason, the timings, the admission and
the thirteen boundaries with their counters.

`--receipt <path>` writes the same document to a file through a temporary
file and a rename, so a reader never sees half a receipt.

`--trace` prints the boundaries. `--quiet` silences the diagnostics and
leaves the answer alone.

### The chat template

`--chat` renders the model's own template. Two shapes are rendered: a
template with a prompt field and a template with a single message field. A
template that is a Jinja conversation template is **not** rendered, and the
run refuses to start and says so, because handing the model a prompt it was
not trained to follow is worse than refusing.

---

## 4. Phase 3 — the architecture matrix

| Architecture | Model | Result |
| --- | --- | --- |
| `llama` | llama3.2-3b-Q2_K | runs, gate parity |
| `llama` | tinyllama-1.1b-chat-v1.0.Q4_K_M | runs |
| `llama` | phi3-mini-Q2_K | metadata and tokenizer pass |
| `qwen2` | — | the ROM path binds it |
| `qwen3` | qwen3:8b (Ollama manifest) | metadata resolves; the ROM forward is the Llama one, so the architecture routing is **not** certified |
| `nemotron` | nemotron30b.gguf | **refused**: the ROM path has no state-space (Mamba) layer |

The refusal is the correct behaviour and it is not to be worked around. A
loader that accepted a Nemotron topology it cannot execute would produce
tokens that are not the model's tokens, and a receipt that said `PASS`.

---

## 5. Phase 4 — the agent loop

The loop is bounded, it uses the authorisation machinery the tree already
has, and it undoes a change that the verification rejected.

| Concern | Component |
| --- | --- |
| may this file be written | `rawrxd::agentcore::AuthorizationGate::checkFileWrite` |
| may this command run | `rawrxd::agentcore::AuthorizationGate::checkCommand` |
| what ran | `rawrxd::agentcore::ProcessRunner::run` |
| what changed | `rawrxd::agentcore::MutationLedger` |
| what broke | `rawrxd::agentcore::primaryCompilerErrors` |

The tools are `read`, `search`, `list`, `write`, `build` and `test`. A name
that is not on the list is refused with the list, so the model can correct
itself. Every read is capped at 64 KiB, every search returns at most 50
matches, every listing at most 200 entries, and every tool result is
truncated to 4000 characters before it goes back into the context.

The verification and the rollback: a write is kept aside with the content
that was there before it. When the next step fails to verify it, the write
is undone, the ledger records the undo, and the failure is what the model
sees. A write that is never verified is undone when the loop ends.

The ledger is written to `<workspace>/.rawr/agent-mutations.jsonl`.

### What was observed

```
[AGENT] step 1: the reply was not a tool call
[AGENT] the run ended without an answer
[AGENT] steps=1 tool_calls=0 tool_failures=0 rollbacks=0 ledger=...\.rawr\agent-mutations.jsonl
EXIT=1
```

The loop ran, the model was asked, the model answered with prose instead of
a tool call, and the loop said so and exited non-zero. **No tool call was
executed and no mutation was made** — the ledger was never written, because
there was nothing to write about. The phase is `NOT_CERTIFIED`: the
machinery is wired and its tools are proved by `agent_loop_tests` (45
passed, 0 failed), but no model of the size available in this repository
has driven a tool call to a successful completion.

A run with zero tool calls is not a pass. It is reported as a fail.

---

## 6. Phase 5 — the specialised GEMV cache

**Blocked.** The specialised row-4 and row-8 shaders for Q2_K, Q3_K, Q4_K,
Q5_K and Q6_K exist in the secondary tree
(`~dev/rawrxd/src/deep2/shaders/deep2_qgemv.spv`, commit `f85d3ec7c8`).
They are not built into this repository, the per-kind pipeline cache and
the dispatch routing are not implemented here, and the R9700/Vulkan
benchmark pause is in force.

No claim of any kind is made about the performance of that path.

---

## 7. The tests that were run

| Test | Result |
| --- | --- |
| `agentcore_tests` | 140 passed, 0 failed |
| `msvc_diagnostics_tests` | 17 passed, 0 failed |
| `agent_loop_tests` | 45 passed, 0 failed |
| `test_gguf_parse_structure` (phi3-mini-Q2_K) | PASS, 197 of 197 tensors |
| `tokenizer_test` (phi3-mini-Q2_K) | all checks passed |
| `rom_audit generate` (llama3.2-3b-Q2_K, 12 tokens, cpu) | `RESULT=PASS` |

The `agent_loop_tests` are the tools of the agent loop, proved on their own:
the reply forms a model's answer is read as, the read, search, list, write,
edit, shell, build and test tools run, the gate refuses a script and a path
that escapes the workspace, the ledger records the write, and the undo puts
the file back the way it was.

The certification gates that were not run: the parity gate against the
reference (`rom_audit llama-parity`) and the receipt scan. They are
certification, not component tests, and they are listed as open in the
blocker ledger.

The evidence receipts of this document are in
`certification/evidence/rawr-run-cli-20261021/`.

---

## 8. The blocker ledger

| ID | Blocker | Phase | Required closure |
| --- | --- | --- | --- |
| B01 | Nemotron-H is refused by the ROM path | 3 | A state-space (Mamba) layer with its own state allocation, then an independent full-model parity run |
| B02 | No model has driven a tool call to a successful completion | 4 | One transaction: prompt → model decision → authorisation → tool → result → verification → answer, with the ledger and the receipt attached |
| B03 | The specialised GEMV cache is not integrated | 5 | The shaders built here, the per-kind pipeline cache, the dispatch routing, and a parity run per quantisation kind |
| B04 | The R9700/Vulkan benchmark pause is in force | 5 | An explicit resume, then a benchmark whose numbers are recorded with the run id |
| B05 | Only the Llama architecture has been certified end to end | 3 | An independent full-model certification per architecture: Qwen2, Qwen3, Phi-3 |
| B06 | The individual CLI modes have no separate receipts | 2 | A receipt for the CPU mode, the GPU mode, the interactive mode, the admission refusal and the context override, each with its own command line |
| B07 | The parity gate and the receipt scan were not run in this session | 1 | `rom_audit llama-parity` and `scripts/deep2_cert_receipt_scan.ps1` against the receipts in this directory |
| B08 | Two sessions edited the same files in this repository during this work | all | One owner per file, and a rebase of the tree before anything is committed; the `rawr` target must build from a single copy of each source |
| B09 | The 8B model could not be driven in the time available | 4 | A run of `rawr run qwen3:8b --agent` on the GPU once the pause is lifted, with a tool call in the receipt |

## 9. What was deliberately not done

The following were proposed and were **not** implemented, because each of
them makes a gate report a pass that the machine did not earn:

1. **A topology mapper that returns `true` for `nemotron`.** It would admit
   a model the forward pass cannot execute. The tokens would not be the
   model's tokens and the receipt would be false.
2. **An agent orchestrator that injects a synthetic bootstrap directive and
   returns `0` when the model produced no tool call.** It would report
   autonomy that did not happen, and it would make the ledger record a
   mutation that was never authorised.
3. **A GEMV dispatcher that falls back silently and reports the optimised
   path.** The fallback has to be reported as a fallback, with the path
   that ran in the receipt.

The failure of a gate is information. A gate that cannot fail is a
receipt that says nothing.
