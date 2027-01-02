# 06 — AI Models, GGUF & Quantization (LLM Terminology in Plain English)

This page decodes words from AI/LLM inference and training that often collide with general programming words.

---

## What "Running a Local Model" Actually Does (30-second overview)

1. **Model weights** (billions of learned floating-point numbers) are stored in a `.gguf` file on disk.
2. A loader (`Deep2Engine`, `GGUFLoader`, etc.) reads **metadata** (model architecture name, layer count, vocab size, context length) and **tensor inventory** (shapes, types, byte offsets for every weight matrix).
3. Your prompt text is **tokenized** — chopped into pieces matched against a vocabulary and converted to integer **token IDs** (`[9707, 11, ...]`).
4. A **forward pass** multiplies those tokens through many mathematical layers (attention + feed-forward networks, running on CPU or GPU) producing **logits** — one raw score per word in the vocabulary.
5. **Sampling** (greedy/argmax, temperature, top-k, top-p) turns logits into probabilities and picks the **next token ID**.
6. The model appends that token to the sequence and repeats (**autoregressive decode**) until it emits an EOS (end-of-sequence) token or hits a token limit. A **tokenizer** converts token IDs back into human-readable text.

No magic, no consciousness — high-speed matrix multiplication guided by numbers learned from examples.

---

## Structured entries

### GGUF (GPT-Generated Unified Format) & GGML
- **Aliases**: GGUF file, `.gguf`, GGML, ggml
- **Casual**: Sounds like someone gurgling soup ("gggg-uf").
- **Programming**: **GGML** is the tensor/math library (originally used by `llama.cpp`) that handles tensor operations, quantization formats, and CPU/GPU backends. **GGUF** is the binary **file format** designed to store models for GGML-based loaders. It superseded older GGML formats (`ggml`, `ggmf`, `ggjt`).
- **File layout**: magic `"GGUF"`, version (`3` today), tensor count (`u64`), metadata KV count (`u64`), then metadata key-value pairs (`general.architecture`, `tokenizer.ggml.tokens`, `llama.context_length`, etc.), then tensor infos (name, dimensions, quant type enum, relative data offset), then aligned tensor data blobs.
- **Example**: `F:\rawrxd\models\tinyllama-1.1b-chat-v1.0.Q4_K_M.gguf` (668.8 MB) is a real quantized model. Many tiny files named `dummy.gguf`, `model.gguf`, `test_min_model.gguf` in the repo root are **synthetic test fixtures** for testing GGUF header/offset parsers, not real models. Also `FG_180_ACCEPTANCE_GATES.md` itself cites `phi3-mini-Q2_K.gguf` (1.5 GB present in our repo root!) as a positive test.

### GGUF Tensor Offsets & Tensor Inventory
- **Aliases**: tensor offsets, tensor list, tensor inventory
- **Casual**: Tensor = tense (`"I'm feeling tense!"`? No, same spelling but totally different!). Tensor in math/physics is a multi-dimensional array.
- **Programming**: A **tensor** is an N-dimensional array of numbers: a scalar is 0-D tensor, a vector is 1-D tensor, a matrix is 2-D tensor, weights in transformers are often 2-D (`[rows, cols]`) or 3-D (MoE expert stacks).
  - **Shape / dimensions (`ne`)**: sizes along each dimension (e.g. `[4096, 14336]`).
  - **Tensor offset**: byte position (aligned, typically to 32 bytes — `ALIGNMENT` in metadata) where a tensor's raw weight bytes start inside the data section of the `.gguf` file.
- **RE / Parsing importance**: If a parser reads tensor offsets wrong by even 32 bytes, it reads the **next tensor's bytes as the previous tensor's weights** — model produces complete garbage tokens instead of English. `reap_tensor_bounds_test` and `genesis` `TENSORS_PARSED` checks verify offset and bounds correctness!

### Quantization & Q4_K / Q8_0 / Q2_K / Q4_K_M
- **Aliases**: quantized model, dequantization, Q4_K, Q8_0, Q2_K, Q4_0, Q4_K_M
- **Casual**: "Quant" sounds like a Quantum Physics guy ("quants" = Wall Street quantitative analysts!).
- **Programming**: **Quantization** reduces model memory footprint by storing weights with fewer bits:
  - Full precision FP32 = **32 bits (4 bytes)** per weight.
  - Half precision FP16/BF16 = **16 bits (2 bytes)** per weight.
  - **Q8_0** = roughly **8 bits (~1 byte)** per weight (blocks of 32 weights sharing one FP16 scale factor). Smaller (8× smaller than FP32), slightly less accurate.
  - **Q4_0 / Q4_K** = roughly **4 bits (0.5 byte)** per weight (~4.5–4.8 effective bits including scales). A 7B model drops from ~28 GB (FP32) to ~4 GB (Q4)!
  - **Q2_K** = ~2.6 bits per weight — very small file, noticeably lower quality.
- **What `K` and `_M` mean in `Q4_K_M`**: `K` = "K-quants" (an improved block-wise superblock layout introduced by `llama.cpp` where superblocks of 256 weights contain sub-blocks with their own scales and mins); `_M` = "medium" mix (uses higher precision Q6_K for important layers like attention V / FFN down, Q4_K elsewhere). `_S` = small variant, `_L` = large variant.
- **Dequantization**: converting the 4-bit packed integers back into approximate FP32 floating-point numbers on the fly before multiplying (`quant_ops.c`, `Deep2B41PackedDot.cpp`).
- **Quant parity**: testing that your custom dequantization/quantized-math kernel produces the same numbers as a reference implementation within tolerance (FG063, `quant_parity_cert`, `q8k_byte_parity`, `kquant_dot_parity`).

### Logits vs Probabilities
- **Aliases**: logits, log-odds, logits head, `top_logits`
- **Casual**: "Logit" sounds like a small log on a fire.
- **Programming**: **Logits** are the **raw, unnormalized scores** output by the last layer of a neural network — one number per vocabulary token (e.g. vocab of 32,000 tokens → 32,000 logit numbers). They can be negative, greater than 1, or zero.
- **Probabilities**: obtained from logits by applying **softmax**: $p_i = \frac{e^{z_i}}{\sum_j e^{z_j}}$. Probabilities are all in `[0, 1]` and **sum to 1** (or 100%). A high logit (e.g. `12.5` vs next best `8.1`) becomes a high probability.
- **Why logits matter**: comparing logits directly (logit parity, `max absolute logit diff < 1e-3` in FG076) is a **stricter, cleaner mathematical check** than comparing final sampled tokens — two models with slightly different weights might pick the same top token but have slightly different confidence scores.

### Temperature, Top-K, Top-P (Nucleus Sampling) & Greedy
- **Aliases**: temperature, top-p, top-k, nucleus sampling, greedy decoding, argmax, sampler (`Sampler.cpp`)
- **Casual**: Temperature = how hot your coffee is; Top-k = top ten music charts!
- **Programming**: How the sampler picks the next token from the list of logits:
  - **Greedy / Argmax**: always pick the token with the **single highest logit** (`argmax` = argument of the maximum, i.e. "which index has the biggest value?"). Deterministic and repeatable! Equivalent to `temperature = 0` (or very close to 0).
  - **Temperature ($T$)**: divides logits before softmax: $p_i = \frac{e^{z_i/T}}{\sum_j e^{z_j/T}}$.
    - **High temperature ($T > 1$, e.g. 1.5)**: flattens differences → more random/creative/unexpected words.
    - **Low temperature ($T < 1$, e.g. 0.2)**: sharpens differences → sticks to the highest-probability safe words.
    - **$T \to 0$**: becomes greedy argmax (never divide by literal zero in code — check `T < epsilon` and run greedy!).
  - **Top-K**: keep only the **K** highest-scoring tokens and set everything else's probability to 0, renormalize among those K.
  - **Top-P (Nucleus Sampling)**: sort tokens by probability from highest to lowest, keep the smallest group whose probabilities **sum to at least P** (e.g. `top_p = 0.9` keeps the top tokens making up 90% of total probability mass) — adapts K dynamically depending on how confident the model is.
- **Example**: FG078 acceptance says: *"top-p sampling → probabilities sum to 1; greedy → argmax selected"* and *"temperature=0 → greedy behavior"*.

### Token ID vs Token Text vs Tokenizer Round-Trip
- **Aliases**: token ID, token string, detokenize, token round-trip
- **Casual**: ID = identification card; Token = subway token coin.
- **Programming**: A tokenizer has a **vocabulary** table mapping integer IDs (`0` to `vocab_size - 1`) to string pieces (like `"hello"`, `"ing"`, `"\n"`, `"Ġ"` which is BPE's representation for a leading space!).
  - **Tokenization / encoding**: `"Hello world"` → `[9906, 1917]` (token IDs).
  - **Detokenization / decoding**: `[9906, 1917]` → `"Hello world"`.
  - **Round-trip test (FG079)**: `decode(encode(text)) == text` (or `encode(decode(ids)) == ids` — note that `encode(decode(ids))` can differ from `ids` if multiple token sequences decode to identical text, e.g. different merges for the same characters! FG079 states `encode(decode(ids)) == ids`, which holds when using canonical decoding/encoding without non-canonical tokenizations). Special characters, emojis (multi-byte UTF-8 sequences split across byte-level tokens!), and leading spaces are classic edge cases.

### KV Cache (Key-Value Cache) & Residency
- **Aliases**: KV cache, `KVCache`, persistent KV, KV capacity, KV residency
- **Casual**: KV is just initials K and V ("Key-Value"). Residency = where a doctor lives during residency training, or where a diplomat resides.
- **Programming**: During autoregressive generation, token 500's attention needs to "look back" at keys and values computed for tokens `0..499`. Without caching, the model would recompute keys and values for all 499 previous tokens **at every new token** — $O(N^2)$ total work. A **KV cache** stores the **Key matrix and Value matrix** for every token already processed in each transformer layer, so generating token 500 only computes Key/Value for **1 new token** and reuses cached ones!
- **Residency**: "KV residency" means which physical device (GPU VRAM vs CPU RAM) currently holds the KV cache pages for a model/session. **Persistent KV** means keeping/saving KV state across calls or restarts instead of rebuilding it. **KV isolation** (`vision_kv_isolation.cpp`) keeps image/vision tokens from corrupting text KV slots (or isolates different sessions' KV caches).
- **Why `KV_CACHE_ALLOCATED_BYTES=0` matters in Genesis context**: Our native 2M-token `gv3_context.c` context is a **lexical/fact/page retrieval context engine**, not a transformer running attention over 2M tokens — so it deliberately allocates **zero neural KV cache bytes**! That's why 2M tokens take only ~21 MiB on disk and fit in normal RAM, whereas a transformer KV cache for 2M tokens of a 32-layer model would take **tens to hundreds of gigabytes**.

### Context Window (LLM Context) vs Context Tokens
- **Aliases**: context length, context window size, `context_length`
- **Casual**: "Window" = glass window in a house or window in Windows OS; here it's a **sliding window** over a long text!
- **Programming**: Maximum number of tokens a transformer can directly attend to simultaneously (position embeddings and KV cache sized for `context_length`, e.g., 4096, 32K, 128K tokens). A **sliding context window** discards or compresses oldest tokens as new tokens exceed that window — **losing** direct access to beginning details if not paged or retrieved externally.
- **Contrast with paged lossless context**: a paged context architecture (`context_tokens=2000000`, `active_context_tokens=32768`) uses retrieval + paged disk store + indexed facts so distant pages are not destroyed when they leave the 32K active RAM window — first-exchange facts can still be recalled at 2M tokens (`CTX006`!).

### Weights vs Biases vs Parameters vs Tensors
- **Aliases**: model weights, biases, trainable parameters
- **Casual**: Bias = unfair prejudice (someone being biased against you!); Weight = heaviness; Parameter = a boundary limit setting ("parameter of the discussion").
- **Programming**: In a neural network layer `y = Wx + b`:
  - `W` is the **weight matrix** (weights = multipliers scaling input features).
  - `b` is the **bias vector** (offsets added to shift activation thresholds — "bias" here is just a constant offset number, not unfairness!).
  - **Parameters** = all trainable numbers in the model (weights + biases + norm scales). A "1.1B parameter model" has 1.1 billion numbers stored as tensors!
- **Flags**: `MODEL_WEIGHTS_RECONSTRUCTED=0` means we did **not** reconstruct or synthesize a full neural network's weight matrices. `WEIGHTS_MODIFIED=0` means we did not edit or fine-tune the neural network's weights (all Genesis progress was architectural, memory, routing, and code-synthesis logic — never training weights).

### Prompt vs System Prompt vs Completion vs EOS
- **Aliases**: prompt, system prompt, user prompt, completion, EOS token
- **Casual**: Prompt = a nudge to remind someone to speak ("prompting a witness"), or prompt payment (on time!). Completion = finishing something. EOS = End Of Story!
- **Programming**:
  - **Prompt**: the input text given to the model.
  - **System prompt**: hidden/instruction text prepended by the application ("You are a helpful coding assistant...") setting behavior/style before user messages.
  - **Completion**: the model-generated continuation text.
  - **EOS (End of Sequence) token**: special token ID (e.g. `2` or model-specific `<|endoftext|>` / `<|eot_id|>`) the model emits to signal "I am done generating" — the decode loop stops on EOS (FG072).
  - **Chat template**: formatting rules wrapping roles (`user`, `assistant`, `system`) into exact special tokens expected by a model family (Llama vs Qwen vs Gemma templates differ — `test_chat_template.cpp` checks this).

### Perplexity vs Accuracy vs Pass@k
- **Aliases**: perplexity, PPL, pass@1, pass@k
- **Casual**: Perplexity = being puzzled or confused ("in great perplexity he stared at the puzzle")!
- **Programming**: **Perplexity (PPL)** = $e^{\text{loss}}$ — measures how surprised a language model is by real text; **lower perplexity is better** (model predicts next token more confidently/accurately). It is an intrinsic text-quality metric, not task pass rate.
- **Pass@k**: probability that **at least one** of `k` independently generated code candidates passes all test cases. `pass@1` = first answer must be right. Distinct from "pass rate on an exam" which averages item scores (like GTI-1000).

### Mixture of Experts (MoE), HexMag & Routing
- **Aliases**: MoE, expert routing, HexMag, HX_EXPERT, shared expert
- **Casual**: Mixture = a salad bowl of mixed vegetables; routing = choosing a driving route.
- **Programming**: An MoE layer has `N` parallel feed-forward "expert" networks (e.g. 8, 64, or 128 experts) plus a small **router** network that scores each expert and sends each token to only the top `k` (e.g. top 2 or top 8) experts. Benefit: a model with 64B *total* parameters can run at the compute cost of ~8B *active* parameters per token because only a few experts run per token!
- **Expert kinds** in HexMag `hx_expert_abi.h` cross-reference (from `FG_180_ACCEPTANCE_GATES.md`):
  - `HX_EXPERT_KIND_NUMERICAL` — Deep2 GPU neural experts (math kernels).
  - `HX_EXPERT_KIND_COGNITIVE` — Genesis cognitive experts (reasoning modules).
  - `HX_EXPERT_KIND_CONSTRUCTIVE` — compiler/code synthesis/constructive experts.
- **Example**: FG069 ("Multiple models resident simultaneously") is distinct from MoE (multiple whole models resident vs multiple sub-networks inside one MoE model!). In `FG_180_LEDGER.json`, FG069 mapped to `fabric_*` tests.

### Deep2, REAP & FabricSpace (Repo-Specific Subsystem Names)
- **Aliases**: Deep2, `Deep2Engine`, REAP, FabricSpace, fabric
- **Casual**: Deep2 sounds like deep-sea diving level 2; REAP = reaping/harvesting a wheat crop ("you reap what you sow"); Fabric = cloth material.
- **Programming**: These are **project-internal subsystem names**, not general industry standards — knowing them prevents searching the internet in confusion:
  - **Deep2**: RawrXD's native inference engine / GPU-CPU model execution stack (`src/deep2/`).
  - **REAP**: the bounded failure recovery / repair engineering loop — detect failure → classify → bounded repair attempts → verify via tests → rollback on failure or escalate when bounded attempts are exhausted (gates FG131–FG138, FG178–FG179).
  - **Fabric / FabricSpace**: execution fabric layer binding Deep2, model runtimes, and native operations together (`src/fabric/`, tests `fabric_core_test`, `fabric_runtime_test`, `fabric_model_test` etc.).
  - **HexMag**: shared native MoE V2 expert execution assembly library (`src/hexmag/hexmag_moe.asm` + `hx_expert_abi.h`).
  - **Sunshine**: the text-to-image world generator project (`FG164` references `feature/sunshine-world-generator` branch — an off-mainline branch, not something in `src/` on this branch!).
  - **Beaconism**: five-primitive semantic fact model used in Genesis semantic reasoning (`gv3_sem_facts.c` — referenced in our `gv3_unified_ask.c` comment: "Beaconism five-primitive semantic facts").
  - **Beacons / GCF / SG002**: internal Genesis module/experiment codenames (`gcf_*.asm`, `SG002` acceptance suites with held-out inference and witness validation in `GENESIS_RECEIPTS.json`).

### GTI-1000 (Genesis Targeted Intelligence / Capability Exam)
- **Aliases**: GTI, GTI-1000, exam, seeds 1701/2903/4307
- **Casual**: GTI sounds like a Volkswagen Golf GTI car trim badge!
- **Programming (project-specific)**: RawrXD's fixed internal benchmark exam with **200 cases per seed** across **10 categories** (`acquire` 30, `math` 30, `logic` 20, `prog` 30, `plan` 20, `lang` 20, `xdomain` 20, `longctx` 10, `abstain` 10, `persist` 10), run across **3 seeds** (`1701`, `2903`, `4307`) = **600 cases** total, worth **5 points per correct case** = **1000 maximum score**.
- **Integrity rules for GTI**:
  - The exam manifest, prompts, and independent oracle/scorer (`score_lib.py`) must **never** be modified during a candidate run (`EXAM_FILES_MODIFIED=0`, `SAME_QUESTIONS=1`, `SAME_SCORING=1`).
  - **Measured** score comes from running a specific binary (identified by SHA-256 like `B014C043...`) through the official harness (`run_genesis_candidate.py`, which writes to `runs/<MODEL_ID>` and never touches historical `runs/genesis`).
  - **Independent rescore** re-scores saved raw outputs with `score_lib.py` outside the harness to confirm scores match.
- **Score vs capability scope**: scoring **1000/1000 on GTI-1000** proves Genesis beats the measured frontier models **on this specific 600-item exam** — it does not, by itself, prove general Copilot feature completeness or pass all 180 FG acceptance gates. That's why the project tracks GTI score *and* FG180 gates *and* CTX001–CTX014 separately.

### Abstention / Fail-Closed vs Hallucination
- **Aliases**: abstain, abstention, fail closed, FAIL_CLOSED, decision abstain, hallucination
- **Casual**: Abstain = politely refusing to vote or drink ("I abstain"). Fail closed = a door that automatically locks when power fails (safe!). Hallucination = seeing imaginary things.
- **Programming**:
  - **Abstention**: when a question concerns unknown data/units or lacks grounding, the engine explicitly says it doesn't know (or emits `decision abstain` / `FAIL_CLOSED unknown unit Bzuak.`) instead of guessing a plausible-sounding number.
  - **Hallucination**: generating confident but fabricated or ungrounded facts (e.g., converting `"1 Bzuak in Xzgjr"` into a made-up numeric conversion rate).
  - **Fail-closed design**: on doubt, error, missing evidence, or internal verification failure, the system **defaults to a safe refusal/hold (`RELEASE=HELD`, `CERTIFIED=0`, `abstain`)** rather than fail-open (proceeding as if everything were fine!).
- **Example**: GTI `abstain` category tests invented fake unit names (`Bzuak`, `Xzgjr`, `Fdheb`, `Hronu`). Answering `2` fails; returning `FAIL_CLOSED unknown unit Bzuak.` passes — we verified this exact behavior in our 64/64 smoke run. FG143 specifically measures ≥90% abstention rate on 100 unknown queries.

### RULER (Long-Context Benchmark Style) & Needles ("Needle in a Haystack")
- **Aliases**: RULER, needle test, multi-needle retrieval, haystack
- **Casual**: Ruler = wooden 30 cm measuring stick; needle = sewing needle lost in a pile of hay ("like finding a needle in a haystack")!
- **Programming**: **"Needle in a haystack" (NIAH)** is a long-context test where you hide one specific fact (the **needle**, e.g., *"The secret code for Beacon Zeta Nine is 48271"*) inside thousands or millions of unrelated filler text (**the haystack**) and ask for it later. **RULER** is an academic long-context benchmark suite testing multi-needle retrieval, multi-hop tracing, aggregation, and question answering at varying context lengths.
- **In our context verification (`CTX014`)**: "RULER-style" means independently generated random entity IDs, random colors, random vault IDs (`Zorvak48210` placed Artifact in `Vault719`, color `cobalt`) scattered 2,500 noise tokens apart across ~60K tokens so the engine cannot memorize test answers from training fixtures — it must actually index and recall real runtime context.

### Supersession vs Contradiction vs Conflict
- **Aliases**: supersession, contradiction, conflict (semantic fact conflict)
- **Casual**: Super session = a great meeting! Contradiction = arguing against something.
- **Programming**:
  - **Supersession**: a newer fact legitimately updates an older fact about the same attribute over time (passcode changed from `11111` to `99999` → new value wins for current state queries).
  - **Contradiction / conflict**: two asserted facts clash in a way that should prevent silently picking one at random (e.g., semantic fact engine `gv3_sem_facts_try_qa` returns `-1` / `GV3SF_CONFLICT` for unresolved conflicting facts → caller **abstains** rather than hallucinating!).
- **Example**: `CTX008` tests clean temporal supersession (old `11111` stored first, `99999` stored second, query returns `99999` and never `11111`).
