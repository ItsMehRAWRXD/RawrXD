# RawrXD / Genesis Plain-English Terminology Wiki

Welcome to the **RawrXD / Genesis Dictionary & Reverse-Engineering Wiki**.

Most confusion in engineering logs does **not** come from hard math. It comes from ordinary words that were borrowed into programming, and then borrowed *again* into reverse engineering, GPU drivers, and AI. A single log line can use the same word in two incompatible ways five words apart.

For example, in a real Genesis log line:

> `RAMF_Commit` published a new **version** after **audit** **chain** **hash** verified on **context** **page** 7 while `ReleaseMutex` ran on a **frozen** **binary**.

Every bolded word means something different outside a computer than it means inside one — and several of them mean *three* different things inside computing depending on which file you are reading.

---

## How this wiki is organized

| Page | What it answers |
|---|---|
| [01 — Why Words Collide](01-Why-Words-Collide.md) | Why software, reverse engineering, and casual speech reuse words, and 5 rules to figure out which meaning you are looking at in 10 seconds |
| [02 — Reverse Engineering & MASM](02-Reverse-Engineering-and-MASM.md) | PE files, `.asm`, registers, imports/exports, thunks, hotpatching, pointers, AVs, hex, calling conventions, packing vs compression |
| [03 — Build, Compiler & Linker](03-Build-Compiler-and-Linking.md) | CMake targets, `EXCLUDE_FROM_ALL`, MSVC flags, `ml64`, `kernel32.lib` stub traps, `cl` vs `link.exe`, error codes (`LNK2019`, `C2065`, etc.) |
| [04 — Debugger, Exceptions & Processes](04-Debugger-Exceptions-and-Processes.md) | Breakpoints, stepping, watches, registers, scopes, `0xC0000005`, `0x10` null offsets, exit codes vs exception codes, hangs vs deadlocks, mutexes, page faults, pipes |
| [05 — RAMF, Persistence & Context](05-RAMF-Persistence-and-Context.md) | The **two different RAMF formats**, transactions, versions, hash chains, audit trails, expert registries, 2M context pages, residency, eviction, turns vs steps |
| [06 — AI Models, GGUF & Quantization](06-AI-Models-GGUF-and-Quantization.md) | Weights, GGUF, Q4_K/Q8_0, logits, temperature, top-p, KV cache, tokens vs words, context window, oracles, parity, GTI-1000 |
| [07 — GPU, Vulkan & Multi-GPU](07-GPU-Vulkan-and-MultiGPU.md) | R9700 vs RX 7800 XT, Vulkan devices, SPIR-V `.spv` vs `.comp`, `glslc`, descriptors, fences, dispatch, TDR, device lost, layer split |
| [08 — Testing, CTest, Gates & Certification](08-Testing-CTest-Gates-and-Certification.md) | FG001–FG180 gates, dispositions, CTest flags, `NOT_AVAILABLE`, skip `77`, pass-rate math (98.10% vs 99.04%), receipts, SHA-256 binding, exit codes |
| [09 — Git, Remotes & Version Control](09-Git-Remotes-and-Version-Control.md) | Commits vs file SHA-256 (`B014C043` vs `83b1d0a8`!), staging/index, `origin` vs `genesis` remotes, cherry-pick, stash, clean checkout |
| [10 — Windows, PowerShell & Shell Traps](10-Windows-PowerShell-and-Shell-Traps.md) | `cmd` vs PowerShell, `$LASTEXITCODE` vs `$?`, `>>` encoding traps, pipe inheritance deadlocks, shared persistent shells, reparse points, encodings |
| [11 — Slang, Shorthand & Chat Lingo](11-Slang-Shorthand-and-Chat-Lingo.md) | `ASAP`, `LGTM`, `ACK`, `ship`, `green`, `freeze` vs `frozen`, `hot` vs `cold`, `yak shaving`, `rabbit hole`, `smoke test`, `AV`, `PC`, `BP`, `TPS`, `SEGV`, etc. |
| [Term Collisions (Auto-built)](Term-Collisions.md) | **Generated master collision dictionary**: every word that has both a casual meaning and a technical meaning, side by side |
| [A–Z Master Index (Auto-built)](A-Z-Index.md) | Alphabetical index linking to every entry in every page |
| [Machine-Readable Glossary](glossary.json) | JSON dictionary for scripts and AI agents (`python lookup.py <word>` or PowerShell `ConvertFrom-Json`) |

---

## Reading an entry

Every entry in this wiki uses the same simple card layout:

- **Aliases**: other names, abbreviations, or spellings you will see in logs.
- **Casual**: what a normal person means by the word at the dinner table or in everyday conversation.
- **Programming**: what software developers mean when writing C, C++, Python, CMake, etc.
- **RE**: what reverse engineers, Windows internals people, or low-level binary tools mean by it.
- **Example**: a real example — many taken directly from this repository and real runs on this machine.
- **See also**: related terms on other pages.

If a label (for example `RE`) is missing on an entry, that term simply does not have a special reverse-engineering-specific meaning beyond general programming.

---

## The 5 fastest ways to tell which meaning a word has

1. **Look at the company it keeps.** `git commit` = Git snapshot. `RAMF_Commit` = disk transaction publish. `VirtualAlloc(..., MEM_COMMIT)` = reserving physical page backing. Same English word, three completely unrelated subsystems.
2. **Look at its type or value.** `PC = 0x00007FF612340FA0` is a hex address → Program Counter (instruction pointer). `PC: Windows 11` is an operating system name → Personal Computer. `BP hit at line 42` → Breakpoint. `AV: 0xC0000005` → Access Violation (not antivirus!).
3. **Look at the file or command that printed it.** `ctest` saying `SKIP_RETURN_CODE=77` is talking about CTest's test-skip convention. `genesis.exe` printing `GV3_CORRUPT=8` is talking about an internal C enum, not the process exit code.
4. **Check whether it is a noun or a verb.** `freeze` (verb) usually means "do not modify this artifact anymore" (`frozen` baseline `782D6800...`). `freeze` (noun: "the UI had a freeze") means a hang. `pass` as a noun can be "one iteration over code" (compiler pass) or "test succeeded" (pass/fail).
5. **Check the casing and punctuation.** `kernel32.lib` (a linker import library) vs `kernel32.dll` (the loaded runtime DLL) vs **kernel** (OS core) vs **kernel** (GPU compute function) vs **kernel** (image filter matrix). Four words that look like one!

---

## Machine lookup (for scripts and AI agents)

`glossary.json` contains every entry, including all aliases and the three meaning buckets. Quick lookup examples:

**PowerShell:**
```powershell
$g = Get-Content docs/wiki/glossary.json -Raw | ConvertFrom-Json
$g.terms.PSObject.Properties | Where-Object { $_.Name -match 'gate|token|freeze' } | ForEach-Object { $_.Name; $_.Value.casual; $_.Value.programming; $_.Value.re }
```

**Python:**
```python
import json
g = json.load(open("docs/wiki/glossary.json", encoding="utf-8"))
# Direct exact lookup on a term or alias (case-insensitive):
print(g["by_alias"]["freeze"])
```

---

*This wiki is documentation for understanding terms and logs. It does not certify any gate by itself. Gate certification remains governed by `acceptance/FG_180_ACCEPTANCE_GATES.md` (whose SHA-256 must stay `8a28b738c0f94d599e6ab819e0b0cbeed2d8642cfba55ac0a7b73c0e9dea967c`) and executable evidence.*
