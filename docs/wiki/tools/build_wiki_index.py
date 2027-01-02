#!/usr/bin/env python3
"""Build the machine-readable glossary, collision dictionary, and A-Z index for docs/wiki.

Parses the `### Term` structured cards in pages 01..13 (and any future NN-*.md pages)
and extracts:
  - Aliases
  - Casual
  - Programming
  - RE
  - Example
  - See also
plus multi-column markdown collision tables so words in tables can also be found.

Outputs:
  docs/wiki/glossary.json         (structured terms + by_alias + collisions)
  docs/wiki/Term-Collisions.md    (human-readable side-by-side collision dictionary)
  docs/wiki/A-Z-Index.md          (alphabetical index to every term and heading across pages)
"""
from __future__ import annotations

import json
import pathlib
import re
from collections import defaultdict

ROOT = pathlib.Path(__file__).resolve().parent.parent

BUCKET_KEYS = {
    "Aliases": "aliases",
    "Casual": "casual",
    "Programming": "programming",
    "RE": "re",
    "Example": "example",
    "See also": "see_also",
}

BULLET_RE = re.compile(r"^-\s+\*\*([^*]+)\*\*:\s*(.*)$")
HEAD3_RE = re.compile(r"^###\s+(.+?)\s*$")
HEAD2_RE = re.compile(r"^##\s+(.+?)\s*$")


def clean(s: str) -> str:
    return s.strip()


def parse_entries(path: pathlib.Path) -> list[dict]:
    text = path.read_text(encoding="utf-8")
    rel = path.name
    entries = []
    lines = text.splitlines()
    cur: dict | None = None
    last_field: str | None = None
    headings: list[str] = []

    for line in lines:
        m2 = HEAD2_RE.match(line)
        if m2:
            headings.append(m2.group(1).strip())
        m3 = HEAD3_RE.match(line)
        if m3:
            # Some headings are descriptive ("Register Names & 32-bit Zero-Extension") or explicit terms
            title = m3.group(1).strip()
            if cur:
                cur["full_text"] = "\n".join(cur["parts"]).strip()
                cur.pop("parts", None)
                entries.append(cur)
            cur = {
                "term": title,
                "page": rel,
                "section": headings[-1] if headings else "",
                "aliases": "",
                "casual": "",
                "programming": "",
                "re": "",
                "example": "",
                "see_also": "",
                "parts": [],
            }
            last_field = None
            continue

        if cur is not None:
            cur["parts"].append(line)
            b = BULLET_RE.match(line)
            if b:
                k, val = b.group(1).strip(), b.group(2).strip()
                if k in BUCKET_KEYS:
                    last_field = BUCKET_KEYS[k]
                    cur[last_field] = val
                else:
                    last_field = None
            elif last_field and line.strip() and not line.startswith(("#", "---", "|")):
                # Continuation line of a bullet
                cur[last_field] = (cur[last_field] + " " + line.strip()).strip()
            elif line.strip() == "---":
                # End card on separator, flush so non-bullet paragraphs don't glue on
                cur["full_text"] = "\n".join(cur["parts"]).strip()
                cur.pop("parts", None)
                entries.append(cur)
                cur = None
                last_field = None

    if cur is not None:
        cur["full_text"] = "\n".join(cur["parts"]).strip()
        cur.pop("parts", None)
        entries.append(cur)

    # Filter out pure meta/intro cards that have none of the meaning buckets filled
    out = [e for e in entries if e["casual"] or e["programming"] or e["re"]]

    # Also extract bold-bullet mini-definitions ("- **Term** — definition" or "- **Term**: definition")
    # from pages like 11-Slang where many slang terms are listed as bold bullets without ### headings.
    extra = []
    for line in text.splitlines():
        mb = re.match(r"^-\s+\*\*([^*]+)\*\*\s*(?:—|--|:)\s*(.+)$", line)
        if mb:
            term = mb.group(1).strip()
            desc = mb.group(2).strip()
            if 1 <= len(term) <= 48 and not term.lower().startswith(("casual", "programming", "re", "example", "see also", "aliases", "aliases")):
                extra.append({
                    "term": term,
                    "page": rel,
                    "section": headings[-1] if headings else "",
                    "aliases": "",
                    "casual": desc if "Programming" not in desc else "",
                    "programming": desc,
                    "re": "",
                    "example": "",
                    "see_also": "",
                    "full_text": line,
                    "is_slang_bullet": True,
                })
    out.extend(extra)
    return out


def main() -> None:
    pages = sorted(ROOT.glob("[0-1][0-9]-*.md"))
    all_entries: list[dict] = []
    for p in pages:
        all_entries.extend(parse_entries(p))

    # Build index by term and by comma-separated or slash-separated aliases
    by_key: dict[str, list[int]] = defaultdict(list)
    for idx, e in enumerate(all_entries):
        keys = {e["term"]}
        for a in re.split(r"[,/]", e.get("aliases", "")):
            a = a.strip().strip("`").strip("*").strip()
            if 1 <= len(a) <= 48 and a:
                keys.add(a)
        # Also add common parenthetical base term ("RAMF (Name)" -> "RAMF")
        base = re.sub(r"\s*\([^)]*\)\s*$", "", e["term"]).strip()
        keys.add(base)
        for k in keys:
            low = k.lower()
            if idx not in by_key[low]:
                by_key[low].append(idx)

    by_alias_serialized: dict[str, list[dict]] = {}
    for k, idxs in sorted(by_key.items()):
        by_alias_serialized[k] = [all_entries[i] for i in idxs]

    # Find collision terms: entries that explicitly have BOTH casual and (programming or re)
    # OR multiple distinct entries sharing an alias where meanings differ.
    collisions = {}
    for k, items in by_alias_serialized.items():
        multi_buckets = [it for it in items if it["casual"] and (it["programming"] or it["re"])]
        if len(items) > 1:
            collisions[k] = items
        elif multi_buckets:
            collisions[k] = multi_buckets

    json_data = {
        "schema": "rawrxd.wiki.glossary.v1",
        "source_dir": "docs/wiki",
        "page_count": len(pages),
        "entry_count": len(all_entries),
        "unique_alias_count": len(by_alias_serialized),
        "terms": {it["term"].lower(): it for it in all_entries},
        "by_alias": by_alias_serialized,
    }
    (ROOT / "glossary.json").write_text(json.dumps(json_data, indent=2, ensure_ascii=False), encoding="utf-8")

    # Build Term-Collisions.md — explicit curated collision table for fast human reading + auto section
    curated = [
        ("AV", "Audio-Visual (projectors/speakers in a classroom)", "Access Violation (`0xC0000005` memory fault)", "Antivirus (`AV scanner`) in security chat — or Access Violation in crash dumps"),
        ("PC", "Personal Computer (Windows PC, PC gaming)", "Program Counter — address of next instruction (`RIP` on x64)", "`PC=0x...` hex address in registers means Program Counter, never Personal Computer!"),
        ("BP", "Blood Pressure (doctor visit)", "Breakpoint (software `INT3` `0xCC` or hardware DR0–DR3)", "Backpropagation (BP pass in neural training) — context decides"),
        ("Token", "Subway/arcade coin or casino chip", "Lexer token (`T_IDENT`) or security token / auth bearer token", "LLM subword token ID (`token_ids`); Windows security access token (`TokenUser`)"),
        ("Context", "Background of a story or situation", "`CONTEXT` Win32 struct (saved CPU registers) or session state bag", "LLM context window (`context_tokens`), paged context pages (`p_0000001.txt`)"),
        ("Gate", "Hinged metal door in a fence", "Logic gate (AND/OR/XOR/NAND) in digital hardware", "Acceptance gate FG001–FG180 in `FG_180_ACCEPTANCE_GATES.md`"),
        ("Commit", "Personal promise / commitment", "`git commit` snapshot in repo history", "`RAMF_Commit` transaction publish; `MEM_COMMIT` physical memory backing"),
        ("Freeze", "Liquid turning to solid ice", "UI hang/freeze (`(Not Responding)`) — bad!", "Immutable golden reference binary (`frozen` `782D6800` SHA-256) — good!"),
        ("Page", "Sheet of paper in a book", "4 KB MMU memory page (`PAGE_READWRITE`, 4,096 bytes)", "4,096-token context page (`p_0000001.txt` ~27 KB on disk!)"),
        ("Kernel", "Corn kernel / center of a nut", "OS kernel (`ntoskrnl.exe` privileged Ring 0 core)", "GPU compute kernel (parallel math shader) or 3×3 image convolution matrix"),
        ("Driver", "Person driving a car/truck", "Test driver `main()` (`drv.c`) or compiler driver (`cl.exe`)", "Kernel hardware `.sys` device driver (GPU driver)"),
        ("Shell", "Hard outer covering of egg/crab/nut", "Command shell (`cmd.exe`, `pwsh.exe`, bash)", "Shellcode — raw position-independent injected machine code payload"),
        ("Pass", "Pass a test (succeed)", "One compiler/MASM pass over source/IR (`two-pass assembler`)", "Neural network forward pass (`FG074` 24-layer forward pass)"),
        ("Expert", "Smart human specialist", "MoE expert sub-neural-network (matrix multiply)", "Registered compute provider struct (`RamfExpert` / `HX_EXPERT` with capability mask)"),
        ("Handle", "Grip on a cup or hammer", "Opaque OS token `HANDLE` (`CreateFileW`, `CreateMutexW`)", "`HWND` window handle vs `HMODULE` module base handle — handle ≠ pointer to object!"),
        ("Index", "Book topic index at back of book", "Integer array position `arr[i]` or DB index", "Git staging index (`.git/index`); inverted search index (`CompactPosting`); vocab integer ID"),
        ("Release", "Let go / free a prisoner or bird", "Release build (`-C Release`) vs Debug build; `RELEASE=HELD` flag", "`ReleaseMutex` — unlocking a mutex you must own (not freeing memory!)"),
        ("Scope", "Range/extent of a project or meeting topic", "Lexical variable visibility (`{ ... }`) — where a name is known", "Sandbox/audit boundary (`in scope` vs `out of scope`) or debug watch scope"),
        ("Lifetime", "How long a person or object lives", "Duration that a variable's memory storage stays valid (stack frame life)", "Contrast with **Scope**: pointer may outlive scope (`&local` returned!) and dangle"),
        ("Fault", "Personal blame (\"it was my fault\")", "CPU exception interrupt — page fault (`#PF`) handled by OS normally!", "Fault injection (`deep2_lostseq_failure_injection`) or unhandled AV crash"),
        ("Branch", "Limb growing off a tree trunk", "Git branch pointer (`codex/genesis-native-push`)", "CPU conditional/unconditional jump (`je`, `jmp` — branch prediction in CPU)"),
        ("Static", "Not moving / stationary", "Function-local static persistence, file-scope linkage, class-shared member", "Static electricity / radio static (different); `static_assert` = compile-time check"),
        ("Friend", "A close buddy you hang out with", "C++ `friend` keyword granting private member access to a class/function", "Purely compiler access control — no social relationship!"),
        ("Union", "Labor union or European Union", "C `union` — struct fields overlapping at the SAME memory address", "Python `set_a | set_b` is set union, but int `a | b` is bitwise OR"),
        ("Key", "Metal key opening a lock", "Dictionary key (`map[key]`) or database primary key", "Encryption/API secret key (never commit to Git!) or keyboard key (`VK_RETURN`)"),
        ("Table", "Furniture with legs and a flat top", "Hash table / SQL database table", "Jump table (`switch` compiled to address array) or CPU page table (MMU)"),
        ("Weight", "How heavy an object is (kg/lbs)", "Graph edge cost (GTI shortest route weights!) or `weights` list", "Neural network model weight matrix (`WEIGHTS_MODIFIED=0` = unedited AI weights)"),
        ("Teacher", "School teacher educating children", "Teacher model in knowledge distillation (`TEACHER_REQUIRED_AT_RUNTIME 0`)", "External teacher LLM — Genesis goal is no runtime teacher dependency"),
        ("Oracle", "Ancient Greek priest/fortune-teller", "Test oracle = trusted reference calculator for expected answers", "`score_lib.py` Python `exec` oracle or NumPy parity oracle"),
        ("Fixture", "Bathroom sink/toilet installed in a house", "Test fixture = known input files/state (`source_debuggee.cpp`) for tests", "Tiny synthetic `.gguf` fixtures (KB-size) vs real model GGUF (hundreds of MB)"),
        ("Harness", "Straps on a horse or climbing safety harness", "Test harness script (`run_genesis.py`, `ctest`) running code and grading", "Harness ≠ model: changing harness fallback rules changes measured scores"),
        ("Sink", "Kitchen sink with water drain", "Data consumer (log sink, event sink)", "Security sink = dangerous API (`strcpy`, `system`) fed by tainted source"),
        ("Source", "Spring where a river starts", "Source code (`*.c`, `*.asm`) or source operand (`memcpy(dst, src, n)`)", "Security taint source = untrusted user input entry point"),
        ("Pool", "Swimming pool of water", "Memory pool / thread pool (pool of pre-created workers)", "Resource pool allocated up-front for reuse"),
        ("Heap", "Messy pile of laundry", "Dynamic memory heap (`VirtualAlloc`, `malloc`) vs stack", "Binary heap priority queue (max-heap root = max element) — math structure!"),
        ("Stack", "Neat pile of plates", "CPU call stack (`RSP`, stack frames, return addresses)", "LIFO data structure (`push`/`pop`) — stack frames vs stack data structure"),
        ("Tree", "Tall plant with trunk and branches", "Hierarchical nodes (`1 parent`, children leaves); AST parse tree", "Git tree object (directory snapshot listing); decision/tree search"),
        ("Graph", "Line chart / bar chart of numbers", "Vertices + edges network (nodes and links — not a chart!)", "DAG (Directed Acyclic Graph) for dependencies; CFG (Control Flow Graph) in RE"),
        ("Bridge", "Structure spanning a river for crossing", "Adapter/glue module connecting two interfaces (`Win32IDE_*Bridge.cpp`)", "Bridge pattern (design pattern) or network bridge (Layer 2)"),
        ("Port", "Harbor where ships dock", "TCP/UDP port (`127.0.0.1:11434` Ollama port) or porting to new OS", "x86 I/O port (`in`/`out` instructions) in kernel hardware drivers"),
        ("Cache", "Hidden treasure stash", "CPU cache / L1 L2 L3 / page cache in RAM", "LLM KV cache (`KV_CACHE_ALLOCATED_BYTES`) or CMake `CMakeCache.txt`"),
        ("Lock", "Metal door lock with a key", "Mutex / critical section / spinlock preventing concurrent access", "File sharing lock (`ERROR_SHARING_VIOLATION`) on running `.exe` files"),
        ("Model", "Toy model airplane or fashion model", "Data model / threat model (structure or security threat assumptions)", "AI model file (`.gguf` weights + metadata, e.g. TinyLlama 668 MB)"),
        ("Oracle / Receipt", "Greek oracle; grocery store receipt slip", "Test oracle = trusted checker; Receipt = signed/measured run JSON summary", "Hash-bound receipts prove which exact binary SHA-256 produced results"),
        ("Cold start", "Starting an engine in winter without warming it", "Cold start of process (FG141): fresh launch restoring from disk store", "Hot path vs cold path; cold cache (empty caches) vs warm cache"),
        ("Artifact", "Ancient pottery or spearhead found at dig site", "Build artifact (`.exe`, `.dll`, `.spv`, `.pdb` built outputs)", "Evidence artifact or file hash inventory"),
        ("Candidate", "Person running for President / Mayor", "Candidate binary being evaluated (`--candidate`), candidate plan/fix", "Code synthesis candidates verified independently before acceptance"),
        ("Baseline", "Tennis court back line / base line", "Reference baseline score/binary (`BE688C45` = 550 GTI baseline)", "Baseline comparison for regression testing (new score vs baseline)"),
        ("Hotpatch", "Patch sewn onto a hot shirt? (No!)", "Live memory patch (`VirtualProtect` + byte write) to a running process", "Binary tensor hotpatch vs code detour hotpatch vs parameter server hotpatch"),
        ("Hook", "Metal hook to hang coats on", "Callback hook / API interception to intercept function calls", "Inline hook / IAT hook / VEH hook (Vectored Exception Handler hook)"),
        ("Thunk", "Sound of a dull thud (`thunk!`)", "Tiny trampoline/jump stub forwarding a function call (import thunk)", "IAT import thunk — table of function pointers resolved by Windows loader"),
        ("Trampoline", "Bouncy gymnastic mat", "Stub executing displaced instructions and jumping back (hook trampoline)", "Exception trampoline (kernel/user transition stub in OS kernel)"),
        ("Magic", "Wizards casting spells", "Unexplained constant (`magic number`) OR format magic bytes (`GGUF`, `MZ`, `PE\\0\\0`)", "Magic bytes identify binary file format regardless of `.txt` extension"),
        ("Packing", "Packing a suitcase for vacation", "`#pragma pack(4)` = struct field alignment/padding packing (no compression!)", "Executable packing (UPX encryption/compression of PE sections unpacked at runtime)"),
        ("Link", "Chain link or clickable web link", "Linker linking `.obj` + `.lib` into `.exe` (`link.exe`)", "Linked list `next` link pointer vs OS symbolic link (symlink/junction)"),
        ("Resolution", "New Year's resolution (personal promise!)", "Screen resolution (`1920x1080` pixels) or timer resolution", "Symbol resolution (`LNK2019`) or DNS domain name resolution to IP"),
        ("Binding", "Book spine binding / ski bindings", "Variable-to-value binding or keyboard key binding (`Ctrl+S`)", "Dynamic binding (late virtual dispatch) or GPU descriptor set binding"),
        ("Contract", "Legal paper signed with lawyers", "Function contract: preconditions, postconditions, invariants", "API contract / ABI contract or Windows `api-ms-win-*` API set contracts"),
        ("Idiom", "Saying like \"raining cats and dogs\"", "Idiomatic code = natural conventional coding style in a language", "C++ idiom (`RAII`, `xor eax,eax` zero idiom)"),
        ("Idempotent", "Sounds like a Harry Potter spell!", "Running op N times has same effect as once (`git checkout b`, `set x=5`)", "Contrast with **deterministic**: appending to a file is deterministic but not idempotent!"),
        ("Literal", "Opposite of figurative (\"he meant it literally\")", "Literal constant written in code (`42`, `0xFF`, `\"text\"`) — not computed expression", "Literal byte interpretation in parsers (escape sequences `\\n`, `\\0`)"),
        ("Empty vs Null", "Both mean \"nothing is here!\"", "`NULL` = address 0 (deref crashes AV); `\"\"` = valid address with length 0!", "Blank `\" \"` = spaces (`strlen>0`); Zero `0` = real number (e.g., `5-5=0` right answer)"),
        ("Zero-CRT", "Zero-calorie soda?", "Executable linked `/NODEFAULTLIB` without C Runtime (`printf`/`malloc` unavailable)", "Only imports `KERNEL32.dll` — `dumpbin /imports` proves zero `MSVCRT`/`ucrt` imports"),
        ("CRT", "Old bulky glass TV monitor (Cathode Ray Tube)", "C Runtime library (`libcmt`, `ucrt`, `msvcrt`)", "`CRT` section vs `crt` initialization startup (`WinMainCRTStartup` vs zero-CRT entry)"),
        ("PE", "Physical Education (gym class at school)", "PE (Portable Executable) — Windows `.exe`/`.dll` binary format", "PE header `MZ` → `PE\\0\\0`, sections `.text` `.rdata`, RVAs vs file offsets"),
        ("Header", "Header of an email or HTML `<h1>` title", "C/C++ `.h` header file (`#include \"gv3.h\"`) declaring types/prototypes", "PE file header / GGUF header bytes (`magic`, version, counts at start of binary)"),
        ("Body", "Human body (flesh and bones)", "Function body `{ ... }` containing statements of a function", "HTTP request/response body vs headers; PE section body"),
        ("Symbol", "Peace symbol or $ dollar symbol", "Symbol = named function/variable address resolved by linker", "Debug symbols (`.pdb`) mapping hex addresses to source lines and variable names"),
        ("Mangling", "Shredding paper or crushing a can", "C++ name mangling (`?foo@@YAX...` encoding parameter types for overloads)", "`extern \"C\"` disables mangling so C `.obj` and C++ `.obj` link together (`LNK2019` hint)"),
        ("Thunk / IAT", "Dull thud sound", "Import Address Table (IAT) — array of DLL function pointers in memory", "IAT hook = patching pointer in IAT so indirect calls redirect to hook function"),
        ("Import / Export", "Import cars from Japan, export lumber abroad", "C `__declspec(dllimport)`/`dllexport` — importing/exporting module functions", "PE Import Table / Export Table parsed by `dumpbin /imports` and `/exports`"),
        ("API Set", "Set of related APIs", "Windows `api-ms-win-*.dll` virtual contract DLLs resolved to `kernelbase.dll`", "Seeing `api-ms-win-crt-*` imports proves CRT is linked (`genesis` forbids them)"),
        ("Overlay", "Putting a plastic overlay sheet on a diagram", "Overlay layer (`overlay_begin`/`overlay_drain` in Mind — temporary hypothesis state)", "Hypothetical overlay vs committed knowledge (`hyp_lead` in `tell_nl`)"),
        ("Overlay (UI)", "UI pop-up overlay", "Annotation overlay (`Win32IDE_AnnotationOverlay.cpp` / `AnnotationOverlay.cpp`)", "Transparent topmost window layer drawn on top of editor"),
        ("Lease / Leases (memory)", "Renting an apartment lease", "Resource lease (GPU tensor slot/buffer lease claimed during inference)", "Lease release on cancel (`FG080` checks leases freed at 1/2/4/8 threads)"),
        ("Fence (GPU)", "Wooden fence around a house yard", "`VkFence` (`VK_SUCCESS`) synchronizing CPU waiting for GPU command completion", "Pipeline memory barrier vs fence — fence is completion signal, barrier is visibility order"),
        ("Semaphore", "Semaphore flag signals (two flags)", "`VkSemaphore` synchronizing GPU-to-GPU queues (not CPU!)", "OS counting semaphore (`CreateSemaphoreW`) limiting concurrent resource access"),
        ("Dispatch", "Police dispatch radio sending cars out", "Command dispatch (`CommandRouter`, intent dispatch routing NL to handlers)", "`vkCmdDispatch` GPU compute workgroups launch or Win32 `DispatchMessage`"),
        ("Dispatch (intent)", "Intent routing", "`Gv3_CliAskW` / `ask_nl` unified intent dispatch", "Prevents `looks_math` from grabbing Python `def fn_1701_0` synthesis requests"),
        ("Oracle / Grounding", "Grounding an electrical wire to earth", "Grounded answer = backed by retrieved facts/context (`context_grounded`)", "Ungrounded hallucination vs grounded native answer; safety grounding"),
        ("Sandbox", "Children's sandbox box of sand", "Restricted execution environment limiting what tools/process can touch", "Tool authority (`FG117`) allow/deny list (`delete_system32` denied)"),
        ("Policy", "Insurance policy or government policy", "Code rules enforcing allowed behaviors (`LocalOnlyPolicy.h`, `AgentToolAuthority`)", "Offline policy gate (`OfflineMode`, `IsOffline`) blocking cloud calls"),
        ("Attestation", "Signing a sworn statement before a notary", "Cryptographic proof/attestation of binary integrity or provenance", "`Win32IDE_Attestation.cpp` / capability attestation tokens"),
        ("Beacon", "Lighthouse beacon light guiding ships", "Beaconism five-primitive semantic fact engine (`gv3_sem_facts`) or status beacon", "Beacon test harness (`BeaconDebugger`) — project internal module name"),
        ("Genesis / GenesisAI", "Book of Genesis (Bible) / word for origin or birth", "Genesis = the native MASM/C reasoning engine in `src/asm/genesis/`", "GenesisAI = GitHub repository `ItsMehRAWRXD/GenesisAI` (`genesis` Git remote)"),
        ("REAP", "Harvesting wheat with a sickle (\"reap what you sow\")", "RawrXD bounded failure-recovery loop (detect → classify → bounded repair → verify/rollback)", "REAP gates FG131–138, FG178–179 vs REAP model weight pruner (`src/reap/CompactPosting`) — project name reused in two subsystems"),
        ("CompactPosting", "Small compact post office? (No!)", "`CompactPostingIndex` C++ inverted search index (token → sorted RecordIDs, `src/reap/CompactPosting.cpp`) — NOT mapped to FG064!", "FG064 in authoritative `.md` is Model stream / memory-mapped load (`streaming_loader.cpp`) — mapping CompactPosting to FG064 is a classic mapping collision!"),
        ("Compact (compaction)", "Compact car (small car) or makeup compact", "Context compaction (summarizing dialogue history into shorter text)", "`Genesis_CompactCsr` graph CSR compaction (compressing graph adjacency arrays) vs lossless page eviction"),
        ("CSR (Graph)", "Corporate Social Responsibility", "Compressed Sparse Row matrix adjacency layout (`Genesis_CompactCsr`)", "Certificate Signing Request in crypto (CSR `.csr` file) — completely different!"),
        ("Token survival", "Surviving a zombie apocalypse", "Audit chain term: ensuring generated token text survives formatting/correction intact (`TOKEN_SURVIVED`)", "`SOURCE_WIRED != RUNTIME_REACHED != TOKEN_SURVIVED` means reaching code is not enough — output must actually emerge intact"),
        ("Teacher-free", "Classroom with no teacher present", "`TEACHER_REQUIRED_AT_RUNTIME=0` — engine answers without calling an external LLM teacher model", "Teacher-free accuracy metric (`TEACHER_FREE_ACCURACY`) vs 1111x self-acquisition"),
        ("1111x / 1111", "Four ones (`1111` binary = decimal 15!)", "Genesis internal mode/capability acquisition mode name (`mode 1111x`, `1111X_DEMONSTRATED`) — NOT binary hex value!", "In project logs `1111x` is a named feature/mode identifier, not a number"),
    ]

    L = [
        "# Master Term-Collision Dictionary (Side by Side)",
        "",
        "Every row below shows the same word (or abbreviation) and how its meaning changes depending on whether you are speaking casually, writing C/C++/CMake, or doing reverse engineering / OS internals.",
        "",
        "## Part 1 — Curated High-Collision Terms",
        "",
        "| Term | Casual meaning | Programming meaning | RE / OS / GPU / AI specific meaning |",
        "|---|---|---|---|",
    ]
    for a, b, c, d in curated:
        L.append(f"| **{a}** | {b} | {c} | {d} |")

    L += [
        "",
        "---",
        "",
        "## Part 2 — All Structured Wiki Entries With Multiple Meaning Buckets (Auto-generated)",
        "",
        "These entries were automatically extracted from the structured `###` cards across pages `01`–`13` of this wiki (`docs/wiki/glossary.json`). Every entry below explicitly documents **both** a casual definition and at least one technical bucket:",
        "",
    ]
    multi_items = [
        e for e in all_entries if e["casual"] and (e["programming"] or e["re"])
    ]
    multi_items.sort(key=lambda e: e["term"].lower())
    for e in multi_items:
        L.append(f"### {e['term']}")
        if e.get("aliases"):
            L.append(f"- **Aliases**: {e['aliases']}")
        L.append(f"- **Casual**: {e['casual']}")
        if e["programming"]:
            L.append(f"- **Programming**: {e['programming']}")
        if e["re"]:
            L.append(f"- **RE / Low-level**: {e['re']}")
        if e["example"]:
            L.append(f"- **Example**: {e['example']}")
        L.append(f"- **Source page**: [{e['page']}]({e['page']})")
        L.append("")

    (ROOT / "Term-Collisions.md").write_text("\n".join(L), encoding="utf-8")

    # Build A-Z Index of all `###` headings across all markdown pages (rich context headings included)
    all_headings: list[tuple[str, str, str]] = []
    for p in pages:
        t = p.read_text(encoding="utf-8")
        for line in t.splitlines():
            m = HEAD3_RE.match(line)
            if m:
                h = m.group(1).strip()
                slug = h.lower()
                slug = re.sub(r"[^\w\s-]", "", slug)
                slug = re.sub(r"\s+", "-", slug).strip("-")
                all_headings.append((h, p.name, slug))

    # Also index `##` headings on non-entry pages if user wants full navigation
    all_headings.sort(key=lambda x: re.sub(r"^[`\s]+", "", x[0].lower()))
    az = ["# A–Z Master Wiki Index", "", "Alphabetical index of every section and term heading across this wiki.", ""]
    cur_letter = ""
    for h, page, slug in all_headings:
        ch = h.lstrip("`")[0].upper()
        if ch not in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
            ch = "#"
        if ch != cur_letter:
            cur_letter = ch
            az.append(f"\n## {cur_letter}\n")
        az.append(f"- [{h}]({page}#{slug}) — in [{page}]({page})")
    (ROOT / "A-Z-Index.md").write_text("\n".join(az) + "\n", encoding="utf-8")

    print(f"WIKI_INDEX_BUILT: pages={len(pages)} structured_cards={len(all_entries)} unique_lookup_keys={len(by_alias_serialized)} collisions={len(multi_items)} headings={len(all_headings)}")


if __name__ == "__main__":
    main()
