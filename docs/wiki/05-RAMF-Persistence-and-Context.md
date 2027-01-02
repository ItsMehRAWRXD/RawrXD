# 05 — RAMF, Persistence & Context (Persistent Memory Systems)

This page explains **RAMF** (the persistent store format(s) in this repo), transactions, hash chains, audits, experts, rollbacks, and the native **2M-token context** engine.

> **CRITICAL WARNING — Two Different RAMF Formats Exist in This Repo!**
> Mixing them on the same file path **corrupts your data** because they write different magic numbers and section layouts:
> 1. **6-section session knowledge RAMF** (`Genesis_Save` / `Genesis_Load` in `src/asm/genesis/genesis_persist.asm`):
>    Used by `genesis --save state.ramf` and `genesis --load state.ramf` to save/load the learned knowledge graph and facts. Sidecars like `state.ramf.know` and `state.ramf.qty` sit alongside it.
> 2. **Versioned audited key-value store RAMF** (`RAMF_Open`, `RAMF_Begin`, `RAMF_Commit` in `src/asm/genesis/v3/gv3_ramf.c`):
>    Magic `0x31544C4156464D52`, versioned snapshots, named-mutex locking, hash-chained audit trail, expert registry, rollback, `.bak` backup and recovery. Used by Mind's session context store (`ctx\session_ctx.ramf` and `<stem>.ctxdir\ctx\session_ctx.ramf`) and `gv3_ramf` tests.
>
> **Never** call `Genesis_Load` on a `RAMF_Open` store or `RAMF_Open` on a `Genesis_Save` file — they are unrelated file layouts sharing one brand name.

---

## Plain-Language Analogy for Versioned RAMF

Think of versioned RAMF as an **accountant's ledger book with numbered pages** plus a **safe (atomic publish)**:

- **`RAMF_Open(path, maxVersions, maxBytes, &err)`**: Open the ledger book (and lock the office door with a `Global\` named mutex so nobody else edits while you work). `maxVersions` = how many historical versions of pages we keep in the book; `maxBytes` = maximum total bytes of version bodies allowed inside the book.
- **`RAMF_Begin(s)`**: Pull out a fresh **draft sheet** (transaction workspace) copying the current latest version's items onto it. Keep the office door locked until commit or abort.
- **`RAMF_Write(s, key, data, len)`**: Write or replace an entry **on your draft sheet only**. Nobody outside sees it yet. (`RAMF_Delete` erases an entry from the draft.)
- **`RAMF_Commit(s, &version)`**: Stamp the draft sheet with the **next version number** (e.g. Version 2, parent Version 1), write **audit entries** describing who wrote what and when, compute SHA-256 hashes over everything, and **atomically swap** the ledger file on disk using a temp file + `MoveFileExW`.
- **`RAMF_Abort(s)`**: **Throw the draft sheet in the trash** and unlock the door. The ledger on disk and the latest committed version are **exactly as they were before `RAMF_Begin`**.
- **`RAMF_Read(s, version, key, out, cap, &len)`**: Read key `key` from version `version` (`version = 0` means **current head** / newest committed version). Outside a transaction, it loads and validates the whole file image under the mutex so every read is a **consistent snapshot** (no torn reads!).
- **`RAMF_Rollback(s, old_version, &new_version)`**: Copy the contents of an **old version** forward as a **brand-new version** at the head of the ledger. History is **append-only** — rolling back to v1 does **not** erase v2; it creates v3 whose contents equal v1! That is the exact same philosophy as `git revert` (safe) versus rewriting history.

---

## Structured entries

### RAMF (Name)
- **Aliases**: RAMF store, versioned RAMF, RAMF ledger
- **Casual**: "Ram" is computer memory (RAM = Random Access Memory) and a ram is a male sheep. RAMF isn't a standard industry acronym — it's RawrXD's own name for its persistent memory/file store (persistent state + memory-mapped/state backing).
- **Programming**: Persistent on-disk state container (in two distinct flavors in this codebase: session graph `Genesis_Save/Load` RAMF and transactional versioned `RAMF_*` store).
- **Example**: `state.ramf` saved by `genesis --save` is format #1; `session_ctx.ramf` opened by `RAMF_Open` is format #2.

### Transaction (Begin / Commit / Abort)
- **Aliases**: transaction, tx, transactional write, ACID
- **Casual**: A business deal or exchange ("a transaction at the bank" — deposit or withdrawal).
- **Programming**: A group of operations treated as **one indivisible unit of work**. Either **all** its changes take effect together (`commit`) or **none** do (`abort` / `rollback`). **Atomicity** is the property that you never see half a transaction applied.
- **Example**: Moving money from Alice to Bob = subtract $100 from Alice + add $100 to Bob. If the computer crashed between those two writes without transactions, money would vanish! In a RAMF transaction, `RAMF_Write` stages both on a private draft and `RAMF_Commit` publishes both together — or `RAMF_Abort` discards both (`FG151 — RAMF transactional write`).

### ACID (Atomicity, Consistency, Isolation, Durability)
- **Aliases**: ACID properties
- **Casual**: Acid is a corrosive chemical you put in a battery, not a database design!
- **Programming**: Four classic guarantees of database transactions:
  - **A — Atomicity**: all-or-nothing (abort = zero changes).
  - **C — Consistency**: database moves from one valid state to another valid state (invariants/checksums hold).
  - **I — Isolation**: concurrent readers/writers do not see each other's half-finished work (RAMF serializes transactions with a mutex and gives readers version snapshots).
  - **D — Durability**: once `Commit` returns success, data survives process exit and power loss because it was flushed (`FlushFileBuffers` / `MOVEFILE_WRITE_THROUGH`) to disk.
- **Example**: `FG151` acceptance criteria *"commit → durable; abort → previous state intact"* directly test Atomicity and Durability.

### Snapshot vs Version vs Head
- **Aliases**: snapshot, version, head, head version, base version
- **Casual**: Snapshot = a photograph taken with a camera; Head = the top of your body.
- **Programming**: A **snapshot** is a complete, self-consistent view of all stored key-value items at one point in time. A **version** is a numbered snapshot (`id = 1, 2, 3...` in RAMF). **Head** is the newest committed version number in the store right now.
- **Example**: In `gv3_ramf.c`, each version stores its **own complete body** of key-value pairs (not just a diff of what changed!). That makes reading any retained version fast and simple, at the cost of using more bytes — which is why bounded eviction (`maxBytes`/`maxVersions`) drops whole old versions.

### Version (Three Meanings)
- **Aliases**: version number, `nVersions`, semantic version, `--version`
- **Casual**: "Version 2" = second version of a book or car model ("the 2027 model").
- **Programming**: (a) **Software version**: human-facing product version string (`1.0.13` or `v3.0` — see FG005); (b) **Store version**: integer counter of committed snapshots in RAMF (`RAMF_Head`); (c) **File format version**: field in a file header (`format = 1` in RAMF `Hdr`, `version = 2` in `.cxi` context index header) telling the parser *how to interpret the bytes of this file*!
- **Example**: If you open a `.cxi` context file written with `version = 2` in an old program that only understands `version = 1`, the old program refuses with "unsupported version" (not corrupted data — just a newer format!).

### Audit Trail vs Audit (Financial Audit)
- **Aliases**: audit, audit trail, audit log, Audit struct
- **Casual**: A tax audit — accountants checking your taxes to see if you cheated.
- **Programming**: Append-only chronological record of **who did what, when, from where, and with what result** (provenance). Never overwriting or hiding old entries (append-only, hash-chained).
- **Example**: `gv3_ramf.c` `Audit` struct (264 bytes) stores:
  - `seq` (monotonic sequence number — must increment by 1 with no gaps among retained records)
  - `time` (Windows `FILETIME` — 100-nanosecond ticks since Jan 1, 1601 UTC!)
  - `version` (store version where this entry was committed)
  - `pid` (**Process ID** of the process that performed the operation!)
  - `actor` (string — e.g. `USERNAME` or `"audit_agent"`, **who** did it)
  - `prov` (string — **provenance** / where the data came from, e.g. `"fg160_test"`)
  - `key` (which item was written/deleted)
  - `digest[32]` (SHA-256 of the **data payload** written — proves what bytes were written without storing megabytes of data inside the audit row)
  - `chain[32]` (SHA-256 linking previous audit row to this one — tamper-evidence!)

### Hash Chain vs Linked List vs Blockchain
- **Aliases**: hash chain, chained digest, audit hash chain, chain anchor
- **Casual**: A chain made of metal links, or a blockchain like Bitcoin.
- **Programming**: A hash chain is a sequence of records where each record's `chain` value is `SHA256(previous_chain || current_record_fields)`.
  - If someone secretly alters **any byte** in an earlier audit record (say changes `actor` from `"alice"` to `"eve"` or changes a timestamp), then recomputing SHA-256 produces a **different `chain` digest**, which **breaks the `chain` of every following record**!
  - Because every link depends on all previous links, you cannot edit history in place without rewriting **all subsequent hashes** (and breaking the overall file SHA-256 too).
- **Chain anchor**: When the log gets full (`MAX_AUDIT = 4096`) and oldest audit rows are trimmed to make room, the `chain` digest of the last dropped row is saved in the file header as `anchor[32]` so the hash chain continues unbroken from that anchor point! Our `verify_fg160_chain.py` independently verifies `SHA256(chain_prev || rec[:232]) == chain_cur` on the raw file bytes.

### SHA-256, Digest & Checksum (CRC vs Cryptographic Hash)
- **Aliases**: SHA-256, hash, digest, checksum, CRC32
- **Casual**: Digest = digesting food in your stomach! Hash = hash browns (chopped fried potatoes)!
- **Programming**: A **hash function** maps arbitrary-size data to a fixed-size fingerprint (SHA-256 → **32 bytes = 64 hex characters**). Two properties matter:
  1. **Collision resistance**: practically impossible to find two different inputs producing the same hash.
  2. **Determinism**: identical input bytes always produce the identical 64-char hex digest — that's how we fingerprint `genesis.exe` binaries (`B014C043...`, `BE688C45...`) to prove receipts belong to the exact binary measured.
- **Checksum (CRC32)** vs **SHA-256**: CRC32 is a fast 4-byte check that detects accidental transmission/disk errors (random bit flips), **but** an attacker or bug can easily change data and fix the CRC32 so it still matches. SHA-256 is used when tamper-resistance and identity matter (`gv_sha`, `chain`, `sum` in RAMF and binary hashes).
- **Example**: `filesum` in RAMF is `SHA-256` of the entire file bytes **with the 32-byte `sum` field itself zeroed out**. Why zero it out before hashing? Because including `sum` inside the data being hashed would create a chicken-and-egg paradox (you would have to already know `sum` to compute `sum`!). Any tool verifying the file must also zero bytes 88–119 of the header before hashing.

### Provenance
- **Aliases**: provenance, prov field, data lineage
- **Casual**: Provenance is an art-museum word: the documented history of who owned a painting over the centuries, proving it's genuine and not stolen or fake!
- **Programming**: Metadata recording **where data came from** and **how it was produced** (source file path, model hash, generator commit, timestamp).
- **Example**: `RAMF_SetActor(s, "audit_agent", "fg160_test")` sets `actor` (who wrote it) and `provenance` (`fg160_test` = why/where it was written). Model provenance (`FG070`) records source path, hash, timestamp, and commit every time a model is loaded.

### Capacity, `maxBytes`, `maxVersions` vs Eviction (LRU / FIFO)
- **Aliases**: capacity bound, size bound, maxBytes, maxVersions, eviction, LRU, FIFO
- **Casual**: Capacity = how much water a bucket holds. Eviction = kicking a tenant out of an apartment! FIFO = "First In, First Out".
- **Programming**: Bounded retention policy so a store never grows without limit. When exceeding limits, older items are **evicted** (removed from active retention):
  - **FIFO (First-In-First-Out)**: drop oldest-added items first (RAMF drops oldest versions by version ID when `nVersions > maxVersions` or cumulative version body bytes exceed `maxBytes`).
  - **LRU (Least Recently Used)**: drop items that have gone longest **without being accessed** (used by `page_evict_lru` in `gv3_context.c`, tracking `last_used` tick!).
- **Eviction semantics in RAMF**: eviction drops **whole old versions** from the retained window. The current (newest) version still holds all its committed key-value pairs intact. If a *single* version's body exceeds `maxBytes`, `RAMF_Commit` rejects it with `GV3_CAPACITY` (`7`) so one oversized write cannot blow the size budget — protecting prior committed state!
- **Example**: `FG157 — RAMF size bound / eviction` acceptance: *"fill beyond cap → oldest evicted; no OOM"* and *"size log"* showing file size stays bounded.

### Expert Registry, Capability Mask & Bitmask
- **Aliases**: expert registry, `RamfExpert`, `HX_EXPERT`, capability mask, bitmask
- **Casual**: Capability = ability to do something ("she has the capability to sing").
- **Programming**: **Bitwise operations** treat each bit of an integer independently as a `0` or `1` flag:
  - `|` (OR) sets bits: `caps = A | B` gives both capabilities.
  - `&` (AND) tests bits: `(e.caps & query_caps) == query_caps` checks whether `e` has **all** requested capability bits set (exact logic used by `RAMF_ExpertLookup`!).
  - `^` (XOR) flips bits where operands differ.
  - `~` (NOT) flips every bit.
  - `<<` and `>>` shift bits left or right (multiply or integer-divide by powers of 2).
- **Example**: If expert 1 has `caps = 0x05` (`0000 0101` binary = capabilities 0 and 2) and expert 2 has `caps = 0x0C` (`0000 1100` = capabilities 2 and 3):
  - Query `0x01` (`0001`) matches expert 1 only.
  - Query `0x04` (`0100`) matches **both** (`0x05 & 0x04 == 0x04` and `0x0C & 0x04 == 0x04`).
  - Query `0x80` (`10000000`) matches **none** (`found = 0`) — this exact trio of tests passed in our FG154 harness run.

### Rollback vs Revert vs Restore
- **Aliases**: rollback, revert, restore, RAMF_Rollback
- **Casual**: Rolling back a blanket to smooth it out; reverting to old habits; restoring an old house to its original paint colors.
- **Programming**:
  - **Rollback** (`RAMF_Rollback`): return state to an earlier point/version. In RAMF it does so by **appending a new head version** whose content is copied from the old version (history stays intact).
  - **Revert** (Git): create a new commit that undoes a previous commit's changes (safe on shared branches).
  - **Restore**: put data back from a backup file (`.bak`) into place after damage — overwrites current corrupted file with the backup copy (`RAMF_Recover`).
- **Example**: In our RAMF test: write v1 `"version_one"`, write v2 `"version_two"`, call `RAMF_Rollback(s, 1, &newv)` → head becomes v3 with `"version_one"`, while reading version `2` still returns `"version_two"`! (All passed.)

### Backup (`.bak`) vs Recovery vs Corruption (`.corrupt`)
- **Aliases**: `.bak` file, `RAMF_Backup`, `RAMF_Recover`, corruption recovery
- **Casual**: Backup = help/support from teammates ("call for backup!"), or backing up a car in a driveway!
- **Programming**: **Backup** is a spare copy of valid state kept for emergencies. **Recovery** (`RAMF_Recover`) detects that the primary file is damaged (checksum/SHA-256 mismatch or unreadable) and copies a validated `.bak` back over the master file **atomically**, while preserving the damaged original as `<file>.corrupt` so engineers can later inspect *how* it got corrupted (forensics!).
- **Example**: Our FG159 test deliberately overwrote 64 bytes at offset 120 with `"CORRUPT_MARKER_..."`. `RAMF_Open` returned `GV3_CORRUPT` because `filesum` SHA-256 no longer matched; `RAMF_Recover` returned `0`, created `.corrupt` with the damaged file, restored data from `.bak`, and `RAMF_Open` + `RAMF_Read` returned `"keep_me_safe_123"` intact. That is real, verified corruption recovery (not just a design doc!).

### Context Page (Token Page) vs Memory Page vs Resident / Non-Resident
- **Aliases**: context page, page tokens (`context_page_tokens`), page resident, page eviction, page flush, disk-backed page
- **Casual**: Page = sheet of paper in a book; Resident = person living in a house.
- **Programming**: In Genesis's `gv3_context.c`:
  - A **context page** is a chunk of text of up to `context_page_tokens` tokens (default **4,096 tokens** — NOT 4,096 bytes!).
  - **RAM-resident** (`p->resident = 1`, `p->ram_text != NULL`): the page's text string is currently loaded into RAM.
  - **Non-resident / Evicted from RAM** (`p->resident = 0`): text was unloaded from RAM to save RAM, but its complete text remains **safely persisted on disk** at `ctx\pages\p_0000007.txt` (`page_flush` writes `.tmp` + `MoveFileExW`).
  - **Lossless eviction** (`GENESIS_CONTEXT_EVICTION_LOSSLESS=1`): evicting a page from RAM does **not** lose its knowledge or facts — facts extracted from it stay indexed, and its full text can be reloaded from disk via `page_load_text` on demand. The opposite, lossy eviction, would throw information away permanently.
- **Example**: At 2M tokens, our measured run had `CONTEXT_PAGES_TOTAL=507` and `CONTEXT_PAGES_RESIDENT` bounded by `active_context_tokens / context_page_tokens` (32,768 / 4,096 = 8 pages max RAM-resident at once — so ~500 pages live on disk, 8 hot pages in RAM).

### Active Context vs Total Context (`active_context_tokens` vs `context_tokens`)
- **Aliases**: active context, total context, context budget, retained budget
- **Casual**: Active = currently doing something; Total = entire sum.
- **Programming**: In `gv3_context_cfg`:
  - `context_tokens` (`GENESIS_CONTEXT_TOKENS=2000000`): the **total logical context window capacity** the engine supports ingesting/addressing (2 million tokens).
  - `active_context_tokens` (`GENESIS_ACTIVE_CONTEXT_TOKENS=32768`): the **working RAM window** size — how many tokens' worth of pages are kept hot in RAM simultaneously (32K tokens = 8 pages of 4K). Older pages live on disk in the paged store and are indexed for recall without needing to sit in RAM.
- **Analogy**: Think of a scholar's desk vs library shelves. `context_tokens` = total books in the library (2M tokens). `active_context_tokens` = space on the scholar's desk for books open right now (32K tokens). `eviction` = putting closed books back on the shelf; `recall` = fetching a book back from the shelf by its index.

### Turn vs Step vs Exchange vs Session
- **Aliases**: turn, exchange, step, session, session_max_turns
- **Casual**: Turn = turning left/right, or whose turn it is in Monopoly. Exchange = swapping money or words ("an exchange of pleasantries"). Step = one pace while walking. Session = a meeting or sitting.
- **Programming in Genesis Mind**:
  - **Session**: a named conversation identity (e.g. `"default"`, `"ide"`, `"longturn"`) with its own saved facts, history, and context folder (`session <name>` in Mind selects it). `M.session` holds the name; **switching sessions or renewing a resource window must not change session identity**.
  - **Exchange**: one user message + one assistant response (a single back-and-forth pair in a conversation). When someone says *"4096 continuous exchanges"*, they mean 4,096 question/response (or turn-by-turn) interactions — many tools count each command `tell` or `ask` as a **turn**, so 1 exchange of "user asks → assistant answers" is typically 1 turn. Be careful when two scripts count turns differently (`M.turns` counts Mind requests that aren't `status`/`renew`).
  - **Step / `M.steps` and `limit`**: resource-window budget steps in Mind (`limit` defaults to `session_max_turns` = 4,096). When `M.steps` reaches `M.limit`, `renew_session_window()` resets `M.steps = 0` and increments `M.renewals` — **without** erasing `M.session`, `M.turns`, or learned facts. That's why a `limit` of `64` in older code caused session windows to renew every 64 steps (`limit 4096` was the fix!).
  - **`M.turns` (64-bit `u64`) vs 32-bit counter**: a 32-bit unsigned counter overflows at 4,294,967,295 turns; `u64` never overflows in practice. Persisting `M.turns` with `gv_u64` instead of 32-bit ensures long multi-day sessions don't truncate turn counts on restart.

### Context Index (`.cxi`), Vocabulary Interning & Token-ID Array
- **Aliases**: binary context index, `.cxi` file, vocab interning, `v_intern`, token array (`c->ids`)
- **Casual**: Intern = a student working a temporary unpaid job (internship)! In computing, *interning* has nothing to do with hiring students!
- **Programming**:
  - **String interning**: assigning each **distinct word/phrase string** a single integer ID (`1, 2, 3...`) and storing the string once in a vocabulary table (`c->vocab`), with a hash table (`c->vh`) for instant lookup. From then on, comparing two words is comparing **two integers** (`subj == id`) instead of comparing character by character! `"the"` appearing 200,000 times is stored **once** as a string and 200,000 times as a tiny integer ID.
  - **Token-ID array (`c->ids`, `u32` per token)**: flat array of `c->tokens` integers in the exact order tokens appeared in the text (so token at position `t` lives at `c->ids[t]`). At 2M tokens this array is `2,000,000 × 4 bytes = 8 MB` (`CONTEXT_TOKEN_ARRAY_BYTES`).
  - **`.cxi` index file**: serialized binary index on disk saving vocab strings, page metadata (`first_tok`, `ntok`, `bytes`), extracted `CxFact` structs, and the token-ID array (in format `version = 2`). Loading `.cxi` avoids re-parsing 2,000,000 tokens of text from scratch on every process restart.
- **Fact extraction (`CxFact`)**: facts extracted from sentences have `subj` (subject ID), `rel` (relation/attribute phrase ID), `obj` (value/object ID), `actor`, `dest` (destination for placement events), `kind` (`CXF_ATTR` attribute, `CXF_PLACE` placement event, `CXF_CODE` attribute-for-entity code), `page` (1-based page number it came from), `tok_index` (token position), and `turn`.
- **Supersession**: When new information replaces old information about the same attribute (e.g. `"The maintenance passcode for Unit Alpha is 11111"` followed later by `"... is 99999"`), the newer value **supersedes** (overwrites/updates) the old attribute fact slot so asking for the passcode returns `99999`, not stale `11111`. Placement events (`CXF_PLACE`) stay append-only history so you can distinguish events over time.

### Incremental Indexing & Re-parsing Tail Pages
- **Aliases**: incremental indexing, `GENESIS_INCREMENTAL_INDEXING=1`, append vs reset
- **Casual**: Increment = small increase; Reset = starting from zero.
- **Programming**: **Incremental indexing** means processing **only new/changed text** instead of rebuilding the entire index from scratch on every append (`context-append`). In `gv3_context.c`:
  - `context-load` (`reset = 1`) clears existing pages/facts and parses fresh.
  - `context-append` (`reset = 0`) re-parses **only the last open page plus any newly created pages** (`start_pi = c->npages - 1`), because new text appended to an open page can complete a sentence or cross a page boundary.
  - **Critical implementation detail**: when appending to an existing tail page after a process restart, its `ram_text` pointer is NULL (non-resident) — you **must call `page_load_text`** before copying old `ram_text` into a larger buffer, otherwise you overwrite bytes past offset `p->bytes` without loading the old bytes from disk! (This was a real bug we found and fixed — forgetting it erased all facts stored on earlier pages!)

### Memory-Mapped I/O (mmap / `CreateFileMapping` / `MapViewOfFile`) vs File Read (`ReadFile`)
- **Aliases**: mmap, memory mapping, file mapping, MMF (memory-mapped file)
- **Casual**: Mapping = drawing a map of streets; MMF sounds like a sound you make eating chocolate ("mmf!").
- **Programming**: **Memory-mapped file (MMF)** lets a program treat a file on disk *as if it were an array of bytes in RAM* — you read `ptr[i]` in C instead of calling `ReadFile` into a buffer. The OS **demand-pages** data into RAM only for the parts you actually touch (and can evict clean pages from RAM back to disk under memory pressure).
- **Why it matters for FG064**: reading an 8 GB GGUF file with `ReadFile` into a single `malloc(8GB)` buffer uses **8 GB of RAM** and fails on a 4 GB machine. Mapping it with `mmap` lets the OS page only the active model layers in and out — keeping **RSS bounded** even for files bigger than physical RAM!
- **Example**: `src/rawrxd_state_mmf.cpp` and `rawrxd_state_mmf` references in FG008/FG152/FG153 refer to shared memory-mapped files — **not** `gv3_ramf.c` (which reads whole file images under a mutex and atomically replaces via `gv_replace`).

### Write-Ahead Log (WAL) / Journal
- **Aliases**: WAL, write-ahead logging, journal, journaling file system
- **Casual**: A journal is a personal diary; a log is a cut tree trunk.
- **Programming**: Before modifying the main database/state structure in place, you first **append a record of what you are about to do to a separate log file on disk and flush it** (`fsync`/`FlushFileBuffers`). If the process crashes halfway through the in-place update, on restart you **replay or redo** the log (or undo incomplete transactions using abort records) to recover a consistent state.
- **Example**: SQLite famously uses WAL mode. In RawrXD, `transaction_journal.cpp` and `genesis_session` (which saves a `.journal` of engine commands in `gv3_session` and replays them to verify before appending!) implement journaling: *"A session is a journal of the commands that changed engine state... only if every command succeeds, appends that script's changes."*
