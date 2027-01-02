# 09 — Git, Remotes & Version Control

Almost every Git term is an ordinary word borrowed from bookkeeping, gardening, or railroads.

---

## Mental Picture of How Git Stores Things (3 boxes)

Think of Git as **3 places** your file changes move through:

```
1. WORKING TREE (your normal files on F:\rawrxd\...)
        │  git add <file>    (stage them)
        ▼
2. INDEX / STAGING AREA (.git/index — the "shopping cart" of changes for next commit)
        │  git commit -m "..."   (take a snapshot of the staging cart!)
        ▼
3. REPOSITORY / HISTORY (.git/objects — permanent snapshots = commits, referenced by branches)
```

- **`git status`** shows what's in each box:
  - *Changes not staged for commit* = modified in Working Tree, not yet added to Staging (`M` in red).
  - *Changes to be committed* = staged in Index, ready to commit (green).
  - *Untracked files* = files sitting in the folder that Git has **never** been told to track (thousands of scratch logs and temp files often live here — never blindly `git add -A` in a messy repo!).
- **`git checkout` / `git switch`** switches which **branch** (snapshot pointer) your working tree reflects.

---

## The Most Confusing Numbers: Commit SHA vs Blob/File SHA-256

People constantly confuse these two hashes because both look like 40-character hex strings:

| Hash type | Length | Example from our workspace | What it identifies |
|---|---|---|---|
| **Git commit hash** (SHA-1 in classic Git) | **40 hex chars** (20 bytes) | `83b1d0a8e0a8beaf83ea0dd9e33058f425240549` | A **Git snapshot commit** in repository history (parent commit + tree + author + timestamp + message) |
| **Git blob hash** (SHA-1 of a file's content) | **40 hex chars** | `git hash-object file.txt` | The **exact byte contents** of a single file |
| **File SHA-256** | **64 hex chars** (32 bytes) | `B014C043733014E5AEB70797297469BA3F5636B428421001A83A1DCDE8BC28BA` | The **exact bytes of a compiled `.exe` file** (or `.md` definitions file) — nothing to do with Git! |
| **Short SHA / abbreviated hash** | First 7–10 chars (or first 8–16 uppercase chars of SHA-256) | `83b1d0a8` (commit prefix), `B014C043` (first 16 hex chars of file SHA-256) | Human shorthand. Notice `GENESIS-CTX-B014C043` uses `B014C043` from the **binary's SHA-256**, **not** a Git commit! |

**Example**: `FG_180_ACCEPTANCE_GATES.md` says `**Authoritative commit:** 6046a184...` (Git commit) while its own **file SHA-256** is `8a28b738c0f94d599e6ab819e0b0cbeed2d8642cfba55ac0a7b73c0e9dea967c` (64 hex chars). And `FG_180_LEDGER.json` `"commit": "5003fa33..."` is the Git commit checked out in `E:\rawrxd_phase3_clean` when the ledger was generated — **not** `HEAD` of `F:\rawrxd` (`83b1d0a8...`)!

---

## Structured entries

### Commit (Git) vs Revision vs HEAD
- **Aliases**: commit, revision, rev, `HEAD`, commit hash
- **Casual**: HEAD = the top of your body ("put on your thinking cap"); Revision = revising a school essay.
- **Programming**: A **commit** is an immutable snapshot in Git history identified by a SHA-1 hash. A **revision** is just another word for a specific commit/version of the repo. **`HEAD`** (all caps) is a special pointer meaning **"the commit you are currently checked out on"** (normally pointing at your current branch name like `codex/genesis-native-push`, which in turn points at the latest commit hash). `HEAD~1` means "parent of HEAD" (one commit back); `HEAD~3` is 3 commits back.
- **Example**: `git rev-parse HEAD` prints the full 40-char hash of the commit currently checked out.

### Branch (Git) vs Branch (Compiler / Code)
- **Aliases**: branch, branch name, feature branch, main/master
- **Casual**: Branch = a tree limb growing off a trunk.
- **Programming**: 
  - **Git branch**: a movable named pointer to a commit, letting you develop isolated lines of work (e.g. `codex/genesis-native-push`) without touching `main`.
  - **Compiler / assembly branch**: a **conditional or unconditional jump instruction** (`if`, `switch`, or `jmp`/`je` in assembly!). "Branch prediction" in CPUs = guessing whether an `if` jump will be taken so the CPU can speculatively execute ahead.
- **Example**: `FG164` cites `feature/sunshine-world-generator` — that's a **Git branch** (a different line of repo history), not on the current `codex/genesis-native-push` branch.

### Remote (`origin`, `genesis`) vs Remote Repository vs Remote URL
- **Aliases**: remote, `origin`, remote tracking branch, upstream
- **Casual**: Remote = TV remote control; Origin = where something began; Upstream = against the river current.
- **Programming**: A **remote** is a **local nickname** saved in `.git/config` pointing to a repository URL (on GitHub or elsewhere).
- **Critical example from this repo** — in `F:\rawrxd`, multiple nicknames point to different GitHub repos:
  - `origin` → `https://github.com/ItsMehRAWRXD/RawrXD.git`
  - `genesis` → `https://github.com/ItsMehRAWRXD/GenesisAI.git`
- **Important**: `genesis` here is the **name of a Git remote pointing to the GenesisAI repo**, NOT the Genesis engine binary! `git push genesis codex/genesis-native-push` pushes the branch to the `GenesisAI` GitHub repo, while `git push origin codex/genesis-native-push` pushes to `RawrXD`.
- **Remote-tracking branch** (`origin/main`, `genesis/main`): a local bookmark recording where that branch on the remote pointed the last time you ran `fetch` — updated by `git fetch`, not automatically by editing files locally. `git push genesis codex/genesis-native-push` pushes your branch to branch `codex/genesis-native-push` on `GenesisAI` — it does **not** overwrite `GenesisAI/main` unless explicitly asked (and we never force-push `main`!).

### Push, Pull, Fetch & Force-Push
- **Aliases**: git push, git pull, git fetch, git push --force
- **Casual**: Push = shove open a door; Pull = pull open a drawer; Fetch = play fetch with a dog ("go fetch the ball!").
- **Programming**:
  - **`git fetch`**: download new commits/branches from a remote into local remote-tracking bookmarks (`origin/*`) — **safe**, never changes your working files.
  - **`git pull`**: `git fetch` **plus** `git merge` (or rebase) of that remote branch into your current branch — updates local branch and working tree.
  - **`git push`**: upload your commits to a remote branch. Fast-forward pushes only add new commits on top of existing ones.
  - **`git push --force` / `--force-with-lease`**: overwrite remote branch history even if your local history diverged — **dangerous**, can erase other people's commits! We never force-push `GenesisAI/main`; pushing our branch to `genesis codex/genesis-native-push` is clean and non-destructive.

### Merge, Rebase, Cherry-Pick, Conflict & Fast-Forward
- **Aliases**: merge, merge conflict, rebase, cherry-pick, fast-forward (ff)
- **Casual**:
  - Merge = merging into highway traffic.
  - Rebase = (sounds like "re-basing" a baseball diamond or rebasing a recipe!).
  - Cherry-pick = picking the ripest cherries off a tree; Cherry-picking in daily life also means selecting only convenient evidence ("cherry-picking the results")!
  - Conflict = an argument or fight.
  - Fast-forward = pressing `>>` on a video player to skip ahead quickly.
- **Programming**:
  - **Merge**: combine two branches' histories into a merge commit (or update current branch with another branch).
  - **Merge conflict**: two branches edited the same lines of the same file differently — Git cannot guess which to keep, so it marks the file with conflict markers (`<<<<<<< HEAD`, `=======`, `>>>>>>> branch`) and pauses until you resolve it (`FG105 — Merge / conflict detection`!).
  - **Rebase**: replay your branch's commits onto a different base commit, creating **new** commit hashes (linear history — rewriting history, never rebase commits already pushed and shared without care).
  - **Cherry-pick**: take one specific commit from branch A and apply its changes as a new commit onto branch B without merging all of branch A. (Figurative warning: "cherry-picking evidence" in an audit means citing only passing results while ignoring failures — academically dishonest!)
  - **Fast-forward**: when the target branch's commits are a strict prefix of yours (nobody else added commits), Git simply moves the branch pointer forward — no merge commit needed. Non-fast-forward push rejection (`! [rejected] main -> main (non-fast-forward)`) means the remote has commits you don't have locally — pull/merge/rebase first, never force-push blindly.

### Stash vs Commit vs Worktree
- **Aliases**: `git stash`, `stash pop`, working tree
- **Casual**: Stash = hiding your snacks in a secret drawer ("stashing snacks"); Pop = popping a balloon!
- **Programming**: `git stash` temporarily shelves uncommitted working-tree changes into a special hidden stack entry and restores your working tree to clean HEAD state. `git stash pop` brings the most recent stashed changes back into your working tree (`FG106 — Stash`). Useful when you need a clean build checkout without committing half-finished work.
- **Worktree** (`git worktree add <dir> <branch>`): checking out a second working folder attached to the same `.git` repository on a different branch simultaneously — great for building a clean verification tree without touching your main dirty workspace.

### Staging, `git add`, `git rm --cached`, Untracked Dependencies
- **Aliases**: staged changes, staging area, `git add`, untracked files, untracked dependencies
- **Casual**: Stage = theater stage ("all the world's a stage"); Track = follow footprints in snow.
- **Programming**:
  - **Staged**: files added to the index (`git add file.c`) that will be included in the next `git commit`.
  - **Untracked**: files in the folder Git knows nothing about.
  - **Untracked build dependency (critical for reproducibility!)**: a new `.c`, `.h`, or `.asm` file on your disk that `CMakeLists.txt` compiles — it builds fine on your machine because the file exists, but if you **forget to `git add` and push it**, anyone cloning your pushed commit gets **build failure (`C1083` missing source file / `ml64` missing `.asm`)**!
  - That is why the user explicitly required: *"make sure GenesisAI gets all these updates and nothing is excluded if its required to build it"* — every new build-required file (`gv3_context_cfg.c/.h`, `gv3_py_synth.c/.h`, `gv3_unified_ask.c`) must be **explicitly added and committed and pushed**, while scratch logs (`__build_*.txt`, `runs_*` outputs) must **not** be dumped into Git.

### `.gitignore` vs `.rawrxdignore`
- **Aliases**: gitignore, ignore patterns, ignored files
- **Casual**: Ignore = pretending you didn't hear someone calling your name.
- **Programming**: Text file listing filename glob patterns (`build/`, `*.obj`, `__*.txt`, `node_modules/`) that Git should skip showing as untracked and skip adding (`FG107 — Gitignore honored` — *"ignored files not shown as changes"*). Note: `.gitignore` does **not** stop Git from tracking a file that is **already tracked** — for tracked files you use `git rm --cached <file>`.

### Commit Count vs Gate Count vs File Count
- **Aliases**: commit count, modified files count
- **Casual**: A count is how many of something you have.
- **Programming**: When checking whether "all work was pushed to GitHub," the numbers to verify with commands are:
  - `git rev-parse HEAD` (local commit hash) == `git ls-remote origin refs/heads/<branch>` and `git ls-remote genesis refs/heads/<branch>` (remote branch hashes on both GitHub repos).
  - `git status --porcelain` — confirms zero **build-required** source files remain modified-uncommitted or untracked.
  - **Clean checkout reproducibility test**: `git clone --branch <branch> <github_url> <fresh_temp_dir>` into an empty directory, configure CMake and build `genesis` from that fresh clone with **no** files copied from `F:\rawrxd` — if that succeeds, nothing required to build is missing from GitHub (`FG059`).

### Provenance Receipts in Git (`UNTRACKED_DEPENDENCIES.txt`)
- **Aliases**: `UNTRACKED_DEPENDENCIES.txt`, `worktree_diff_sha256`, tracked vs untracked in ledger
- **Casual**: Untracked = not traced; Dependencies = things you rely on.
- **Programming**: `build_fg180_ledger.py` reads `acceptance/UNTRACKED_DEPENDENCIES.txt` (if present) and hashes untracked files listed there into `untracked_dependencies` with their SHA-256s, and hashes `git diff --binary HEAD` into `worktree_diff_sha256`. This lets a ledger generated on a **dirty working tree** (with uncommitted changes) still record **exactly** what uncommitted diff and untracked files were present when tests ran!
