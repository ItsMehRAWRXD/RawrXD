# Test-suite reachability and the capacity bleed — 2026-10-05

Two real defects fixed, and one measurement that explains a whole class of
"unexplained" build failures.

## 1. The test suite could not be configured at all

`-DRAWRXD_BUILD_TESTS=ON` aborted the configure. Not one blocker — four
independent ones, found by sweeping rather than by being told.

### 1a. `get_property` with an invalid scope

`cmake/guard_aware_empty_tu_census.cmake:39`

```cmake
get_property(_GA_TARGETS GLOBAL PROPERTY TARGETS)   # hard error, not "empty"
```

```
CMake Error at cmake/guard_aware_empty_tu_census.cmake:39 (get_property):
  get_property given invalid scope PROPERTY.  Valid scopes are GLOBAL,
  DIRECTORY, TARGET, FILE_SET, SOURCE, TEST, VARIABLE, CACHE, INSTALL.
```

The comment directly above it recorded a *belief* that the global form "reads
empty on this generator" and kept it "only as a cross-check". That belief was
never tested, so the cross-check aborted the configure before the census could
run at all. A guard that cannot execute is not a cross-check.

`TARGETS` is a `DIRECTORY` property; `BUILDSYSTEM_TARGETS` is the global-only
one. Fixed to `DIRECTORY`. The census now executes and reports honestly:

```text
-- RAWRXD_GUARD_AWARE_EMPTY_TU_CENSUS_001 = NOT_ESTABLISHED
-- RAWRXD_GUARD_AWARE_CENSUS_TSV=…/classification.tsv
```

`NOT_ESTABLISHED` is the correct answer here: it has no readable created-target
list, and it says so instead of passing vacuously.

### 1b. A test target whose source was never written

`src/ceo/CMakeLists.txt:74`

```cmake
add_executable(test_ceo_agent tests/test_ceo_agent.cpp)
add_test(NAME CEOAgentTests COMMAND test_ceo_agent)
```

`tests/test_ceo_agent.cpp` does not exist anywhere in the tree — verified by a
repo-wide search, not by a path guess. Any tests-enabled configure aborted:

```
CMake Error at src/ceo/CMakeLists.txt:74 (add_executable):
  Cannot find source file: tests/test_ceo_agent.cpp
```

**RETIRED, not written.** Writing the file would mean inventing assertions for an
API whose intended contract has no specification here, which manufactures a green
test rather than a real one — the substitution the empty-source guard exists to
prevent. A declared-but-absent test is worse than no test: `CEOAgentTests`
appears in the ctest list of every build that configures, so it reads as coverage
that does not exist. The declaration is now conditional on the source existing,
and the gap is reported in the configure log rather than quietly absent.

### 1c. A STRICT guard contradicting its own comment — NOT fixed, reported

`CMakeLists.txt:9345-9356`:

```cmake
# NOTE: We intentionally do NOT link/build any UAC bypass implementation here.
# ... UACBypass is a safe stub unless the project owners wire in their own impl.
rawrxd_require_implemented_sources(RawrXD-Crypto STRICT
    src/crypto_masm.asm
    src/security/uac_bypass_impl_stub.cpp)
```

The comment documents a deliberate decision to keep a stub and keep the target
buildable; the code then declares that a stub is unacceptable and aborts the
configure. Both cannot hold.

**Deliberately not touched.** The guard's own message says:

> do NOT silence this by appending to `cmake/known_empty_sources.txt`, which
> would record the gap as accepted by nobody. Choose one: implement it, retire it
> from the graph, or accept it with a written reason.

That is a project policy decision about a security-shaped component, not a
mechanical fix, and `CMakeLists.txt` was being rewritten by another lane every
few minutes during this work. Reported, not decided.

### 1d. A guard that was behaving correctly

`RAWRXD_PRODUCTION_STRIP_STUB_SOURCES=ON` refused with
"requires a single-config generator with `CMAKE_BUILD_TYPE=Release`". On the
default Visual Studio generator that is unsatisfiable by construction. Not a
defect — a correct refusal to strip stub sources out of a multi-config Debug/Release
build. My first invocation was simply wrong.

## 2. Result

```ini
cmake -S rawrxd -B <dir> -DRAWRXD_BUILD_TESTS=ON -DRAWRXD_ALLOW_EMPTY_TU_TARGETS=ON

CFG_EXIT=0
Configuring done (15.9s)   Generating done (2.8s)
REGISTERED_TESTS=324
projects_in_solution=192
```

The suite is reachable again. `RAWRXD_ALLOW_EMPTY_TU_TARGETS=ON` is still required
because of 1c, and is the documented "downgrade to a warning while working"
switch — it is acknowledged, not decided.

## 3. The capacity bleed, measured

Every "CL.exe exited with code -1 with no diagnostic" in this session's history
now has a measured cause. At the moment of this write:

```ini
TotalGB=63.1   FreeGB=5.9   UsedGB=57.2
processes >500MB: 9   holding 45.24 GB

Name          Id      GB   AgeMin
powershell 27460  31.35     15
ctest       20376   5.96     48
ctest       27828   2.91      2
```

Three overlapping test runs are consuming the machine. A parallel build cannot
fit in 5.9 GB, and the compiler dies without emitting a diagnostic — which is
exactly how a resource failure masquerades as a broken source file.

The 48-minute-old `ctest` is the clearest candidate for an abandoned run. **None
of these were killed**: they belong to another lane, and the authorization
granted earlier in this session was for one specific PID, not a general policy.
Killing a peer's in-flight work to make my own build faster is precisely the
write-collision behaviour this repository's ledger keeps recording.

Note the asymmetry that makes this worth escalating: the guard added earlier
(`RAWRXD_NQB_HARNESS_MEMORY_GUARD_001`) protects **one** harness. It does not
protect the machine from `powershell` or `ctest`, which is where the 40 GB
actually is. Process-level resource governance is the missing piece, and it is
not something a single tool can enforce.

## 4. Discipline note

No full build was started while `FreeGB=5.9`. Adding load in that state would
have reproduced the exact failure being investigated, and a failed build that
takes the machine down with it destroys the evidence along with the capacity.