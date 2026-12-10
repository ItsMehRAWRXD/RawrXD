# RAWRXD_WIN32_EXTENSION_GUI_001 — Win32 IDE Extension Parity

**Gate:** `RAWRXD_WIN32_EXTENSION_GUI_001`
**Binary under test:** `F:\rawrxd\build_ide\bin\RawrXD-Win32IDE-Native.exe`
**Result:** **19 / 19 PASS** (exit code 0)
**Shared runtime certificate:** `RAWRXD_EXTENSION_RUNTIME_001` — 19 / 19 PASS

---

## What this establishes

The VS Code extension subsystem is now **one shared implementation** that the
production Win32 IDE and the command line both link, backed by a **real
JavaScript engine**, with a **persistent registry** so that state crosses
process boundaries.

```
            RAWRXD_WIN32_EXTENSION_GUI_001
                          |
       +------------------+------------------+
       |                                     |
   CLI adapter                        Win32 IDE adapter
   `rawr plugin ...`                 Extensions panel
       |                                     |
       +------------------+------------------+
                          |
                rawrxd_extension_runtime
     (registry, installer, ZIP reader, VS Code API, JS host)
                          |
                    QuickJS (real engine)
```

The certificate lives **in the runtime library**, not in a test program, so the
production IDE binary exercises exactly the code it ships. The IDE runs it
through a headless mode:

```
RawrXD-Win32IDE-Native.exe --extension-cert <work-dir> [receipt-path]
```

---

## The certificate

| # | Check | Result |
|---|---|---|
| 1 | the runtime is built with a real JavaScript engine | PASS |
| 2 | the install directory is configurable | PASS |
| 3 | a test VSIX package was written | PASS |
| 4 | the extension installed from the VSIX package | PASS |
| 5 | the installed extension appears in the shared registry | PASS |
| 6 | the registry is persisted so the IDE sees the same state | PASS |
| 7 | the JavaScript extension host initialises | PASS |
| 8 | the VS Code extension API initialises | PASS |
| 9 | the extension loads into the JavaScript host | PASS |
| 10 | the extension activates and its JavaScript runs | PASS |
| 11 | the engine evaluates JavaScript in the extension context and returns 42 | PASS |
| 12 | the command registered by the extension executes | PASS |
| 13 | an unknown command is refused rather than crashing | PASS |
| 14 | activating an unknown extension is refused | PASS |
| 15 | a JavaScript exception is reported rather than crashing the host | PASS |
| 16 | the extension can be disabled | PASS |
| 17 | the extension can be uninstalled | PASS |
| 18 | the uninstalled extension left the shared registry | PASS |
| 19 | the JavaScript extension host shuts down cleanly | PASS |

**Check 11 is the decisive one.** The extension's activation function computes
`6 * 7` and the engine returns `42`. The host has a stub mode in which every
engine call returns a constant, so a certificate that only observed "the
extension activated" would have passed against that stub. The value is computed
by the engine, which proves the JavaScript really ran.

---

## Defects found and fixed

Every one of these was a real defect in the production tree.

| Defect | Severity | Symptom | Fix |
|---|---|---|---|
| **The extension sources were absent from the production tree** | P0 | The build had no extension support at all | 28 files recovered into `F:\rawrxd\src`, with the include graph verified |
| **The JavaScript host was a hand-written simulation** | P0 | `JS_Eval`, `JS_NewRuntime` and friends returned constants, so extensions appeared to load but never ran | The real QuickJS engine is vendored and built from five translation units |
| **The VS Code namespace was never reachable** | P0 | The namespace binders ran *before* `globalThis.vscode` was published, so each bound onto a throwaway object that was then overwritten — `vscode.commands` was always undefined | The namespace is published before the binders run |
| **Extension source collided with the wrapper's scope** | P0 | Every real extension declares `const vscode = require('vscode')`, which was a redeclaration of the wrapper's own `const vscode` — `SyntaxError: invalid redefinition of lexical identifier` | The extension source is evaluated in its own scope |
| **The host deadlocked on its own mutex** | P0 | Activation holds the extensions lock while running the extension's JavaScript, and a command registered from that code took the same non-recursive lock again — recursive lock, `std::system_error`, terminate (`0xC0000409`) | The extensions lock is recursive |
| **VSIX extraction shelled out to PowerShell** | P0 | The host depended on an external tool that is not present on every machine, and failed on packages it considered malformed | A first-party ZIP reader with a self-contained DEFLATE decoder |
| **The installer shelled out to PowerShell and tar** | P0 | Same external dependency, in the install path | The same first-party reader |
| **The marketplace had a second, hand-rolled ZIP parser** | P0 | A duplicate implementation with a buffer overrun | Replaced with the first-party reader; the duplicate is gone |
| **The registry was in-memory only** | P0 | An extension installed from the CLI was invisible to the IDE, and to the CLI on the next invocation | The registry persists to `%LOCALAPPDATA%\RawrXD\extensions.json` |
| **The install directory was relative** | P0 | `.rawrxd/extensions/` resolved against each front end's working directory, so the two could never agree | Derived from `LOCALAPPDATA` |
| **The extension API depended on the whole IDE header** | P1 | The command line could not link the runtime | A narrow `ExtensionHostBridge` interface; the IDE supplies a Win32 adapter, everything else a headless one |
| **The IDE could not build at all** | P0 | `Win32IDE.h` includes two headers that exist in no tree, and four methods were declared but never defined | The headers and methods were recovered, and the missing members added |
| **Command bindings pointed into a vector** | P1 | A second registration would leave the first pointer dangling | The bindings live in a deque, whose element addresses are stable |

---

## Files

| Path | Contents |
|---|---|
| `F:\rawrxd\extensions\rawrxd_extension_runtime\` | The shared runtime: CMake project, certificate, CLI |
| `F:\rawrxd\src\core\runtime_cert.cpp` | The certificate itself, inside the runtime library |
| `F:\rawrxd\src\core\zip_reader.cpp` | The first-party ZIP reader with a self-contained inflate |
| `F:\rawrxd\src\core\headless_extension_host_bridge.cpp` | The headless host bridge |
| `F:\rawrxd\src\modules\extension_host_bridge.h` | The narrow host interface |
| `F:\rawrxd\src\win32app\Win32ExtensionHostBridge.cpp` | The IDE's adapter |
| `F:\rawrxd\src\win32app\Win32IDE_ExtensionCert.cpp` | The IDE's headless certificate mode |
| `F:\rawrxd\3rdparty\quickjs_ng\` | The JavaScript engine |
| `F:\rawrxd\build_ide\bin\RawrXD-Win32IDE-Native.exe` | The production binary under test |

---

## Remaining work

| Item | Note |
|---|---|
| The GUI's Extensions panel | The runtime and the bridge are in place; the panel still needs the marketplace manager, whose recovered copy is damaged in the source drop |
| `marketplace_ui_view.cpp` | A Qt widget. It is excluded from the runtime so the command line does not pull in Qt, and must be added to the GUI target |
| Configuration writes | The IDE has no configuration store the extension API can write to, so `setSetting` reports the key as unknown rather than pretending to succeed |
| A real VSIX from the marketplace | The certificate uses a package the test writes; a marketplace package exercises the same path with a larger archive |
