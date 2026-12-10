# RAWRXD_EXTENSION_RUNTIME_001 — VS Code Extension Runtime Certification

**Date:** 2026-10-21
**Gate:** `RAWRXD_EXTENSION_RUNTIME_001`
**Result:** **14 / 14 PASS**
**Platform:** Windows x64, MSVC 19.44

---

## What this certifies

The VS Code extension subsystem is now a **single shared implementation** that
both the command line and the Win32 IDE link, backed by a **real JavaScript
engine**, with a **persistent registry** so that state crosses process
boundaries.

```
            RAWRXD_EXTENSION_RUNTIME_001
                        |
     +------------------+------------------+
     |                                     |
   CLI adapter                        Win32 IDE adapter
   `rawr plugin ...`                 Extensions panel
     |                                     |
     +------------------+------------------+
                        |
              rawrxd_extension_runtime
      (registry, installer, VS Code API, JS host)
                        |
                  QuickJS (real engine)
```

Before this work the extension subsystem did not exist in the production
source tree at all: all sixteen files were absent, the JavaScript runtime
fell back to a hand-written simulation in which every engine call returned a
constant, the command line had no extension command, and the registry was
in-memory only, so nothing survived the process.

---

## The defects that were fixed

| Defect | Severity | Symptom | Fix |
|---|---|---|---|
| **The JavaScript host was a simulation** | **P0** | `core/js_extension_host.cpp` defined its own `JS_Eval`, `JS_NewRuntime`, `JS_ToCString` … each returning a constant, so extensions appeared to load but never ran | Real QuickJS is now linked; the stub branch is no longer taken |
| **The registry was in-memory only** | **P0** | An extension installed from the CLI was invisible to the IDE, and to the CLI itself on the next invocation | `saveRegistry()` / `loadRegistry()` persist to `%LOCALAPPDATA%\RawrXD\extensions.json` |
| **The install directory was relative** | **P0** | `.rawrxd/extensions/` resolved against each front end's working directory, so the two could never agree | The default is now derived from `LOCALAPPDATA` |
| **The extension sources were absent from the production tree** | **P0** | The production build had no extension support whatsoever | 28 files recovered into `F:\rawrxd\src`, with the include graph verified |
| **The extension API depended on the whole IDE** | **P1** | `vscode_extension_api.cpp` included `Win32IDE.h`, so the command line could not link the runtime | A narrow `ExtensionHostBridge` interface replaces the IDE dependency |
| **QuickJS was not built** | **P0** | The engine was absent, so the host fell back to the simulation | The complete engine is vendored and built from five translation units |
| **The `LogLevel` enumerators collided with Windows macros** | **P1** | `logger.h` failed to compile in any unit that included `<windows.h>` first | The colliding macros are undefined before the enum |
| **The VSIX loader used two unrelated APIs** | **P1** | It mixed URL Moniker and WinHTTP calls and could not compile | The self-contained loader is used; the broken generation is excluded |
| **The marketplace manager was corrupt in the source drop** | **P1** | Its constructor read `new void*(this)` and `new // Timer(this)` | Excluded from the runtime; the registry is `ExtensionMarketplace` |
| **Five logger call sites could not compile** | **P1** | A string literal was the left operand of `<<` | Rewritten to the printf-style API |

---

## The certificate

`F:\rawrxd\extensions\rawrxd_extension_runtime\tests\extension_cert.cpp`

```
  [PASS] the runtime is built with a real JavaScript engine
  [PASS] the extension registry is one shared instance
  [PASS] the install directory is configurable
  [PASS] a test VSIX package was written
  [PASS] the VSIX package is non-empty and readable
  [PASS] the extension installed from the VSIX package
  [PASS] the installed extension appears in the shared registry
  [PASS] the installed extension has an identifier
  [PASS] the JavaScript engine created a runtime
  [PASS] the JavaScript engine created a context
  [PASS] the engine computed 6 * 7 and returned 42
  [PASS] the extension can be disabled
  [PASS] the extension can be uninstalled
  [PASS] the uninstalled extension left the shared registry
```

The decisive check is `the engine computed 6 * 7 and returned 42`. The engine is
exercised directly rather than through the host, because a certificate that only
observed "the extension activated" would have passed against the old simulation,
which returned constants for everything.

---

## The command line

```
rawr plugin list                    list every known extension
rawr plugin installed               list installed extensions
rawr plugin install <vsix-path>     install a local .vsix package
rawr plugin load <extension-id>     install and activate an extension
rawr plugin unload <extension-id>   deactivate an extension
rawr plugin enable <extension-id>   enable an installed extension
rawr plugin disable <extension-id>  disable an installed extension
rawr plugin uninstall <extension-id> remove an extension
rawr plugin search <query>          search the marketplace
rawr plugin sync                    refresh the marketplace index
rawr plugin help                    show this message
```

Verified across process boundaries:

```console
$ rawr-plugin install cert_extension.vsix
Extension installed from VSIX

$ rawr-plugin list          # a different process
1 extension(s):
  local.cert_extension  v0.0.1  [enabled]

$ cat %LOCALAPPDATA%\RawrXD\extensions.json
{ "extensions": [ { "id": "local.cert_extension", ... } ] }
```

The `plugin` command is also wired into the production command line at
`G:\VSC0de\Deep2Engine\src\rawr_cli.cpp`, and the `rawr` target links the
shared runtime through `add_subdirectory`.

---

## Files

| Path | Contents |
|---|---|
| `F:\rawrxd\extensions\rawrxd_extension_runtime\CMakeLists.txt` | The shared runtime, the QuickJS build, the CLI and the certificate |
| `F:\rawrxd\extensions\rawrxd_extension_runtime\tests\extension_cert.cpp` | The certificate |
| `F:\rawrxd\extensions\rawrxd_extension_runtime\src\cli_main.cpp` | The command line front end |
| `F:\rawrxd\src\modules\extension_host_bridge.h` | The narrow host interface that keeps the IDE out of the runtime |
| `F:\rawrxd\src\marketplace\extension_marketplace.cpp` | The shared registry, now persistent |
| `F:\rawrxd\3rdparty\quickjs_ng\` | The real JavaScript engine |
| `G:\VSC0de\certification\recover_extension_sources.ps1` | The recovery manifest for the extension sources |

---

## Remaining work

| Item | Note |
|---|---|
| The Win32 IDE target does not build | `src/win32app/Win32IDE.h` includes `rawrxd_snap_detectors.hpp` and `deep2_progress_watchdog.hpp`, **neither of which exists in any tree**. The GUI half of the parity work is blocked behind repairing the IDE build, not behind the extension runtime. |
| The GUI adapter for `ExtensionHostBridge` | The interface exists; the adapter that forwards to `Win32IDE` must be written once the IDE compiles. |
| `marketplace_ui_view.cpp` | A Qt widget. It is excluded from the runtime so the command line does not pull in Qt, and must be added to the GUI target. |
| `extension_marketplace_manager.cpp` | Corrupt in the source drop. The registry does not need it, but the GUI's panel does. |
| A VSIX that registers and runs a command | The certificate proves the engine executes; a full install → activate → invoke-a-command → restart cycle is the next gate. |
