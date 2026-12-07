# Real RawrXD Windows GUI startup acceptance

The normal launcher path-resolution scripts exercise substitute binaries and verify
selection/exit codes. Those tests **do not demonstrate actual GUI startup**.

From an interactive Windows 10/11 PowerShell 5.1 terminal in a clean
checkout, build the native IDE in the selected Release layout, then run:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\verify_real_gui_startup.ps1 -Configuration Release -ReceiptPath .\gui-startup-smoke.json
```

For an explicit root: add `-BuildDir E:\reap_build`. By default, the smoke
exits its own newly started process after observing a top-level window; use
`-LeaveRunning` if a manual IDE inspection is desired.

The test rejects missing binary, early process exit, absent GUI window, and
missing git source SHA. Its JSON receipt binds a source revision, exact executable
bytes/SHA-256 and observed native window. It does **not** claim that editor
functionality, Deep2 inference, AMD GPU or full release acceptance passed.

To certify the launcher, repeat on the intended Windows workstation and pair
this smoke with functional editor/terminal/DAP/browser/agent receipts and clean
installation tests on the exact release commit.
