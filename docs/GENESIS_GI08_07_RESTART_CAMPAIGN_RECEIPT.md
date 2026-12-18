# Genesis GI08.07 — Independent restart campaign

Focused acceptance evidence for the persistent executable-skill path.

```ini
BASE_COMMIT=c0e18f581d
EXECUTABLE=genesis_skill_host_test.exe
PERSISTED_IMAGE=focused_skill_test.bin
CYCLES=100
QUERY=min(83,29)
EXPECTED=29
SUCCESSFUL_RESTORES=100
FAILED_RESTORES=0
```

Each cycle launched a separate process, restored the RAMF skill image, and
verified `Result: 29` before termination. The campaign used the focused
Windows executable and did not run the cumulative regression suite.

This receipt records the local execution evidence; it does not claim power-loss
durability or multi-skill compositional coverage.
