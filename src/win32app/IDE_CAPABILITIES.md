# Native Win32 IDE capability boundary

`cmake --build <dir> --config Release --target ide_tests` builds
`RawrXD-Win32IDE-Native` against the `deep2_engine_lib` in the same tree.
`ctest --test-dir <dir> -C Release -L ide` runs the acceptance suite. Logs,
receipts and results are written to `<dir>/ide_tests/<case>`.

## Backends

`RAWRXD_CHAT_BACKEND` selects `ollama`, `deep2`, `fabric`, `colibri` or `auto`.
Any other value fails the request.

- `ollama` uses `RAWRXD_OLLAMA_URL` or the saved Ollama URL. A refused connection,
  stream error, missing completion or empty reply is reported as a failure.
- `deep2` loads `RAWRXD_MODEL_PATH` through the Deep2 bridge.
- `fabric` is Deep2 with `RAWRXD_FABRIC_BUDGET_MB` set. A missing, malformed or
  too-small budget fails the load. Weights are read through budgeted leases and
  whole-shard mapping is disabled.

## Verified by the `ide` CTest suite

- Startup, health check, terminal smoke, session save and clean shutdown.
- Chat streaming, cancellation and a following request on Ollama, Deep2 and Fabric.
- Request timeout, unavailable backend, missing model, invalid budget,
  under-budget load and unknown backend all end as failures.
- Editor save, external-change handling, a 4 MiB file, file tree, diagnostics and
  settings persistence.
- Workspace tool use with access outside the workspace denied.
- `model_info` with and without a loaded model.
- AI edit, diff preview, reject, apply and undo/redo.
- Autocomplete and its cancellation.
- Model unload releasing Fabric views.
- Concurrent bridge callers, a second session, cancellation and reload.

## Known limits

- Architectures other than deepseek2 take one Fabric lease for the whole tensor
  range, so the budget must hold the entire model.
- DeepSeek R1 and Kimi K2 run on the CPU through Fabric at well under one token
  per second, which is too slow for interactive chat.
- The file tree refuses to open files larger than 10 MB.
- Autocomplete on Deep2 is refused while a chat request is running.
- The `strata` backend is rejected.
- `ide_ollama` is skipped when Ollama is not running, and the model-based cases
  are skipped when `RAWRXD_IDE_TEST_MODEL` does not exist.
- Git integration, debugging, refactoring and other editor features are not
  covered by this suite.
