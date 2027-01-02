# Wave 13 — actual portable native focus checkpoint and exact budget

The existing bundle now serializes its real lexical focus and cumulative
turn/token counters into a fixed 92-byte versioned little-endian record.
Canonical string fields, exact length, version, checksum (accidental
corruption only), dictionary focus validation and capacity validation are
checked on load. Failed loads do not change caller state. No host I/O is
added to the production C adapter; the caller owns disk/RAMF publication
and crash consistency. No existing layout or function signature changed.

Run `python tests/genesis_bundle_checkpoint_stress.py` and repeat with
`--ubsan`. Each compiled hosted executable runs 100,123 fixture turns
and exactly 2,000,000 lexical tokens with an independent expected
sense, turn counter, token counter and subject/label for each turn.
The fixture uses three paired lemmas, with neutral padding to reach the
exact lexical budget; this is not a natural conversation benchmark.
The driver writes the actual encoded state to disk; a fresh process
decodes it with no supplied focus or counters, refuses an over-budget
turn, then resumes when explicitly granted more capacity. The byte wire
format is independently reconstructed in Python. Eight malformed
checkpoint variants are rejected without replacing pre-established state.
400 independently evaluated generated-function calls pass in each mode.
The Wave 9 original stress test and eight previous shared-artifact
regression suite runs passed on the changed sources.

This is real hosted component execution and focus disk serialization,
not 100,123 persisted RAMF episodes, a 2M neural/BPE context, full DLG,
or an integrated MSVC/MASM build. The existing Digest engine owns the
RAMF journal and still needs actual source handoff for canonical repo
integration. Existing historical receipts remain historical.
