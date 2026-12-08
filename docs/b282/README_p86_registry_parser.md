# P86 - registry reply parser and `tools/test_fake_model_registry_e2e.cpp`

## Production fix
`~dev/src/rawr_agent.cpp` `parseReply()` accepted the first `<tool>..</tool>` anywhere in a
reply and ignored everything after it, so
`<tool>editFiles</tool><args>{}</args>TRAILING` and a reply carrying a second
`<tool>/<args>` frame both parsed as dispatchable calls. A tool reply must now be exactly one
frame (`<tool>..</tool>` with an optional `<args>..</args>`): any non-blank text after the end
of that frame, including a second tool or args frame, yields `ProtocolError`
(`run_agent_session` stops with `PROTOCOL_ERROR`; nothing is dispatched).
The parse-only twin `~dev/src/rawr_agent_parse_only.cpp` carries the byte-identical fragment
(`python tools/check_agent_parser_parity.py` -> `PARSER_PARITY=PASS`).

Unchanged on purpose: text *before* a tool frame and text *between* `</tool>` and `<args>` are
still accepted as before; the lenient bare `tool.name {json}` form is unchanged.

## Restored test and its single allowed change
`tools/test_fake_model_registry_e2e.cpp` is restored from `c10ad6abb`
(blob `522e1ff53699f645f123fce3a59f8764809fdef9`, the newest version; every historical
version has the same defect).

The only change is a **compile fix at line 54**:

    - if (!out) return {74, "", "write failed"; }
    + if (!out) return {74, "", "write failed"}; }

The `}` was inside the braced return value instead of closing the `{ std::ofstream out ... }`
block opened on line 50 (g++: `expected '}' before ';' token`).

No case, expected value or assertion was changed. Cases `20_trailing_tool_text_rejected` and
`21_duplicate_tool_frames_rejected` failed on the old parser and pass because the parser was
fixed, not because the test was edited.

## Added coverage
`~dev/tests/rawr_agent_protocol_selftest.cpp` gains 3 valid-framing and 5 rejected-framing
cases (existing cases untouched).
