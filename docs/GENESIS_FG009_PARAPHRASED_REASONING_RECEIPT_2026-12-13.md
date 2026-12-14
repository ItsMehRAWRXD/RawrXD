# Genesis FG009 — Paraphrased learned reasoning

Date: 2026-12-13  
Branch: `codex/reap-convergence`

The production reasoning evaluator now accepts a second held-out question form with the same meaning as the original compositional query. Both forms resolve through the learned `is_a`, `located_in` and `heated_property` relations; no question-specific answer branch or stored answer is used.

## Acceptance

- `agentic_memory_system_v3_reasoning`: PASS
- Original question form: PASS after RAMF v3 cold restoration
- Paraphrased question form: PASS after RAMF v3 cold restoration
- Unknown entity: explicit evidence-grounded abstention PASS
- Full v3 memory and native integrity regression: 11/11 PASS

## Disposition

`FG009_PARAPHRASED_REASONING=PASS`  
`FG009_COLD_RESTORE=PASS`  
`FG009_ABSTENTION=PASS`

This remains bounded symbolic relational reasoning over the certified grammar; it is not an unrestricted natural-language capability claim.
