# Genesis FG011 — Project-scoped authorized recall

Date: 2026-12-13  
Branch: `codex/reap-convergence`

Production recall now requires both the conversation scope and project identity to match. Two memories with identical private-topic wording but different scope/project ownership were persisted and restored through RAMF v3.

## Acceptance

- Correct project and conversation: recalled exactly one record.
- Wrong project in the same conversation: no record returned.
- Correct project in the wrong conversation: no record returned.
- All prior v3 lifecycle, reasoning and integrity regressions remained passing.
- Full relevant regression: 13/13 PASS.

## Disposition

`FG011_PROJECT_ISOLATION=PASS`  
`FG011_AUTHORIZED_RECALL=PASS`  
`FG011_COLD_RESTORE=PASS`

This certifies production project/scope filtering, not unrestricted authorization policy.
