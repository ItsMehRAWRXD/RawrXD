# FG006 full semantic lifecycle receipt

Current convergence revision: `f09279c750` plus the lifecycle campaign change.

The production smoke executable completed 100 lifecycle iterations. Each
iteration created two scopes, superseded an earlier fact, tombstoned a second
scope's fact, persisted native RAMF v3, restored into a fresh memory object,
checked active/obsolete/forgotten/scope-isolated recall, then rejected a
corrupted candidate while preserving the restored live state.

Result: `RAMF_V3_FULL_LIFECYCLE=100_OF_100_PASS`.

The campaign is a same-executable fresh-object restart simulation; it is bound
to the production v3 writer/reader path and does not claim a separate OS
process for every iteration.
