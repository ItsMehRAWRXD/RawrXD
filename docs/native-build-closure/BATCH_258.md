# Batch 258 — integration and publication gate

Reconcile the verified buildable lineage with the integration branch only after source and target membership are complete.

Publication gate:
- Confirm both branch heads and their merge base.
- Preserve the fail-closed missing-Deep2 configure guard.
- Compare changes and resolve structural deletions explicitly.
- Run full build and CTest on the candidate merge.
- Publish with a non-force fast-forward or a reviewable pull request.
- Record commit SHA, exact branch, build configuration and test counts.

A pushed source commit is not equivalent to a certified build.
