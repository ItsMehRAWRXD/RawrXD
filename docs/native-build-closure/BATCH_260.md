# Batch 260 — duplicate direct-source ownership

The CMake inventory now reports source files listed directly by multiple targets.

Use this to identify candidates for shared-library consolidation or to verify that every directly compiling target carries its complete implementation dependencies. A repeated source is a review finding, not automatically a defect: target-specific isolation may be intentional.
