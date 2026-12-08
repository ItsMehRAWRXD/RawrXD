# Batch 261 — unresolved CMake expressions

Variable expansions and generator expressions are emitted in `unevaluated_arguments`. The scanner does not silently drop them from the report or pretend that literal inventory is complete.

Next authoritative step for dynamic membership is a real CMake configure/generate trace for each supported option set, with target source properties captured from the configured build graph.
