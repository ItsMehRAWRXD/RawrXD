# Wave 7 — combined exact production component artifact

The existing scalar, typed C synthesis, lexical semantic selection and
context lexer/page oracle suites can run against one real compiled shared
library per mode. The optional component-artifact argument does not
change default standalone tests. genesis_same_component_artifact.py compiles
actual gv3_aixd_ir.c, gv3_lang_synth.c and gv3_py_synth.c; the bridges expose
only exact production static helper functions in the scalar, semantic and
context headers. No substituted engine, host, store or dummy implementation.

All four suites passed against one artifact in normal mode and one separate
UBSan artifact (eight oracle runs; artifact hash verified before and after
each suite). Source and test hashes, artifact byte counts, individual counts
and exact artifact SHA256 recorded in the two receipts. Generated C/C++
artifacts are separately compiled as independent execution oracles; JS and
Python likewise run independently. These are hosted component binaries,
not the freestanding Windows release executable. The native gv3_lang.c
integration object still compiles in the lexical test, not linked into the
shared library with hosted or fake store functions.

Run:

    python tests/genesis_same_component_artifact.py
    python tests/genesis_same_component_artifact.py --ubsan

The exact same Windows executable with full DLG, KT, 100k ending on partial
page, complete native context ingestion/retrieval, IDE and GPU integration,
and the frozen top-25 comparison remains to be verified.

PROMOTE=0 CERTIFIED=0 RELEASE=HELD
