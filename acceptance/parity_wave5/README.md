# Wave 5 — Windows evidence reconciliation and lexical follow-ups

The four user-supplied transcripts are summarized with their SHA256 hashes in
WINDOWS_REPORTED_EVIDENCE.json. The original local binaries and complete raw
per-turn receipts were not available in this environment. The source header
hash for Wave 1 matches the independently reported Windows scalar run.
The Windows results are reported evidence, not a new native execution here.

* 127C00C4: 11/12 dialogue targets; 100,000 episodes, zero reported drops or
  write failures, 57 sequence probes, five fresh-process recall cases,
  23,654,750 peak bytes. This run ended on a full page.
* F974B9B6: 21 bounded KT checks reported passing (5+9+4+3); small partial
  page probe passed. Not interchangeable with the 100k binary.
* B0F62947: 10/12 full-suite targets (DLG01 and DLG11 fail). DLG01 passes
  separately 12/12 and 72/72 repeats; the full-suite intermittent remains
  unexplained. Exact repetition 0% does not establish general fluency.
  No same-candidate 100k / KT retest reported.

## Implemented and tested here

Actual existing C lexical selector (gv3_lang_senses.h, used by gv3_lang.c):
bounded anaphoric follow-ups and short explanations retain a verified
antecedent even when a different sense's cue appears in the question.
No antecedent means abstention. Introductory "now"/"and" must not become
sense-scoring evidence. Explicit topic switching through "now what about",
"and what about a", and "explain X" is recognized. Existing domain changes,
corrections and ordinary cue ranking remain regression tested. This is not
the separate Genesis_Digest runtime.

Expanded existing suite: 576 pronoun-focus selections, 576 short follow-ups,
384 missing/unverified-antecedent refusals, 288 explicit switches; all previous
tests also pass. Normal + UBSan, real production C object compiles.
The portable implementation does not establish general pronoun understanding,
natural conversation output, or Windows persistence.

## DLG01 diagnostics

tests/genesis_dialogue_trace.py executes the actual candidate talk-file
for every input, one line per process as in the supplied suite, with distinct
journals for repetitions. Preserves stdout, stderr, child rc, duration and
parse failures immediately in JSONL; checks full candidate SHA, dictionary
hash and strict expected senses separately from the original DLG01 score.
No retries hide failures. It cannot replace the full canonical suite; add
equivalent process capture to the actual suite when its complete source is
available. Five tests exercise process capture and independent scoring
using explicit test child commands (not model executions).

Run on the Windows machine, specifying the exact uploaded candidate and
dictionary, a fresh output directory and the full expected executable SHA:

    python tests/genesis_dialogue_trace.py --exe <actual-exe> --dictionary <actual-dictionary> --expected-sha256 <full-sha256> --output <new-directory>

The native executable/dictionary are not present here; the diagnostic tests
are not a native run. Still required: instrument the full DLG suite, run it
on the same final candidate, rerun KT and 100k with a final partial page,
then verify integrated IDE workflows and remaining independent gate criteria.

PROMOTE=0 CERTIFIED=0 RELEASE=HELD
