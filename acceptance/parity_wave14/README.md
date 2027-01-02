# Wave 14 — same-candidate independent raw-evidence join

The existing dialogue rescorer and 100,123-record episode comparator can
now be invoked together with one pinned executable and dictionary.
The CLI requires schema-4 Windows dialogue capture (detached policy),
at least six diagnostic rounds, no process errors or scoring mismatch,
and full P09 original sequence, observed episode and fresh recall exports.
In addition to the Wave 10 manifest contract, the P09 manifest must
contain dictionary_sha256 and dictionary_after_sha256 for the actual
dictionary used. Every input file is hashed before and after the joined
audit. The audit rejects different candidate or dictionary identity,
legacy launch policy, insufficient DLG01 trace, missing/incomplete stress,
and altered evidence. Output remains MATCH (not certification).

    python tests/genesis_same_candidate_audit.py --exe ACTUAL_EXE --dictionary ACTUAL_DICTIONARY --trace ACTUAL_TRACE_DIR --expected ORIGINAL_INPUTS --episodes OBSERVED_EPISODES --recall FRESH_RECALL --manifest ACTUAL_STRESS_MANIFEST --expected-sha256 ACTUAL_SHA

Run `python tests/test_genesis_same_candidate_audit.py` for the 9 unit
tests, and the existing episode and dialogue rescorer tests (18 each).
Synthetic fixture tests validate the audit logic only, not engine output.
Native P09 raw evidence must be collected from the actual candidate;
the comparator does not infer the unprovided RAMF/log format or prove
runtime provenance. Canonical full DLG, KT, actual product integration,
and gate review remain separate.

The 2027-01-02 Windows transcript (Pasted text(20270102-061811).txt)
reports the unified B437FDC8... candidate, 12/12 DLG, 21/21 KT, six
partial-page restart cases. Older B0F62947 stress advanced to about
69,000 turns; the unified candidate began its own P09, batch 2 running.
Neither final stress receipt was supplied. The 72/72 trace reportedly
had six iterations; the five displayed iterations were only its tail.
This corrects the prior reported count discrepancy, pending raw capture.
