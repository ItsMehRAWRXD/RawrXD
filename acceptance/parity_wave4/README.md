# Wave 4: exact context admission and page boundaries

Existing production source gv3_context.c, original Git blob
86d013212d51fea2b351bd2b14bc385e6fb9aab5, in both repositories.

## Actual implementation
- The native context module now uses the shared, allocation-free lexical
  scanner and exact token admission check instead of a bytes/3 estimate.
  It rejects token overflow before changing state. Existing configured
  byte-capacity guard remains in force, with multiplication checked.
- The same lexer plans token-limited pages without splitting token spans,
  including decimal points between digits.
- Index every token in full original sentence spans. Previously sentence
  copying capped text at 4094 bytes and skipped sentences <=2 bytes.
  Bounded fact extraction now stops on over-256-token sentences rather
  than creating a partial fact; token indexing continues through the
  complete sentence. The existing 79-byte interned-word identity limit
  and fact grammar are not expanded.
- Allocation/index or page flush failures are propagated; restored tail
  page read failure cannot silently overwrite the tail. Compare the
  indexed token count to preflight count before returning success.
  Empty reset now actually clears old pages rather than returning early.

## Independent evidence

    python tests/genesis_context_tokens_portable.py
    python tests/genesis_context_tokens_portable.py --ubsan

Both run the actual shared production lexer/length admission/page helper
against an independent Python bytes-regex oracle (no mocked native engine).
612 varied text fixtures, 79,510 exact token spans, 10,207 page boundary
cases. A real independently counted 10,571,422-byte text contains precisely
2,000,000 Genesis lexical tokens: 489 pages at 4,096 tokens/page, all
boundaries verified. 7 admission and 6 refusal cases, including 2,000,001
tokens and append beyond the configured limit. Normal and UBSan runs pass.

## Gate disposition
GEN08: partial implementation and portable lexical capacity/page planning
evidence. This is NOT proof of ingestion into the actual native context
runtime, recall, cross-page reasoning, 50 MiB retention, context eviction,
restart, latency under real workloads, or equivalence to a 2M BPE-model
context. Windows compilation and full CLI context tests remain open.
The native context source has not been executed here. Retest in a fresh
session; legacy persisted indexes may contain old undercounted data and
need a clean source re-ingestion. Rollback after mid-ingest allocation or
disk error and cross-page fact extraction are still unverified. Existing
index schema and retention policy were not changed.

PROMOTE=0 CERTIFIED=0 RELEASE=HELD
