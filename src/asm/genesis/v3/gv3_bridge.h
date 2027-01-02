/* Knowledge-to-verified-capability bridge and aggregate retention boundary test hooks.
   Connects RAG retrieval to bounded AST synthesis verified against an independent
   compiled specification oracle on hidden holdouts, retained with provenance, and
   reused across restarts. Kernel32 only, zero CRT. */
#ifndef GV3_BRIDGE_H
#define GV3_BRIDGE_H
#include "gv3.h"

/* Commands handled:
   - rag-bridge | bridge-rag | cap-synth <source_doc_path_or_question> [key <name>] [oracle <expr>]
     Retrieves functional spec from RAG (or from newly ingested source document via RAG retrieval),
     synthesizes an AST mechanism from observed I/O only (reference AST never passed to search),
     challenges with counterexamples, verifies on hidden holdouts via external clang-compiled oracle,
     and persists verified mechanism + provenance if aggregate budget permits.
   - cap-negctl <source_doc_path> <wrong_expr> <hidden_true_expr>
     Negative control: candidate derived from wrong rule retrieves source, compiles and runs
     consistently, but must be rejected by independent hidden oracle holdouts.
   - cap-apply | mech-apply <mechanism_key> <x1> [x2 ...]
     Reuse a frozen retained mechanism in a fresh process (reads from disk, no original doc needed)
     and independently verify on fresh unseen inputs with clang-compiled oracle if retained.
   - mem-status
     Emit authoritative aggregate retention ledger snapshot.
   - mem-set-cap <bytes>   (0 resets to 52428800 default)
   - mem-test-write <approx_bytes>   (attempt RAG persistence write; rejected if aggregate cap would be exceeded)
   - xform-mem-write <key> <expr>    (attempt XFORM retention record; rejected by shared ledger) */
int gv3_bridge_cmd(const wchar_t *mind_root, const char *head, const char *args,
                   char *out, u32 cap, int *accepted, char *why, u32 why_cap);

#endif
