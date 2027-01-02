/* gv3_sem_facts.h — Beaconism-governed five-primitive native semantic fact engine.
   Kernel32 only, zero CRT. No external model or teacher is required at runtime.

   Five primitives unified by Beaconism residency/admission/heartbeat laws:
     01 Entity     — canonical scoped identity (dictionary-interned, collision-verified).
     02 Predicate  — dynamic relation dictionary (unseen predicates retained without recompilation;
                     equivalence is contextual/domain-scoped and verified, never global).
     03 Value      — exact decimal (coeff, scale) or typed string/identifier or mechanism reference;
                     no IEEE float rounding, full predicate phrases preserved.
     04 Mechanism  — verified transformation rule (retained mechanism / formula / bounded op) applied
                     to supported facts to propose K' = M(K1..Kn), admitted only after evidence check.
     05 Evidence   — source_id, exact byte span (offset, length), generation, extraction provenance,
                     plus Beaconism alignment beacon hash (content beacon + entity/predicate anchor).

   Beaconism laws applied to semantic knowledge (mirrored in pure C from Deep2 BeaconismResidency.h
   and Beaconism ledger contract — genesis.exe links KERNEL32.dll only):
     - Budget-enforced admission with LRU reclamation under the shared 50 MiB aggregate ledger.
     - Heartbeat = hits - elapsedEpochs (0 when decayed; ~0ull while pinned or verification-pending).
     - Demand evaluation: Dormant / Retain / Resolve / Backpressure (no resurrection without evidence).
     - Generation-qualified retirement: stale-generation or unpersisted (physicalRetired==0) entries
       are never retired from the live fact graph.
     - Beacon ledger verification: acceptance requires present, non-illegal, non-blocked beacons:
         E (entity bound), R (predicate bound), V (value typed & consistent), P (provenance verified),
         Q (qualifier/scope compatible, PARAMETER != domain attribute), NOC (no unresolved contradiction),
         CTX (no cross-scope/context contamination), ALGN (alignment beacon matches source span).
     - Cross (alignment) matrix: question (horizontal intent tokens) x candidate fact evidence
       (vertical subject/predicate/value/provenance axes) — highest verified correlation path wins,
       ties/conflicts yield Beaconism Illegal/Blocked findings instead of guesses.

   Serialized fact record is exactly 56 bytes (packed):
     subject_id(4) relation_id(4) obj(8) obj_type(1) dec_scale(1) flags(2)
     unit_id(4) qual_id(4) source_id(4) source_offset(8) source_length(4) scope_id(4) generation(4) reserved(4)

   RAMF persistence model:
     - Facts stored as incremental 56-byte record chunks under keys sf:0000, sf:0001, ... (each <= 64 KiB).
     - Dictionary stored as compact string-table chunks sd:0000, sd:0001, ... (<= 32 KiB each).
     - Only dirty/new chunks are written in a RAMF transaction (unchanged chunks carry forward, so
       full-snapshot duplication never happens).
     - Bounded RAMF version retention (RAMF retains <= maxVersions versions and evicts oldest versions
       whenever total bytes exceed maxBytes). Before mutating, checks projected RAMF physical footprint
       (current RAMF file size + new version body bytes + audit/header allowance) against the shared
       aggregate retention ceiling via gv3_retention_room; obsolete versions are pruned by reopening a
       compacted store (rename swap) when physical bytes exceed the compaction threshold, preserving all
       active knowledge and verifying post-compaction readback.
*/
#ifndef GV3_SEM_FACTS_H
#define GV3_SEM_FACTS_H
#include "gv3.h"

#pragma pack(push, 1)
typedef struct {
    u32 subject_id;
    u32 relation_id;
    u64 obj;            /* exact decimal coefficient OR string dictionary id OR mechanism id */
    u8 obj_type;        /* GV3SF_OBJ_* */
    u8 dec_scale;       /* 0..18 decimal places (exact powers of ten) */
    unsigned short flags; /* GV3SF_FLAG_* */
    u32 unit_id;        /* dictionary id of unit string (0 = none); units constrain, never define */
    u32 qual_id;        /* dictionary id of qualifier / context tag (0 = none) */
    u32 source_id;      /* dictionary id of source provenance label */
    u64 source_offset;  /* byte offset within source document (or record offset) */
    u32 source_length;  /* byte length of supporting span */
    u32 scope_id;       /* dictionary id of scope/domain/context (0 = global scope) */
    u32 generation;     /* monotonic fact generation */
    u32 reserved;
} Gv3SfFact;            /* sizeof == 56 */
/* pack(push,1)/pack(pop) are balanced here — record stays exactly 56 bytes,
   enforced below by the negative-subscript compile-time check. */
#pragma pack(pop)

typedef char gv3sf_size_check[(sizeof(Gv3SfFact) == 56) ? 1 : -1];

enum {
    GV3SF_OBJ_TEXT = 1,     /* obj = dictionary id of string value/identifier */
    GV3SF_OBJ_DECIMAL = 2,  /* obj = (u64)(i64)coeff, scale = dec_scale (exact) */
    GV3SF_OBJ_MECH = 3      /* obj = mechanism reference (dictionary id of rule/formula spec) */
};

enum {
    GV3SF_FLAG_PARAM = 1u,        /* from PARAMETER / sampling config block — never domain attribute */
    GV3SF_FLAG_TRAIT = 2u,        /* persona/core trait statement (described behavior, tagged as such) */
    GV3SF_FLAG_DERIVED = 4u,      /* produced by mechanism composition, lineage in parent facts */
    GV3SF_FLAG_NEGATED = 8u,      /* negative assertion */
    GV3SF_FLAG_SHARED_TOK = 16u,  /* tokenizer identity fact only (never architecture/weights) */
    GV3SF_FLAG_DEMONSTRATED = 32u, /* demonstrated behavior evidence (not merely described persona) */
    GV3SF_FLAG_SPAN_VERIFIED = 64u /* value literally present inside cited [source_offset, +length) span */
};

/* Answer disposition codes returned by gv3_sem_answer */
enum {
    GV3SF_ANSWERED = 1,
    GV3SF_ABSTAIN = 0,
    GV3SF_CONFLICT = -1,
    GV3SF_REJECTED_ENTITY = -2,
    GV3SF_ERROR = -3
};

/* Bind to mind root (loads RAMF store under <mind>\rag\sem_ramf.bin if present).
   Returns 1 on success. Thread-safe via process-critical-section + RAMF cross-process mutex. */
int gv3_sem_facts_bind(const wchar_t *mind_root);

/* Ingest a text buffer with source provenance label. Extracts entities, full-predicate relations,
   exact-decimal / identifier values, units, qualifiers (PARAMETER vs fact), scope and persona traits.
   source_base_offset lets callers align spans to their document offsets (default 0).
   Returns number of new distinct facts admitted (>0) or -1 on error/budget rejection. */
int gv3_sem_facts_ingest(const char *text, u32 bytes, const char *source_label, u64 source_base_offset);

/* Persist dirty RAMF chunks atomically (bounded versions, compaction on threshold, budget gated).
   Returns 1 on success; on failure live in-memory knowledge stays intact and disk stays unchanged. */
int gv3_sem_facts_flush(void);

/* Answer a natural-language question from retained semantic facts using the Beaconism-governed
   chain: retrieve -> hypothesize E/R/Q -> verify V/P/C -> align via Cross matrix -> compose (if
   multi-fact) -> verify derived value -> retain derived fact with lineage -> emit.
   Fills report with KEY VALUE lines including answer, grounded, semantic telemetry and beacons.
   Returns disposition code (GV3SF_ANSWERED on verified answer). */
int gv3_sem_facts_answer(const char *question, char *report, u32 rcap, char *why, u32 wcap);

/* Explicit semantic primitive operations (for Mind commands and independent tests) */
int gv3_sem_facts_stats(char *report, u32 rcap);
u32 gv3_sem_facts_count(void);
int gv3_sem_facts_get_fact(u32 index, Gv3SfFact *out);

/* Intern a string in the dynamic dictionary (test/inspection) */
u32 gv3_sem_facts_intern(const char *s);
const char *gv3_sem_facts_string(u32 id);

/* Learn a contextual predicate equivalence (verified on shared supporting observations):
   maps (from_pred, scope, unit_anchor) -> to_pred only inside scope, never globally unless scope==0
   is explicitly confirmed by independent evidence from >=2 distinct sources. */
int gv3_sem_facts_learn_equivalence(const char *from_pred, const char *to_pred, const char *scope_ctx, u32 unit_id);

/* Register a verified transformation mechanism over values (unit conversion with exact rational factor
   or linear affine x*a+b with exact decimal coefficients). Mechanism transforms supported facts into
   derived candidate facts M(K1,K2,...) verified against specification/evidence before retention. */
int gv3_sem_facts_add_mechanism(const char *name, const char *in_rel, const char *out_rel,
                               i64 mul_num, i64 mul_den, i64 add_coeff, u32 add_scale, u32 out_unit);

/* Beaconism ledger verification report for last query (MISSING/ILLEGAL/BLOCKED findings) */
void gv3_sem_facts_emit_beacons(char *out, u32 cap);

/* Self-test entry for independent native receipts (returns 1 on pass) */
int gv3_sem_facts_selftest(char *report, u32 rcap);

/* Query unified hook for RAG: tries semantic fact answer first. Returns 1 and fills answer/why if handled
   (either grounded answer accepted or explicit conflict abstention); returns 0 to defer to non-semantic fallback. */
int gv3_sem_facts_try_qa(const char *question, char *answer, u32 acap, char *why, u32 wcap);

/* Lightweight evidence chunk type passed from RAG without circular header dependency */
typedef struct Gv3SfEvHit { char source[200]; char text[768]; u64 offset; u32 score; } Gv3SfEvHit;
void gv3_sem_facts_set_rag_hooks(
    u32 (*fetch_cb)(const char *query, u32 top_k, Gv3SfEvHit *hits_out, u32 cap),
    int (*verify_cb)(u32 source_id, u64 offset, u32 len, const char *expected_val, u32 val_len));
void gv3_sem_facts_set_span_verify_cb(int (*cb)(u32, u64, u32, const char *, u32));

#endif
