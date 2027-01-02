/* Ollama model store digestion (manifests, system prompts, templates, params,
   GGUF metadata and chat templates, Modelfiles) plus persistent document-level
   RAG retrieval and grounded generation. Kernel32 only, zero CRT.
   Never modifies model weight blobs. Weights are not executed or loaded by Genesis. */
#ifndef GV3_OLLAMA_RAG_H
#define GV3_OLLAMA_RAG_H
#include "gv3.h"

enum {
    GV3_RAG_OK = 0,
    GV3_RAG_ARGS = 1,
    GV3_RAG_EMPTY = 2,
    GV3_RAG_NO_GROUNDING = 3,
    GV3_RAG_IO = 4,
    GV3_RAG_OOM = 5,
    GV3_RAG_HTTP_FAIL = 6,
    GV3_RAG_OLLAMA_MODEL_MISSING = 7
};

#define GV3_RAG_MAX_CHUNKS 4096u
#define GV3_RAG_CHUNK_BYTES 768u
#define GV3_RAG_SRC_BYTES 200u
#define GV3_RAG_TOP_MAX 12u

typedef struct {
    u32 id;
    u32 score;
    u32 matched_terms;
    char source[GV3_RAG_SRC_BYTES];
    u64 offset;
    char text[GV3_RAG_CHUNK_BYTES];
} Gv3RagHit;

/* Bind the RAG store root (persists under <root>\rag\). Returns 1 on success. */
int gv3_rag_bind(const wchar_t *mind_root);

/* Add a text buffer as overlapping chunks with source provenance and persist. */
int gv3_rag_add_text(const char *text, u32 bytes, const char *source);

/* Add a file (UTF-8 or UTF-16LE text) bounded by max_bytes. */
int gv3_rag_add_file(const char *path, u32 max_bytes);

/* Query the RAG index. Returns number of hits (0..top_k). */
u32 gv3_rag_query(const char *query, u32 top_k, Gv3RagHit *hits);

/* Compose an extractive, citation-backed answer from retrieved chunks.
   Returns nonzero when grounded. */
int gv3_rag_answer(const char *question, char *answer, u32 acap, Gv3RagHit *hits, u32 *hits_out, u32 *top_score_out);

/* Persisted statistics / status. */
void gv3_rag_stats(u32 *chunks, u32 *files, u64 *bytes, int *loaded_from_disk);

/* Digest an Ollama model store (default F:\OllamaModels if dir NULL/empty).
   Appends human-readable summary to report. Does not touch weight blobs. */
int gv3_ollama_digest(const wchar_t *mind_root, const char *dir, char *report, u32 cap);

/* BigDaddyG persona system prompt loaded during digestion (returns 1 if present). */
int gv3_bigdaddy_persona(char *out, u32 cap);

/* Format an answer using BigDaddyG concise, direct persona. */
void gv3_bigdaddy_style(const char *raw_answer, char *out, u32 cap);

/* Send a RAG-grounded chat request to a local Ollama server via curl.exe (Kernel32 subprocess only).
   Uses top-K retrieved chunks + BigDaddyG system prompt. No external model weights touched. */
int gv3_ollama_rag_chat(const wchar_t *mind_root, const char *model, const char *question,
                        char *answer, u32 acap, char *report, u32 rcap, char *why, u32 wcap);

/* Unified Mind command entry point for Ollama RAG commands. */
int gv3_ollama_rag_cmd(const wchar_t *mind_root, const char *head, const char *args,
                       char *out, u32 cap, int *accepted, char *why, u32 why_cap);

/* Try to answer a natural-language question from the persistent RAG store (used by ask fallback).
   Returns 1 and fills answer when grounded in indexed documents. */
int gv3_rag_try_answer(const wchar_t *mind_root, const char *question, char *answer, u32 acap);

/* Transactional batch controls and persona capture for bulk content-addressed ingestion. */
void gv3_rag_set_defer_persist(int on);
int gv3_rag_flush(void);
int gv3_rag_capture_persona(const char *persona_text, const char *provenance_label);

#endif
