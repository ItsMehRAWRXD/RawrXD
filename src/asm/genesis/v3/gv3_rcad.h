/* Reverse Content-Addressed Digestion (RCAD) over Ollama model stores and local GGUF shard sets.
   Kernel32 only, zero CRT. Never reads tensor weight payloads and never modifies weights. */
#ifndef GV3_RCAD_H
#define GV3_RCAD_H
#include "gv3.h"

/* Digest an Ollama store (manifests, blobs, nested manifests, cloud configs, Modelfiles, and loose
   GGUF shard sets outside blobs/manifests) using content-addressed deduplication, canonical tokenizer
   identities, and incremental checkpoints. */
int gv3_rcad_digest_store(const wchar_t *mind_root, const char *root_dir, char *report, u32 cap);

#endif
