/* Merge a later digest into an earlier family record without double-counting bytes. */
#include "gv3_digest.h"

int gv3_knowledge_merge(GdRec *dst, const GdRec *src) {
    if (!dst || !src) return 0;
    if (!dst->architecture[0] && src->architecture[0]) {
        u32 i; for (i = 0; src->architecture[i] && i + 1 < GD_ARCH; i++) dst->architecture[i] = src->architecture[i];
        dst->architecture[i] = 0;
    }
    dst->facts += src->facts;
    dst->rules += src->rules;
    dst->procedures += src->procedures;
    dst->exceptions += src->exceptions;
    dst->cap_observed += src->cap_observed;
    dst->cap_unresolved += src->cap_unresolved;
    if (!src->duplicate) dst->unique_bytes += src->unique_bytes ? src->unique_bytes : src->bytes;
    else dst->duplicate_bytes += src->duplicate_bytes ? src->duplicate_bytes : src->bytes;
    dst->bytes += src->bytes;
    dst->n_embed += src->n_embed;
    dst->n_attn += src->n_attn;
    dst->n_ffn += src->n_ffn;
    dst->n_moe += src->n_moe;
    dst->n_norm += src->n_norm;
    dst->n_out += src->n_out;
    dst->n_vision += src->n_vision;
    dst->n_other += src->n_other;
    dst->payload_bytes += src->payload_bytes;
    dst->q4_blocks += src->q4_blocks;
    dst->payload_tensors += src->payload_tensors;
    dst->layers_measured += src->layers_measured;
    dst->q4_nibbles += src->q4_nibbles;
    dst->q4_zero_weight_nibbles += src->q4_zero_weight_nibbles;
    if (src->payload_inspected) dst->payload_inspected = 1;
    return 1;
}
