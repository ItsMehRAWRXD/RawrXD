/* Record behavioral evidence measured from GGUF metadata and tensor payloads. */
#include "gv3_digest.h"

int gv3_behavior_extract(GdRec *r) {
    if (!r) return 0;
    r->cap_observed = 0;
    r->cap_reconstructed = 0;
    if (r->architecture[0]) r->cap_observed++;
    if (r->layers) r->cap_observed++;
    if (r->heads) r->cap_observed++;
    if (r->kv_heads) r->cap_observed++;
    if (r->embd) r->cap_observed++;
    if (r->ctx) r->cap_observed++;
    if (r->vocab) r->cap_observed++;
    if (r->quant[0]) r->cap_observed++;
    if (r->experts) r->cap_observed++;
    if (r->tokenizer[0]) r->cap_observed++;
    if (r->payload_inspected && r->payload_digest[0]) r->cap_observed++;
    if (r->payload_inspected && r->q4_blocks) r->cap_observed++;
    if (r->payload_inspected && r->layers_measured) r->cap_observed++;
    if (r->payload_inspected && r->layer_digest[0]) r->cap_observed++;
    return r->architecture[0] != 0 || r->layers != 0 || r->tensors != 0 || r->payload_inspected;
}
