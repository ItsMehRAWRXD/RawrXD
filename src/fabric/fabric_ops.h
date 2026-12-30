#pragma once
// x64 MASM inference operators (fabric_ops.asm). No CRT dependency.
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct FabricAttnHead {
    const float* qh;        // nope + rot
    const float* cache;     // n rows of kvLora + rot
    const uint8_t* kb;      // this head's key projection rows
    const uint8_t* vb;      // this head's value projection rows
    float* qAbs;            // kvLora scratch
    float* acc;             // kvLora scratch
    float* scores;          // n scratch
    float* out;             // vDim
    uint64_t kRow;
    uint64_t vRow;
    uint64_t n;
    uint32_t kType;
    uint32_t vType;
    uint32_t kvLora;
    uint32_t nope;
    uint32_t rot;
    uint32_t vDim;
    uint32_t splitK;        // 1: kb rows are nope long; 0: kb rows are kvLora long
    float scale;
} FabricAttnHead;

typedef struct FabricRouteArgs {
    const float* probs;     // nExpert sigmoid probabilities
    const float* bias;      // nExpert
    float* sel;             // nExpert scratch
    float* groupScore;      // nGroup scratch
    int32_t* idx;           // nUsed
    float* weight;          // nUsed
    uint32_t nExpert;
    uint32_t nUsed;
    uint32_t nGroup;
    uint32_t nGroupUsed;
    uint32_t normalize;
    float scale;
} FabricRouteArgs;

float FabricExp(float x);
void FabricRope(float* v, const float* freq, uint32_t pairs, uint32_t pos, float mul);
void FabricSwiglu(float* gate, const float* up, uint64_t n);
void FabricSigmoid(float* x, uint64_t n);
void FabricAdd(float* y, const float* x, uint64_t n);
void FabricAxpy(float* y, const float* x, float s, uint64_t n);
void FabricZero(float* y, uint64_t n);
int FabricAllFinite(const float* x, uint64_t n);
void FabricAttentionHead(const FabricAttnHead* head);
// Returns 0 when the configuration is invalid.
int FabricRoute(const FabricRouteArgs* args);

#ifdef __cplusplus
}
#endif
