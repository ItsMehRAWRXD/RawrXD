#pragma once
#include <stdint.h>
#if defined(_MSC_VER)
#define MMABI
#else
#define MMABI __attribute__((ms_abi))
#endif
#ifdef __cplusplus
extern "C" {
#endif
typedef struct GenesisMmModel {
    uint64_t n,h,m;
    float *w1,*w2,*hidden,*dh,*dy,*dx;
} GenesisMmModel;
void MMABI Genesis_MmDense(const float*,const float*,float*,uint64_t,uint64_t);
void MMABI Genesis_MmBackward(float*,const float*,const float*,float*,uint64_t,uint64_t,float);
void MMABI Genesis_MmRelu(float*,uint64_t);
void MMABI Genesis_MmReluGrad(const float*,float*,uint64_t);
float MMABI Genesis_MmError(const float*,const float*,float*,uint64_t);
void MMABI Genesis_MmRun(GenesisMmModel*,const float*,float*);
float MMABI Genesis_MmTrain(GenesisMmModel*,const float*,float*,const float*,float);
int MMABI Genesis_MmEncode(const char*,uint64_t,const char*,uint64_t,float*);
void MMABI Genesis_MmPixels(const uint8_t*,float*,uint64_t);
void MMABI Genesis_MmRaster(const float*,uint8_t*,uint64_t);
int64_t MMABI Genesis_MmCaption(const float*,const char*,uint64_t,char*,uint64_t);
typedef struct GenesisMmTextJob {
 GenesisMmModel *model; const char *text; uint64_t textlen; const char *vocab;
 uint64_t vocabcount; float *x,*y; uint8_t *pixels; uint64_t capacity,w,h,frames;
} GenesisMmTextJob;
typedef struct GenesisMmVisionJob {
 GenesisMmModel *model; const uint8_t *pixels; uint64_t pixelcount; const char *vocab;
 uint64_t vocabcount; float *x,*y; char *caption; uint64_t capacity;
} GenesisMmVisionJob;
int MMABI Genesis_MmFinite(const float*,uint64_t);
int MMABI Genesis_MmTextToImage(GenesisMmTextJob*);
int MMABI Genesis_MmTextToVideo(GenesisMmTextJob*);
int64_t MMABI Genesis_MmVisionToText(GenesisMmVisionJob*);
#ifdef __cplusplus
}
#endif
