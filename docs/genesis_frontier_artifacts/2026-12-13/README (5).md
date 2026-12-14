# Genesis native multimodal learning core — FG142/FG157/FG158/FG136 follow-through

This is a working, standalone **trainable baseline**, not a completed general-purpose image generator, video generator, or vision-language model. It extends the prior candidate from class-average retrieval to a two-layer fully trainable feedforward network. All mathematical training and inference, token encoding, raster conversion and label decoding are implemented in x64 assembly, with Microsoft ABI and MASM unwind directives. The three public task entry points are assembly end-to-end over caller-owned buffers. No imported models, external assembly calls, third-party libraries or transformer attention. The C++ test host allocates and initializes weights, constructs controlled fixtures and writes media; it is not part of the intended native engine. There is no standalone Windows CLI, native file decoder/encoder, RAMF integration, or native persistent model loader in this delivery. No repository edits or new roadmap numbers.

## Model

`h = ReLU(W1*x + b1); y = W2*h + b2`. Each dense row stores its bias as the last float. Native backprop uses old weights for the upstream gradient, and applies SGD to both layers. Loss is half the sum of squared errors; gradients are not normalized by output length. The caller chooses an appropriate rate and validates finite inputs. The image model's output is RGB pixels; the video model's output is a fixed length, ordered RGB clip; the vision model's input is normalized RGB pixels and output is a set of vocabulary scores. The text encoder is a case-insensitive ASCII space-separated bag of learned vocabulary words, not a semantic language encoder. Vocabulary entries are caller supplied. No arbitrary natural-language understanding, open-vocabulary labeling, novel scene generalization, temporal latent prediction, photorealism or variable-duration generation is established. Model weights are trained from scratch in the tests, not stored example rasters.

## API and caller contract

`include/genesis_mm.h` defines the Windows x64 ABI. The native static library has no undefined external symbols. Caller supplies valid readable/writable, suitably sized, mutually disjoint memory spans (including weights and scratch) and nonzero dimensions, checks all size multiplications before allocation, initializes weights to finite nonzero random values, and supplies finite input/target/rate. The model struct is 72 bytes, with uint64 dimensions n/h/m and six pointers. W1 has h*(n+1) floats, W2 has m*(h+1) floats, hidden and dH each h floats, dY m floats, dX n floats. Scratch and model are not safe for concurrent mutation. Float arithmetic uses SSE scalar instructions and caller floating-point environment. The training API does not validate arbitrary pointer ranges or guarantee finite post-update weights. A production admission layer must enforce bounds, numeric limits, and rollback on invalid training updates. The caller must not pass untrusted memory pointers or overlapping spans.

- `Genesis_MmTrain`: full native forward/backward SGD, returns pre-update loss, output y before update.
- `Genesis_MmRun`: native inference.
- `Genesis_MmTextToImage`: model input size equals vocab count; output equals 3*w*h bytes, frames=1. `Genesis_MmTextToVideo`: same, with 3*w*h*frames bytes. Each requires x/y float scratch at model n/m, respectively. Dimensions are checked (1..4096 each, frames 1..1024), but these are structural maxima, not feasible memory/quality guarantees. Capacity checked before generation. Unknown tokens fail; nonfinite predictions fail. Pixels written only on success. Model sizes/pointers and allocation lengths remain trusted caller inputs. Empty all-space prompt is encoded as zero features; host should reject it if undesired.
- `Genesis_MmVisionToText`: normalized byte input count equals model n, vocabulary count equals model m. Caption scores >= 0.5 are emitted in vocabulary order; output is NUL-terminated on success. Zero is abstention; -1 is invalid input/capacity (discard partial caption on failure). This is a multilabel caption baseline, not sentence generation. Vocab slots are distinct nonempty, lowercase ASCII words of up to 31 bytes, NUL-padded to 32 bytes. All job structs use 64-bit fields and pointers.
- Text-to-image/video outputs raw packed RGB8, frame-major for video. Timing, media metadata and native file I/O are caller responsibilities. The reference tests write PPM and grayscale Y4M (derived from the RGB sequence), independently inspected with ffprobe.

## Reproduce

Linux x86-64 (executed, translated instructions retain Microsoft ABI, not ML64 or Windows unwind verification):

```
python3 local/translate_masm.py
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_ASM_COMPILER=clang
cmake --build build
ctest --test-dir build -V --output-on-failure
```

Windows x64 Native Tools command prompt (not executed here):

```
cmake -S . -B build-win -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build-win
ctest --test-dir build-win -V --output-on-failure
```

For zero-CRT embedding, assemble `native/genesis_mm.asm` with `ml64 /c /Fo genesis_mm.obj native\genesis_mm.asm` and link only that object with the existing native engine. CMake uses a C++ test executable; that executable is not zero-CRT. The Linux translator removes Windows-specific unwind directives and emits equivalent Intel instructions. ASan/UBSan instrument the C++ test host, not raw assembly instructions; they are not proof of assembly memory safety. No physical GPU or Windows acceptance claimed.

## Acceptance results

Release 5/5, sanitizer-host 5/5. 1000 randomized dense forward/backward trials, 32 finite-difference parameter checks, 256 exact pixel round trips; native task wrappers tested for known prompts, insufficient output capacity and unknown words. Actual 8x8 RGB output, four-frame 8x8 grayscale 12 fps Y4M output. Vision labels: 0/4 untrained, 4/4 trained on held-out brightness/position variants of controlled synthetic scenes. No independent real image dataset.

Training-domain MSE (mean squared error over normalized channels): image 0.0285024 -> 2.5874e-12; video 0.0287785 -> 7.22371e-05. These are four trained conditions, not generalization. The held-out color/side combination was worse after training: image 0.0300961 -> 0.0439778; video 0.0296798 -> 0.0317625. This is an explicit failed generalization experiment, not a passing gate. No general-purpose claim or production promotion.

## Required closure

Before calling these completed general-purpose engines, replace the fixed-resolution dense baseline with learned spatial and temporal architectures (e.g. convolutional encoder/decoder, recurrent temporal latent dynamics and non-transformer language encoder/decoder), train on broad licensed paired media corpora, establish held-out semantic/compositional and temporal performance, integrate canonical RAMF and native resource admission, test Windows ML64/PE unwind, and execute authoritative RawrXD CTest. Existing candidate formats and symbols must be reconciled with Genesis and Deep2. `PROMOTE=0`, `RELEASE=HELD`.
