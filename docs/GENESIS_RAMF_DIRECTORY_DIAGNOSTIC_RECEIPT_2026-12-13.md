# RAMF directory diagnostic receipt

Date: 2026-12-13 (America/New_York)

The prior complete directory validator was removed after a native access
violation. This checkpoint intentionally contains only isolated D01–D06
probes; it does not claim full directory validation.

Verified stages:

- D01 native entry and argument preservation
- D02 RAMF header access
- D03 directory base calculation
- D04 first descriptor address calculation
- D05 first descriptor field reads
- D06 single-descriptor range validation

Actual native results:

```text
ML64/CL/LINK_EXIT=0
RUNTIME_EXIT=0
```

The diagnostic uses a valid 12-section-shaped v3 image and executes each stage
in order. D07–D15 remain open; in particular, no sequential traversal or
pairwise overlap implementation is included in this checkpoint.

## D07 sequential traversal

The fixture now populates all twelve descriptor IDs. The native diagnostic
walks each 48-byte descriptor boundary and verifies the expected sequential
IDs without dereferencing payload data.

```text
ML64/CL/LINK_EXIT=0
RUNTIME_EXIT=0
```

D08–D15 remain open.

## D08–D09 identifier validation

The native diagnostic now verifies the complete section inventory (IDs 1–12)
and uses a bounded bitset to reject duplicate identifiers. The harness runs a
complete valid fixture and then mutates one descriptor to create a duplicate.

```text
ML64/CL/LINK_EXIT=0
RUNTIME_EXIT=0
```

D10–D15 remain open.

## D10 record geometry

The fixture now contains nonempty sections with one record and one-byte
stride. Native geometry validation checks nonzero count/stride and exact
`count * stride == byte_length` consistency. A fixture-offset transcription
error was corrected (`0x18`, not decimal `18`, for record count).

```text
ML64/CL/LINK_EXIT=0
RUNTIME_EXIT=0
```

D11–D15 remain open.

## D11–D12 alignment and first overlap

The diagnostic now checks all twelve descriptor offsets for 64-byte alignment
and compares two nonempty half-open ranges. The harness rejects a deliberately
misaligned second section and accepts the deliberate overlap classification.

```text
ML64/CL/LINK_EXIT=0
RUNTIME_EXIT=0
```

D13–D15 remain open.

## D13 complete pair traversal

The diagnostic now executes the triangular `(i,j)` traversal for all twelve
descriptors and verifies exactly 66 unique pairs (`12*11/2`). This checkpoint
establishes traversal coverage; complete per-pair range classification remains
part of integrated validation.

```text
ML64/CL/LINK_EXIT=0
RUNTIME_EXIT=0
```

D14–D15 remain open.

## D14 malformed-directory matrix

The native harness now exercises classified rejection for null/bad-magic input,
zero identifiers, duplicate identifiers and misaligned section offsets, while
retaining the valid and overlap cases. No exception or access violation is
accepted.

```text
ML64/CL/LINK_EXIT=0
RUNTIME_EXIT=0
```

D15 remains open for one integrated header-plus-directory admission entry
point.

## Counter and zero-ID correction

The D07 counter initialization now occurs at the `dg_walk` entry label, with
a separate loop label. D08 and D09 explicitly reject identifier zero before
range/bitset checks. The existing D01–D09 native matrix was rerun:

```text
ML64/CL/LINK_EXIT=0
RUNTIME_EXIT=0
```

D10–D15 remain open and still require nonempty section fixtures.
