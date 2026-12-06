# REAP physical-layout regression

The `reap_layout_overflow_regression` executable exercises the arithmetic helpers
used by the transformed GGUF writer without requiring a model download or GPU.

## Coverage

- Supported GGML type-to-block geometry, including rejection of unsupported types.
- Scalar and block-quantized packed-byte calculations.
- Multidimensional row packing and invalid dimensions.
- Checked dimension products and final physical-size arithmetic.
- Power-of-two alignment sweeps, inter-tensor padding, and mixed tensor types.
- Empty layouts and extreme valid alignment values.

## Build and run

Configure with `RAWRXD_BUILD_TESTS=ON`, build the
`reap_layout_overflow_regression` target, then run:

```sh
ctest --test-dir <build-directory> -R '^reap_layout_overflow_regression$' --output-on-failure
```

This test is a deterministic CPU-side arithmetic regression. It does not certify
GGUF model transformation, native Windows integration, Vulkan execution, or
end-to-end model quality. Those require their separate integration and runtime
acceptance runs.
