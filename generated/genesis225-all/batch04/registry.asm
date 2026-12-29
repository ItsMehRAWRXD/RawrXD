; generated -- structural registry; ABI remains NEEDS_SPEC until proven
OPTION CASEMAP:NONE
.data
PUBLIC GenesisBatchRegistry
GenesisBatchRegistry LABEL QWORD
    DQ OFFSET Genesis_B046_gguf_header ; B046 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B047_safetensors_header ; B047 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B048_range_validate ; B048 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B049_shape_product ; B049 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B050_tensor_bytes ; B050 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B051_block_bytes ; B051 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B052_align_offset ; B052 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B053_gguf_string ; B053 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B054_q4_nibble ; B054 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B055_q8_dequant ; B055 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B056_f32_dot ; B056 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B057_f32_energy ; B057 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B058_shard_lookup ; B058 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B059_token_match ; B059 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B060_argmax_f32 ; B060 ABI=NEEDS_SPEC
PUBLIC GenesisBatchRegistryCount
GenesisBatchRegistryCount DD 15
END
