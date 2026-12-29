; V3 typed-family registry; unresolved entries are quarantined
OPTION CASEMAP:NONE
.data
PUBLIC GenesisBatchRegistry
GenesisBatchRegistry LABEL QWORD
    DQ OFFSET Genesis_B046_gguf_header ; B046 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B047_safetensors_header ; B047 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B048_range_validate ; B048 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B049_shape_product ; B049 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B050_tensor_bytes ; B050 FAMILY=LEAF_BUFFER
    DQ OFFSET Genesis_B051_block_bytes ; B051 FAMILY=LEAF_BUFFER
    DQ OFFSET Genesis_B052_align_offset ; B052 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B053_gguf_string ; B053 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B054_q4_nibble ; B054 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B055_q8_dequant ; B055 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B056_f32_dot ; B056 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B057_f32_energy ; B057 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B058_shard_lookup ; B058 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B059_token_match ; B059 FAMILY=LEAF_BUFFER
    DQ OFFSET Genesis_B060_argmax_f32 ; B060 FAMILY=LEAF_SCALAR
END
