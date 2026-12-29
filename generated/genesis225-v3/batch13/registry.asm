; V3 typed-family registry; unresolved entries are quarantined
OPTION CASEMAP:NONE
.data
PUBLIC GenesisBatchRegistry
GenesisBatchRegistry LABEL QWORD
    DQ OFFSET Genesis_GA031_task_missing ; GA031 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA032_ready_task ; GA032 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA033_skill_lookup ; GA033 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA034_compose_masks ; GA034 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA035_emit_hex ; GA035 FAMILY=LEAF_BUFFER
    DQ OFFSET Genesis_GA036_identifier_length ; GA036 FAMILY=LEAF_BUFFER
    DQ OFFSET Genesis_GA037_first_difference ; GA037 FAMILY=LEAF_BUFFER
    DQ OFFSET Genesis_GA038_revision_select ; GA038 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA039_append_bytes ; GA039 FAMILY=LEAF_BUFFER
    DQ OFFSET Genesis_GA040_sentence_prefix ; GA040 FAMILY=LEAF_BUFFER
    DQ OFFSET Genesis_GA041_sum_u32 ; GA041 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA042_join_words ; GA042 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA043_permission_check ; GA043 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA044_retry_budget ; GA044 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA045_acceptance ; GA045 FAMILY=LEAF_SCALAR
END
