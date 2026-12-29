; generated -- structural registry; ABI remains NEEDS_SPEC until proven
OPTION CASEMAP:NONE
.data
PUBLIC GenesisBatchRegistry
GenesisBatchRegistry LABEL QWORD
    DQ OFFSET Genesis_GA031_task_missing ; GA031 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA032_ready_task ; GA032 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA033_skill_lookup ; GA033 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA034_compose_masks ; GA034 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA035_emit_hex ; GA035 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA036_identifier_length ; GA036 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA037_first_difference ; GA037 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA038_revision_select ; GA038 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA039_append_bytes ; GA039 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA040_sentence_prefix ; GA040 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA041_sum_u32 ; GA041 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA042_join_words ; GA042 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA043_permission_check ; GA043 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA044_retry_budget ; GA044 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA045_acceptance ; GA045 ABI=NEEDS_SPEC
PUBLIC GenesisBatchRegistryCount
GenesisBatchRegistryCount DD 15
END
