; generated -- structural registry; ABI remains NEEDS_SPEC until proven
OPTION CASEMAP:NONE
.data
PUBLIC GenesisBatchRegistry
GenesisBatchRegistry LABEL QWORD
    DQ OFFSET Genesis_GA001_token_span ; GA001 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA002_input_validate ; GA002 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA003_intent_lookup ; GA003 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA004_sentence_append ; GA004 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA005_context_score ; GA005 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA006_turn_append ; GA006 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA007_reference_latest ; GA007 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA008_memory_checksum ; GA008 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA009_preference_update ; GA009 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA010_clarification_gate ; GA010 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA011_relevance_overlap ; GA011 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA012_depth_budget ; GA012 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA013_ascii_case ; GA013 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA014_revision_select ; GA014 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA015_acceptance_mask ; GA015 ABI=NEEDS_SPEC
PUBLIC GenesisBatchRegistryCount
GenesisBatchRegistryCount DD 15
END
