; V3 typed-family registry; unresolved entries are quarantined
OPTION CASEMAP:NONE
.data
PUBLIC GenesisBatchRegistry
GenesisBatchRegistry LABEL QWORD
    DQ OFFSET Genesis_GA001_token_span ; GA001 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA002_input_validate ; GA002 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA003_intent_lookup ; GA003 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA004_sentence_append ; GA004 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA005_context_score ; GA005 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA006_turn_append ; GA006 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA007_reference_latest ; GA007 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA008_memory_checksum ; GA008 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA009_preference_update ; GA009 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA010_clarification_gate ; GA010 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA011_relevance_overlap ; GA011 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA012_depth_budget ; GA012 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA013_ascii_case ; GA013 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA014_revision_select ; GA014 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA015_acceptance_mask ; GA015 FAMILY=LEAF_SCALAR
END
