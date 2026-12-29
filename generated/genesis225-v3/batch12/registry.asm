; V3 typed-family registry; unresolved entries are quarantined
OPTION CASEMAP:NONE
.data
PUBLIC GenesisBatchRegistry
GenesisBatchRegistry LABEL QWORD
    DQ OFFSET Genesis_GA016_document_lines ; GA016 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA017_extract_triple ; GA017 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA018_concept_lookup ; GA018 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA019_relation_match ; GA019 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA020_compose ; GA020 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA021_deduction ; GA021 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA022_induction ; GA022 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA023_abduction ; GA023 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA024_causal_delta ; GA024 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA025_counterfactual ; GA025 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA026_math_gcd ; GA026 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA027_analogy ; GA027 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA028_evidence ; GA028 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA029_contradiction ; GA029 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_GA030_acceptance ; GA030 FAMILY=LEAF_SCALAR
END
