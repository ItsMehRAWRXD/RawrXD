; generated -- structural registry; ABI remains NEEDS_SPEC until proven
OPTION CASEMAP:NONE
.data
PUBLIC GenesisBatchRegistry
GenesisBatchRegistry LABEL QWORD
    DQ OFFSET Genesis_GA016_document_lines ; GA016 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA017_extract_triple ; GA017 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA018_concept_lookup ; GA018 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA019_relation_match ; GA019 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA020_compose ; GA020 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA021_deduction ; GA021 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA022_induction ; GA022 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA023_abduction ; GA023 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA024_causal_delta ; GA024 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA025_counterfactual ; GA025 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA026_math_gcd ; GA026 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA027_analogy ; GA027 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA028_evidence ; GA028 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA029_contradiction ; GA029 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA030_acceptance ; GA030 ABI=NEEDS_SPEC
PUBLIC GenesisBatchRegistryCount
GenesisBatchRegistryCount DD 15
END
