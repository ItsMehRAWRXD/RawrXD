; generated -- structural registry; ABI remains NEEDS_SPEC until proven
OPTION CASEMAP:NONE
.data
PUBLIC GenesisBatchRegistry
GenesisBatchRegistry LABEL QWORD
    DQ OFFSET Genesis_B136_objective ; B136 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B137_ready ; B137 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B138_plan_next ; B138 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B139_budget ; B139 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B140_utility ; B140 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B141_select ; B141 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B142_fusion ; B142 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B143_conflict ; B143 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B144_revise ; B144 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B145_evidence ; B145 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B146_abstain ; B146 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B147_invoke_plan ; B147 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B148_verify ; B148 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B149_coverage ; B149 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B150_certify ; B150 ABI=NEEDS_SPEC
PUBLIC GenesisBatchRegistryCount
GenesisBatchRegistryCount DD 15
END
