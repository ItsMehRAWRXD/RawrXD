; V3 typed-family registry; unresolved entries are quarantined
OPTION CASEMAP:NONE
.data
PUBLIC GenesisBatchRegistry
GenesisBatchRegistry LABEL QWORD
    DQ OFFSET Genesis_B136_objective ; B136 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B137_ready ; B137 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B138_plan_next ; B138 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B139_budget ; B139 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B140_utility ; B140 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B141_select ; B141 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B142_fusion ; B142 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B143_conflict ; B143 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B144_revise ; B144 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B145_evidence ; B145 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B146_abstain ; B146 FAMILY=LEAF_SCALAR
    DQ 0 ; QUARANTINED
    DQ OFFSET Genesis_B148_verify ; B148 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B149_coverage ; B149 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B150_certify ; B150 FAMILY=LEAF_SCALAR
END
