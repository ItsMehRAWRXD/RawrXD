; generated -- structural registry; ABI remains NEEDS_SPEC until proven
OPTION CASEMAP:NONE
.data
PUBLIC GenesisBatchRegistry
GenesisBatchRegistry LABEL QWORD
    DQ OFFSET GreedBudgetFit ; B061 ABI=NEEDS_SPEC
    DQ OFFSET GreedHash ; B062 ABI=NEEDS_SPEC
    DQ OFFSET GreedEqual ; B063 ABI=NEEDS_SPEC
    DQ OFFSET GreedFindId ; B064 ABI=NEEDS_SPEC
    DQ OFFSET GreedSatAdd ; B065 ABI=NEEDS_SPEC
    DQ OFFSET GreedUtility ; B066 ABI=NEEDS_SPEC
    DQ OFFSET GreedDecay ; B067 ABI=NEEDS_SPEC
    DQ OFFSET GreedMinScore ; B068 ABI=NEEDS_SPEC
    DQ OFFSET GreedCompact ; B069 ABI=NEEDS_SPEC
    DQ OFFSET GreedDedupSorted ; B070 ABI=NEEDS_SPEC
    DQ OFFSET GreedConflict ; B071 ABI=NEEDS_SPEC
    DQ OFFSET GreedVarint ; B072 ABI=NEEDS_SPEC
    DQ OFFSET GreedRetention ; B073 ABI=NEEDS_SPEC
    DQ OFFSET GreedThreshold ; B074 ABI=NEEDS_SPEC
    DQ OFFSET GreedRetirementGate ; B075 ABI=NEEDS_SPEC
PUBLIC GenesisBatchRegistryCount
GenesisBatchRegistryCount DD 15
END
