; generated -- structural registry; ABI remains NEEDS_SPEC until proven
OPTION CASEMAP:NONE
.data
PUBLIC GenesisBatchRegistry
GenesisBatchRegistry LABEL QWORD
    DQ OFFSET GwsHashBytes ; B016 ABI=NEEDS_SPEC
    DQ OFFSET GwsFirstDifference ; B017 ABI=NEEDS_SPEC
    DQ OFFSET GwsGeneration ; B018 ABI=NEEDS_SPEC
    DQ OFFSET GwsConcept ; B019 ABI=NEEDS_SPEC
    DQ OFFSET GwsDegree ; B020 ABI=NEEDS_SPEC
    DQ OFFSET GwsFindSymbol ; B021 ABI=NEEDS_SPEC
    DQ OFFSET GwsLineCount ; B022 ABI=NEEDS_SPEC
    DQ OFFSET GwsFindByte ; B023 ABI=NEEDS_SPEC
    DQ OFFSET GwsApplyEqualEdit ; B024 ABI=NEEDS_SPEC
    DQ OFFSET GwsMismatchQword ; B025 ABI=NEEDS_SPEC
    DQ OFFSET GwsFindSkill ; B026 ABI=NEEDS_SPEC
    DQ OFFSET GwsIntersectCount ; B027 ABI=NEEDS_SPEC
    DQ OFFSET GwsAllPassed ; B028 ABI=NEEDS_SPEC
    DQ OFFSET GwsCopyCheckpoint ; B029 ABI=NEEDS_SPEC
    DQ OFFSET GwsCountFailures ; B030 ABI=NEEDS_SPEC
PUBLIC GenesisBatchRegistryCount
GenesisBatchRegistryCount DD 15
END
