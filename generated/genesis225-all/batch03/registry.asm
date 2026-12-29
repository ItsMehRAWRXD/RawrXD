; generated -- structural registry; ABI remains NEEDS_SPEC until proven
OPTION CASEMAP:NONE
.data
PUBLIC GenesisBatchRegistry
GenesisBatchRegistry LABEL QWORD
    DQ OFFSET G3_EvidenceUpdate ; B031 ABI=NEEDS_SPEC
    DQ OFFSET G3_Confidence ; B032 ABI=NEEDS_SPEC
    DQ OFFSET G3_Counterexample ; B033 ABI=NEEDS_SPEC
    DQ OFFSET G3_CandidateScore ; B034 ABI=NEEDS_SPEC
    DQ OFFSET G3_SelectCandidate ; B035 ABI=NEEDS_SPEC
    DQ OFFSET G3_ComposeUnary ; B036 ABI=NEEDS_SPEC
    DQ OFFSET G3_RuleMatch ; B037 ABI=NEEDS_SPEC
    DQ OFFSET G3_FactInsert ; B038 ABI=NEEDS_SPEC
    DQ OFFSET G3_RelationJoin ; B039 ABI=NEEDS_SPEC
    DQ OFFSET G3_Abstain ; B040 ABI=NEEDS_SPEC
    DQ OFFSET G3_Revise ; B041 ABI=NEEDS_SPEC
    DQ OFFSET G3_CommonMask ; B042 ABI=NEEDS_SPEC
    DQ OFFSET G3_RateDifference ; B043 ABI=NEEDS_SPEC
    DQ OFFSET G3_TransferCount ; B044 ABI=NEEDS_SPEC
    DQ OFFSET G3_Acceptance ; B045 ABI=NEEDS_SPEC
PUBLIC GenesisBatchRegistryCount
GenesisBatchRegistryCount DD 15
END
