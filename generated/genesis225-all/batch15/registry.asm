; generated -- structural registry; ABI remains NEEDS_SPEC until proven
OPTION CASEMAP:NONE
.data
PUBLIC GenesisBatchRegistry
GenesisBatchRegistry LABEL QWORD
    DQ OFFSET Genesis_GA061_context ; GA061 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA062_routing ; GA062 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA063_experience ; GA063 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA064_acquisition ; GA064 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA065_retention ; GA065 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA066_transfer ; GA066 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA067_strategy ; GA067 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA068_algorithm ; GA068 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA069_revision ; GA069 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA070_metacognition ; GA070 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA071_objective ; GA071 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA072_permissions ; GA072 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA073_recovery ; GA073 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA074_benchmark ; GA074 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_GA075_certification ; GA075 ABI=NEEDS_SPEC
PUBLIC GenesisBatchRegistryCount
GenesisBatchRegistryCount DD 15
END
