; generated -- structural registry; ABI remains NEEDS_SPEC until proven
OPTION CASEMAP:NONE
.data
PUBLIC GenesisBatchRegistry
GenesisBatchRegistry LABEL QWORD
    DQ OFFSET mainCRTStartup ; B016 ABI=NEEDS_SPEC
    DQ OFFSET mainCRTStartup ; B017 ABI=NEEDS_SPEC
    DQ OFFSET mainCRTStartup ; B018 ABI=NEEDS_SPEC
    DQ OFFSET mainCRTStartup ; B019 ABI=NEEDS_SPEC
    DQ OFFSET mainCRTStartup ; B020 ABI=NEEDS_SPEC
    DQ OFFSET mainCRTStartup ; B021 ABI=NEEDS_SPEC
    DQ OFFSET mainCRTStartup ; B022 ABI=NEEDS_SPEC
    DQ 0 ; B023 NEEDS_SPEC
    DQ OFFSET mainCRTStartup ; B024 ABI=NEEDS_SPEC
    DQ 0 ; B025 NEEDS_SPEC
    DQ OFFSET mainCRTStartup ; B026 ABI=NEEDS_SPEC
    DQ OFFSET mainCRTStartup ; B027 ABI=NEEDS_SPEC
    DQ OFFSET mainCRTStartup ; B028 ABI=NEEDS_SPEC
    DQ OFFSET mainCRTStartup ; B029 ABI=NEEDS_SPEC
    DQ OFFSET mainCRTStartup ; B030 ABI=NEEDS_SPEC
PUBLIC GenesisBatchRegistryCount
GenesisBatchRegistryCount DD 15
END
