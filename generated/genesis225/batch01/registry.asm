; generated -- structural registry; ABI remains NEEDS_SPEC until proven
OPTION CASEMAP:NONE
.data
PUBLIC GenesisBatchRegistry
GenesisBatchRegistry LABEL QWORD
    DQ OFFSET mainCRTStartup ; B001 ABI=NEEDS_SPEC
    DQ OFFSET mainCRTStartup ; B002 ABI=NEEDS_SPEC
    DQ OFFSET mainCRTStartup ; B003 ABI=NEEDS_SPEC
    DQ OFFSET mainCRTStartup ; B004 ABI=NEEDS_SPEC
    DQ OFFSET mainCRTStartup ; B005 ABI=NEEDS_SPEC
    DQ OFFSET mainCRTStartup ; B006 ABI=NEEDS_SPEC
    DQ OFFSET mainCRTStartup ; B007 ABI=NEEDS_SPEC
    DQ OFFSET mainCRTStartup ; B008 ABI=NEEDS_SPEC
    DQ 0 ; B009 NEEDS_SPEC
    DQ OFFSET mainCRTStartup ; B010 ABI=NEEDS_SPEC
    DQ OFFSET mainCRTStartup ; B011 ABI=NEEDS_SPEC
    DQ OFFSET mainCRTStartup ; B012 ABI=NEEDS_SPEC
    DQ OFFSET mainCRTStartup ; B013 ABI=NEEDS_SPEC
    DQ OFFSET mainCRTStartup ; B014 ABI=NEEDS_SPEC
    DQ 0 ; B015 NEEDS_SPEC
PUBLIC GenesisBatchRegistryCount
GenesisBatchRegistryCount DD 15
END
