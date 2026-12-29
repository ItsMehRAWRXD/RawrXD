; generated -- structural registry; ABI remains NEEDS_SPEC until proven
OPTION CASEMAP:NONE
.data
PUBLIC GenesisBatchRegistry
GenesisBatchRegistry LABEL QWORD
    DQ OFFSET Genesis_B121_integrate ; B121 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B122_gravity ; B122 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B123_aabb ; B123 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B124_distance ; B124 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B125_clamp ; B125 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B126_input ; B126 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B127_cooldown ; B127 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B128_health ; B128 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B129_rng ; B129 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B130_entity_find ; B130 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B131_event_push ; B131 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B132_capability ; B132 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B133_descriptor ; B133 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B134_invoke ; B134 ABI=NEEDS_SPEC
    DQ OFFSET Genesis_B135_compose ; B135 ABI=NEEDS_SPEC
PUBLIC GenesisBatchRegistryCount
GenesisBatchRegistryCount DD 15
END
