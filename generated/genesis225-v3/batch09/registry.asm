; V3 typed-family registry; unresolved entries are quarantined
OPTION CASEMAP:NONE
.data
PUBLIC GenesisBatchRegistry
GenesisBatchRegistry LABEL QWORD
    DQ OFFSET Genesis_B121_integrate ; B121 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B122_gravity ; B122 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B123_aabb ; B123 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B124_distance ; B124 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B125_clamp ; B125 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B126_input ; B126 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B127_cooldown ; B127 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B128_health ; B128 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B129_rng ; B129 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B130_entity_find ; B130 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B131_event_push ; B131 FAMILY=LEAF_BUFFER
    DQ OFFSET Genesis_B132_capability ; B132 FAMILY=LEAF_SCALAR
    DQ OFFSET Genesis_B133_descriptor ; B133 FAMILY=LEAF_BUFFER
    DQ OFFSET Genesis_B134_invoke ; B134 FAMILY=LEAF_SCALAR
    DQ 0 ; QUARANTINED
END
