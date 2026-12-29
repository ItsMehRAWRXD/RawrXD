.386
.model flat, stdcall
option casemap:none

PUBLIC Genesis_Query
PUBLIC GenesisConceptLookup

.CODE

; Genesis_Query - Query function
; Returns status in EAX
Genesis_Query PROC
    xor     eax, eax          ; Return 0 (not found / default)
    ret
Genesis_Query ENDP

; GenesisConceptLookup - Concept lookup function
; Returns result in EAX
GenesisConceptLookup PROC
    xor     eax, eax
    ret
GenesisConceptLookup ENDP

END