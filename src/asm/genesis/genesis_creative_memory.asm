; ==============================================================================
; genesis_creative_memory.asm — Reusable Creative Knowledge
; Records how often each object kind has been drawn in this process.
; ==============================================================================

INCLUDE genesis_g19.inc
INCLUDE genesis_creative.inc

.DATA?
ALIGN 8
g_CreativeMemUses   DD OBJECT_MAX DUP(?)
g_CreativeMemColor  DD OBJECT_MAX DUP(?)

.CODE

; Genesis_CreativeMemStoreObject: RCX = pCtx, RDX = pSceneObject -> EAX = status
PUBLIC Genesis_CreativeMemStoreObject
Genesis_CreativeMemStoreObject PROC
    mov     eax, CR_ERR_ARGS
    test    rcx, rcx
    jz      cm_ret
    test    rdx, rdx
    jz      cm_ret
    mov     r8d, [rdx].SCENE_OBJECT.kind
    test    r8d, r8d
    jz      cm_ret
    cmp     r8d, OBJECT_MAX
    jae     cm_ret
    lea     r9, g_CreativeMemUses
    inc     DWORD PTR [r9 + r8*4]
    mov     ecx, [rdx].SCENE_OBJECT.color
    lea     r9, g_CreativeMemColor
    mov     DWORD PTR [r9 + r8*4], ecx
    xor     eax, eax
cm_ret:
    ret
Genesis_CreativeMemStoreObject ENDP

; Genesis_CreativeMemLookupObject: RCX = pCtx, EDX = kind
; -> EAX = 1 if the kind has a builder, 0 otherwise
PUBLIC Genesis_CreativeMemLookupObject
Genesis_CreativeMemLookupObject PROC
    xor     eax, eax
    test    rcx, rcx
    jz      cml_ret
    test    edx, edx
    jz      cml_ret
    cmp     edx, OBJECT_MAX
    setb    al
cml_ret:
    ret
Genesis_CreativeMemLookupObject ENDP

; Genesis_CreativeMemUses: RCX = pCtx, EDX = kind -> EAX = times stored
PUBLIC Genesis_CreativeMemUses
Genesis_CreativeMemUses PROC
    xor     eax, eax
    test    rcx, rcx
    jz      cmu_ret
    cmp     edx, OBJECT_MAX
    jae     cmu_ret
    mov     edx, edx
    lea     r8, g_CreativeMemUses
    mov     eax, DWORD PTR [r8 + rdx*4]
cmu_ret:
    ret
Genesis_CreativeMemUses ENDP

END
