; Fixed-width creative property validation. No persistence side effects.
INCLUDE genesis_g19.inc
.DATA
ALIGN 8
g_CreativePropertyCount DD 0
g_CreativePropertyArena CREATIVE_PROPERTY_REC 16 DUP(<> )
.CODE

; RCX=entity, RDX=property, R8=value type, R9=value0 -> EAX=status.
; Bounded in-memory acquisition; persistence is intentionally a separate gate.
Genesis_CreativePropertyAcquire PROC FRAME
    .ENDPROLOG
    cmp g_CreativePropertyCount,16
    jae cpa_full
    mov eax,g_CreativePropertyCount
    imul eax,SIZEOF CREATIVE_PROPERTY_REC
    lea r10,g_CreativePropertyArena
    add r10,rax
    mov [r10].CREATIVE_PROPERTY_REC.EntityId,ecx
    mov [r10].CREATIVE_PROPERTY_REC.PropertyId,edx
    mov [r10].CREATIVE_PROPERTY_REC.ValueType,r8d
    mov [r10].CREATIVE_PROPERTY_REC.Value0,r9
    mov dword ptr [r10].CREATIVE_PROPERTY_REC.ProvenanceId,0
    mov dword ptr [r10].CREATIVE_PROPERTY_REC.Confidence,100
    inc g_CreativePropertyCount
    xor eax,eax
    ret
cpa_full:
    mov eax,GEN_ERR_CAPACITY
    ret
Genesis_CreativePropertyAcquire ENDP

; RCX=entity, RDX=property -> RAX=record pointer or zero.
Genesis_CreativePropertyLookup PROC FRAME
    .ENDPROLOG
    xor r8d,r8d
cpl_loop:
    cmp r8d,g_CreativePropertyCount
    jae cpl_none
    mov eax,r8d
    imul eax,SIZEOF CREATIVE_PROPERTY_REC
    lea r9,g_CreativePropertyArena
    add r9,rax
    cmp [r9].CREATIVE_PROPERTY_REC.EntityId,ecx
    jne cpl_next
    cmp [r9].CREATIVE_PROPERTY_REC.PropertyId,edx
    je cpl_found
cpl_next:
    inc r8d
    jmp cpl_loop
cpl_found:
    mov rax,r9
    ret
cpl_none:
    xor eax,eax
    ret
Genesis_CreativePropertyLookup ENDP

; RCX=entity. Returns RAX=RGBA/value0 for the color property, or zero if absent.
; The caller can distinguish absence from black through the carry flag contract:
; CF=1 absent, CF=0 present. No default substitution occurs here.
Genesis_CreativePropertyResolveColor PROC FRAME
    sub rsp,28h
    .ALLOCSTACK 28h
    .ENDPROLOG
    mov edx,CREATIVE_PROP_COLOR
    call Genesis_CreativePropertyLookup
    add rsp,28h
    test rax,rax
    jz cprc_absent
    mov rax,[rax].CREATIVE_PROPERTY_REC.Value0
    clc
    ret
cprc_absent:
    xor eax,eax
    stc
    ret
Genesis_CreativePropertyResolveColor ENDP

; Reset the property arena to empty state. Idempotent.
; Returns EAX=1.
Genesis_CreativePropertyReset PROC FRAME
    .ENDPROLOG
    mov DWORD PTR [g_CreativePropertyCount], 0
    mov eax, 1
    ret
Genesis_CreativePropertyReset ENDP

Genesis_CreativeSectionValidateHeader PROC FRAME
    .ENDPROLOG
    test rcx,rcx
    jz csh_bad
    cmp dword ptr [rcx].CREATIVE_SECTION_HDR.SchemaVersion,CREATIVE_SECTION_SCHEMA_V1
    jne csh_bad
    cmp dword ptr [rcx].CREATIVE_SECTION_HDR.RecordStride,SIZEOF CREATIVE_PROPERTY_REC
    jne csh_bad
    mov rax,[rcx].CREATIVE_SECTION_HDR.RecordCount
    cmp rax,rdx
    ja csh_bad
    mov r8,[rcx].CREATIVE_SECTION_HDR.RecordCount
    imul r8,SIZEOF CREATIVE_PROPERTY_REC
    add r8,SIZEOF CREATIVE_SECTION_HDR
    jc csh_bad
    cmp r8,[rcx].CREATIVE_SECTION_HDR.PayloadBytes
    jne csh_bad
    xor eax,eax
    ret
csh_bad:
    mov eax,GEN_ERR_CORRUPT
    ret
Genesis_CreativeSectionValidateHeader ENDP

Genesis_CreativeSectionMeasure PROC FRAME
    .ENDPROLOG
    mov eax,g_CreativePropertyCount
    imul eax,SIZEOF CREATIVE_PROPERTY_REC
    add eax,SIZEOF CREATIVE_SECTION_HDR
    ret
Genesis_CreativeSectionMeasure ENDP

; ECX=record count. EAX=section bytes or GEN_ERR_CAPACITY.
Genesis_CreativeSectionMeasureCount PROC FRAME
    .ENDPROLOG
    cmp ecx,16
    ja csmc_bad
    mov eax,ecx
    imul eax,SIZEOF CREATIVE_PROPERTY_REC
    add eax,SIZEOF CREATIVE_SECTION_HDR
    ret
csmc_bad:
    mov eax,GEN_ERR_CAPACITY
    ret
Genesis_CreativeSectionMeasureCount ENDP

; RCX=version, RDX=creative section bytes.
; EAX=directory bytes, ECX=aligned payload base, EDX=creative offset.
; Returns GEN_ERR_* in EAX on invalid input.
Genesis_RamfV4DirectoryGeometry PROC FRAME
    .ENDPROLOG
    cmp ecx,RAMF_VERSION_V4
    jne rvg_bad
    cmp rdx,1056
    ja rvg_bad
    mov r8d,RAMF_HEADER_SIZE + (RAMF_SECTION_COUNT_V4 * RAMF_SECTION_DESC_SIZE)
    mov eax,r8d
    add eax,63
    jc rvg_bad
    and eax,0FFFFFFC0h
    mov r9d,eax
    add r9,rdx
    jc rvg_bad
    mov ecx,eax
    mov edx,eax
    mov eax,RAMF_SECTION_COUNT_V4 * RAMF_SECTION_DESC_SIZE
    ret
rvg_bad:
    mov eax,GEN_ERR_CORRUPT
    ret
Genesis_RamfV4DirectoryGeometry ENDP

; RCX=destination descriptors[7], RDX=lengths[7] DWORD, R8=image capacity.
; Builds into a private staging area and publishes only after all checks pass.
Genesis_RamfV4BuildDirectory PROC FRAME
    push rbx
    .PUSHREG rbx
    push rsi
    .PUSHREG rsi
    push rdi
    .PUSHREG rdi
    sub rsp,180h
    .ALLOCSTACK 180h
    .ENDPROLOG
    mov rbx,rcx
    mov rsi,rdx
    mov rdi,r8
    mov eax,RAMF_HEADER_SIZE + (RAMF_SECTION_COUNT_V4 * RAMF_SECTION_DESC_SIZE)
    add eax,63
    jc rvbd_bad
    and eax,0FFFFFFC0h
    mov [rsp+170h],eax
    xor r9d,r9d
rvbd_loop:
    cmp r9d,RAMF_SECTION_COUNT_V4
    jae rvbd_publish
    mov eax,r9d
    imul eax,RAMF_SECTION_DESC_SIZE
    lea r10,[rsp+20h]
    add r10,rax
    mov edx,DWORD PTR [rsi+r9*4]
    mov [r10].RAMF_SEC_DESC.sec_id,r9d
    inc DWORD PTR [r10].RAMF_SEC_DESC.sec_id
    mov eax,[rsp+170h]
    mov [r10].RAMF_SEC_DESC.file_offset,rax
    mov [r10].RAMF_SEC_DESC.byte_length,rdx
    mov dword ptr [r10].RAMF_SEC_DESC.record_count,0
    mov dword ptr [r10].RAMF_SEC_DESC.record_stride,0
    add eax,edx
    jc rvbd_bad
    cmp rax,rdi
    ja rvbd_bad
    mov [rsp+170h],eax
    inc r9d
    jmp rvbd_loop
rvbd_publish:
    lea rsi,[rsp+20h]
    mov rdi,rbx
    mov ecx,RAMF_SECTION_COUNT_V4 * RAMF_SECTION_DESC_SIZE / 8
    rep movsq
    xor eax,eax
    jmp rvbd_done
rvbd_bad:
    mov eax,GEN_ERR_CORRUPT
rvbd_done:
    add rsp,180h
    pop rdi
    pop rsi
    pop rbx
    ret
Genesis_RamfV4BuildDirectory ENDP

; RCX=image base, RDX=image capacity, R8=section offset.
; Places the codec payload at the designated section region.
Genesis_RamfV4SerializeCreativeSection PROC FRAME
    push rbx
    .PUSHREG rbx
    push rsi
    .PUSHREG rsi
    push rdi
    .PUSHREG rdi
    sub rsp,30h
    .ALLOCSTACK 30h
    .ENDPROLOG
    mov rbx,rcx
    mov rsi,rdx
    mov rdi,r8
    call Genesis_CreativeSectionMeasure
    mov r9,rax
    mov rax,rdi
    add rax,r9
    jc rscs_bad
    cmp rax,rsi
    ja rscs_bad
    add rbx,rdi
    mov rcx,rbx
    mov rdx,r9
    call Genesis_CreativeSectionSerialize
    mov r9d,eax
    xor eax,eax
    jmp rscs_done
rscs_bad:
    mov eax,GEN_ERR_CAPACITY
rscs_done:
    add rsp,30h
    pop rdi
    pop rsi
    pop rbx
    ret
Genesis_RamfV4SerializeCreativeSection ENDP

; RCX=creative section bytes, RDX=length. Returns existing RAMF CRC64/XZ.
Genesis_CreativeSectionComputeCrc PROC
    test rcx,rcx
    jz csc_bad
    jmp GenesisCrc64_Compute
csc_bad:
    xor eax,eax
    ret
Genesis_CreativeSectionComputeCrc ENDP

; RCX=descriptors[7], RDX=image bytes, R8=payload base.
Genesis_RamfV4ValidateDirectory PROC FRAME
    push rbx
    .PUSHREG rbx
    push rsi
    .PUSHREG rsi
    .ENDPROLOG
    mov rbx,rcx
    mov rsi,rdx
    xor r9d,r9d
    xor r10d,r10d
rvld_loop:
    cmp r9d,RAMF_SECTION_COUNT_V4
    jae rvld_ok
    mov eax,r9d
    imul eax,RAMF_SECTION_DESC_SIZE
    lea rcx,[rbx+rax]
    mov rax,[rcx].RAMF_SEC_DESC.file_offset
    mov r11,[rcx].RAMF_SEC_DESC.byte_length
    cmp rax,r8
    jb rvld_bad
    add rax,r11
    jc rvld_bad
    cmp rax,rsi
    ja rvld_bad
    cmp r9d,0
    je rvld_next
    cmp [rcx].RAMF_SEC_DESC.file_offset,r10
    jb rvld_bad
rvld_next:
    mov r10,rax
    inc r9d
    jmp rvld_loop
rvld_ok:
    xor eax,eax
    jmp rvld_done
rvld_bad:
    mov eax,GEN_ERR_CORRUPT
rvld_done:
    pop rsi
    pop rbx
    ret
Genesis_RamfV4ValidateDirectory ENDP

; RCX=destination, RDX=capacity. Returns bytes or GEN_ERR_*.
Genesis_CreativeSectionSerialize PROC FRAME
    push rbx
    .PUSHREG rbx
    push rsi
    .PUSHREG rsi
    push rdi
    .PUSHREG rdi
    sub rsp,20h
    .ALLOCSTACK 20h
    .ENDPROLOG
    mov rbx,rcx
    test rbx,rbx
    jz css_bad
    call Genesis_CreativeSectionMeasure
    cmp rdx,rax
    jb css_bad
    mov dword ptr [rbx].CREATIVE_SECTION_HDR.SchemaVersion,CREATIVE_SECTION_SCHEMA_V1
    mov dword ptr [rbx].CREATIVE_SECTION_HDR.RecordStride,SIZEOF CREATIVE_PROPERTY_REC
    mov eax,g_CreativePropertyCount
    mov qword ptr [rbx].CREATIVE_SECTION_HDR.RecordCount,rax
    imul rax,SIZEOF CREATIVE_PROPERTY_REC
    add rax,SIZEOF CREATIVE_SECTION_HDR
    mov qword ptr [rbx].CREATIVE_SECTION_HDR.PayloadBytes,rax
    mov dword ptr [rbx].CREATIVE_SECTION_HDR.SectionFlags,0
    mov dword ptr [rbx].CREATIVE_SECTION_HDR.Reserved,0
    lea rsi,g_CreativePropertyArena
    lea rdi,[rbx+SIZEOF CREATIVE_SECTION_HDR]
    mov ecx,g_CreativePropertyCount
    imul ecx,SIZEOF CREATIVE_PROPERTY_REC
    rep movsb
    mov eax,dword ptr [rbx].CREATIVE_SECTION_HDR.PayloadBytes
    add rsp,20h
    pop rdi
    pop rsi
    pop rbx
    ret
css_bad:
    mov eax,GEN_ERR_CAPACITY
    add rsp,20h
    pop rdi
    pop rsi
    pop rbx
    ret
Genesis_CreativeSectionSerialize ENDP

; RCX=source, RDX=bytes. Validates fully before replacing the arena.
Genesis_CreativeSectionDeserialize PROC FRAME
    push rbx
    .PUSHREG rbx
    push rsi
    .PUSHREG rsi
    push rdi
    .PUSHREG rdi
    sub rsp,20h
    .ALLOCSTACK 20h
    .ENDPROLOG
    mov rbx,rcx
    test rbx,rbx
    jz csd_bad
    cmp rdx,SIZEOF CREATIVE_SECTION_HDR
    jb csd_bad
    mov rsi,rdx
    mov rcx,rbx
    mov rdx,16
    call Genesis_CreativeSectionValidateHeader
    test eax,eax
    jnz csd_bad
    mov rax,[rbx].CREATIVE_SECTION_HDR.PayloadBytes
    cmp rax,rsi
    jne csd_bad
    mov rax,[rbx].CREATIVE_SECTION_HDR.RecordCount
    mov g_CreativePropertyCount,eax
    lea rsi,[rbx+SIZEOF CREATIVE_SECTION_HDR]
    lea rdi,g_CreativePropertyArena
    mov ecx,eax
    imul ecx,SIZEOF CREATIVE_PROPERTY_REC
    rep movsb
    xor eax,eax
    add rsp,20h
    pop rdi
    pop rsi
    pop rbx
    ret
csd_bad:
    mov eax,GEN_ERR_CORRUPT
    add rsp,20h
    pop rdi
    pop rsi
    pop rbx
    ret
Genesis_CreativeSectionDeserialize ENDP

; RCX=version. Returns EAX=section count, EDX=descriptor bytes, ECX=payload base.
; This is a contract query only; existing v2/v3 persistence remains unchanged.
Genesis_RamfVersionContract PROC FRAME
    .ENDPROLOG
    cmp ecx,RAMF_VERSION_V2
    je rvc_legacy
    cmp ecx,RAMF_VERSION_V3
    je rvc_legacy
    cmp ecx,RAMF_VERSION_V4
    je rvc_extended
    mov eax,GEN_ERR_VERSION
    ret
rvc_legacy:
    mov eax,RAMF_SECTION_COUNT_V2V3
    mov edx,RAMF_SECTION_DESC_SIZE
    mov ecx,(RAMF_HEADER_SIZE + (RAMF_SECTION_COUNT_V2V3 * RAMF_SECTION_DESC_SIZE) + 63) AND 0FFFFFFC0h
    ret
rvc_extended:
    mov eax,RAMF_SECTION_COUNT_V4
    mov edx,RAMF_SECTION_DESC_SIZE
    mov ecx,(RAMF_HEADER_SIZE + (RAMF_SECTION_COUNT_V4 * RAMF_SECTION_DESC_SIZE) + 63) AND 0FFFFFFC0h
    ret
Genesis_RamfVersionContract ENDP

; ECX=version, EDX=declared section count. EAX=0 success / error; CF=1 reject.
Genesis_RamfExpectedSections PROC FRAME
    .ENDPROLOG
    cmp ecx,RAMF_VERSION_V2
    je rv_expected6
    cmp ecx,RAMF_VERSION_V3
    je rv_expected6
    cmp ecx,RAMF_VERSION_V4
    je rv_expected7
    mov eax,GEN_ERR_VERSION
    stc
    ret
rv_expected6:
    cmp edx,6
    jne rv_bad_count
    xor eax,eax
    clc
    ret
rv_expected7:
    cmp edx,7
    jne rv_bad_count
    xor eax,eax
    clc
    ret
rv_bad_count:
    mov eax,GEN_ERR_VERSION
    stc
    ret
Genesis_RamfExpectedSections ENDP
Genesis_CreativePropertyValidate PROC FRAME
    .ENDPROLOG
    ; RCX=property, RDX=concept_count, R8=provenance_count
    test rcx,rcx
    jz cpv_bad
    cmp dword ptr [rcx].CREATIVE_PROPERTY_REC.EntityId,edx
    jae cpv_bad
    cmp dword ptr [rcx].CREATIVE_PROPERTY_REC.ProvenanceId,r8d
    jae cpv_bad
    mov eax,[rcx].CREATIVE_PROPERTY_REC.ValueType
    cmp eax,CREATIVE_VALUE_RGBA32
    jb cpv_bad
    cmp eax,CREATIVE_VALUE_CONCEPT
    ja cpv_bad
    xor eax,eax
    ret
cpv_bad:
    mov eax,GEN_ERR_CORRUPT
    ret
Genesis_CreativePropertyValidate ENDP
END
