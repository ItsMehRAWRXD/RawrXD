INCLUDE genesis_g19.inc
.DATA
ALIGN 8
g_Buffer BYTE 1056 DUP(0)
g_Directory BYTE 336 DUP(0AAh)
g_Lengths DWORD 64,64,64,64,64,64,32
g_Versions DWORD 2,3,4,2,3,4,0,1,5,0FFFFFFFFh,4,4
g_Counts DWORD 6,6,7,7,7,6,6,6,7,7,0,0
g_Expected DWORD 1,1,1,0,0,0,0,0,0,0,0,0
.CODE
mainCRTStartup PROC FRAME
    sub rsp,28h
    .ALLOCSTACK 28h
    .ENDPROLOG
    ; Acquire one typed color property for entity zero.
    xor ecx,ecx
    mov edx,CREATIVE_PROP_COLOR
    mov r8d,CREATIVE_VALUE_RGBA32
    mov r9d,00E87868h
    call Genesis_CreativePropertyAcquire
    test eax,eax
    jnz fail
    lea rcx,g_Buffer
    mov edx,1056
    call Genesis_CreativeSectionSerialize
    cmp eax,SIZEOF CREATIVE_SECTION_HDR + SIZEOF CREATIVE_PROPERTY_REC
    jne fail
    lea rcx,g_Buffer
    mov edx,eax
    call Genesis_CreativeSectionDeserialize
    test eax,eax
    jnz fail
    xor ecx,ecx
    call Genesis_CreativePropertyResolveColor
    cmp eax,00E87868h
    jne fail
    ; Corrupt schema version; deserialization must reject without replacing state.
    mov dword ptr [g_Buffer].CREATIVE_SECTION_HDR.SchemaVersion,99
    lea rcx,g_Buffer
    mov edx,SIZEOF CREATIVE_SECTION_HDR + SIZEOF CREATIVE_PROPERTY_REC
    call Genesis_CreativeSectionDeserialize
    test eax,eax
    jz fail
    xor ecx,ecx
    call Genesis_CreativePropertyResolveColor
    cmp eax,00E87868h
    jne fail
    xor esi,esi
    lea r10,g_Versions
    lea r11,g_Counts
    lea r12,g_Expected
vd_loop:
    cmp esi,12
    jae vd_done
    mov ecx,DWORD PTR [r10+rsi*4]
    mov edx,DWORD PTR [r11+rsi*4]
    call Genesis_RamfExpectedSections
    mov r8d,DWORD PTR [r12+rsi*4]
    test r8d,r8d
    jz vd_reject
    test eax,eax
    jnz fail
    jmp vd_next
vd_reject:
    test eax,eax
    jz fail
vd_next:
    inc esi
    jmp vd_loop
vd_done:
    xor ecx,ecx
    call Genesis_CreativeSectionMeasureCount
    cmp eax,SIZEOF CREATIVE_SECTION_HDR
    jne fail
    mov ecx,1
    call Genesis_CreativeSectionMeasureCount
    cmp eax,SIZEOF CREATIVE_SECTION_HDR + SIZEOF CREATIVE_PROPERTY_REC
    jne fail
    mov ecx,16
    call Genesis_CreativeSectionMeasureCount
    cmp eax,1056
    jne fail
    mov ecx,17
    call Genesis_CreativeSectionMeasureCount
    cmp eax,GEN_ERR_CAPACITY
    jne fail
    lea rcx,g_Directory
    lea rdx,g_Lengths
    mov r8d,2048
    call Genesis_RamfV4BuildDirectory
    test eax,eax
    jnz fail
    lea rcx,g_Directory
    mov edx,2048
    mov r8d,448
    call Genesis_RamfV4ValidateDirectory
    test eax,eax
    jnz fail
    mov eax,DWORD PTR [g_Directory+56]
    mov DWORD PTR [g_Directory+104],eax
    lea rcx,g_Directory
    mov edx,2048
    mov r8d,448
    call Genesis_RamfV4ValidateDirectory
    test eax,eax
    jz fail
    mov byte ptr [g_Directory],0AAh
    mov dword ptr [g_Lengths+24],2000
    lea rcx,g_Directory
    lea rdx,g_Lengths
    mov r8d,2048
    call Genesis_RamfV4BuildDirectory
    test eax,eax
    jz fail
    cmp byte ptr [g_Directory],0AAh
    jne fail
    lea rcx,g_Buffer
    mov edx,1056
    mov r8d,128
    call Genesis_RamfV4SerializeCreativeSection
    test eax,eax
    jnz fail
    cmp dword ptr [g_Buffer+128].CREATIVE_SECTION_HDR.SchemaVersion,CREATIVE_SECTION_SCHEMA_V1
    jne fail
    mov byte ptr [g_Buffer+1000],0A5h
    lea rcx,g_Buffer
    mov edx,1056
    mov r8d,1000
    call Genesis_RamfV4SerializeCreativeSection
    test eax,eax
    jz fail
    cmp byte ptr [g_Buffer+1000],0A5h
    jne fail
    lea rcx,g_Buffer
    mov edx,96
    call Genesis_CreativeSectionComputeCrc
    mov r13,rax
    xor byte ptr [g_Buffer+64],1
    lea rcx,g_Buffer
    mov edx,96
    call Genesis_CreativeSectionComputeCrc
    cmp rax,r13
    je fail
    call Genesis_CreativePropertyClear
    test eax,eax
    jnz fail
    xor ecx,ecx
    mov edx,CREATIVE_PROP_COLOR
    call Genesis_CreativePropertyLookup
    test rax,rax
    jnz fail
    xor ecx,ecx
    call ExitProcess
fail:
    mov ecx,1
    call ExitProcess
mainCRTStartup ENDP
END
