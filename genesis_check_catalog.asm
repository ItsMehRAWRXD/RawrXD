; B21 standalone native verification catalog.
; Not linked into canonical Genesis until integration tests exist.
INCLUDE genesis_g19.inc

.CONST
ALIGN 8
g_CheckCatalog LABEL GENESIS_CHECK_DESC
    GENESIS_CHECK_DESC <1,1,REASON_READ_ONLY OR REASON_REPRODUCIBLE,0,ChkValueEqual>
    GENESIS_CHECK_DESC <2,1,REASON_READ_ONLY OR REASON_REPRODUCIBLE,0,ChkValueRange>
    GENESIS_CHECK_DESC <3,1,REASON_READ_ONLY OR REASON_REPRODUCIBLE,0,ChkSizeParity>
    GENESIS_CHECK_DESC <4,1,REASON_READ_ONLY OR REASON_REPRODUCIBLE,0,ChkCsrTerminal>
    GENESIS_CHECK_DESC <5,1,REASON_READ_ONLY OR REASON_REPRODUCIBLE,0,ChkCsrMonotonic>
    GENESIS_CHECK_DESC <6,1,REASON_READ_ONLY OR REASON_REPRODUCIBLE,0,ChkIdBounds>
    GENESIS_CHECK_DESC 18 DUP(<0,0,0,0,0>)

.CODE
ChkValueEqual PROC FRAME
    .ENDPROLOG
    mov rax,(GENESIS_CHECK_INPUT PTR [rcx]).expected_value
    mov r8,(GENESIS_CHECK_INPUT PTR [rcx]).observed_value
    mov (GENESIS_CHECK_REC PTR [rdx]).expected_value,rax
    mov (GENESIS_CHECK_REC PTR [rdx]).observed_value,r8
    mov (GENESIS_CHECK_REC PTR [rdx]).evidence_flags,EVID_OBSERVED
    cmp rax,r8
    jne @F
    mov eax,CHECK_PASS
    ret
@@: mov eax,CHECK_FAIL
    ret
ChkValueEqual ENDP

ChkValueRange PROC FRAME
    .ENDPROLOG
    mov rax,(GENESIS_CHECK_INPUT PTR [rcx]).observed_value
    mov r8,(GENESIS_CHECK_INPUT PTR [rcx]).aux_a
    mov r9,(GENESIS_CHECK_INPUT PTR [rcx]).aux_b
    mov (GENESIS_CHECK_REC PTR [rdx]).observed_value,rax
    mov (GENESIS_CHECK_REC PTR [rdx]).expected_value,r9
    cmp r8,r9
    ja @err
    cmp rax,r8
    jb @fail
    cmp rax,r9
    ja @fail
    mov eax,CHECK_PASS
    ret
@fail: mov eax,CHECK_FAIL
    ret
@err: mov eax,CHECK_ERROR
    ret
ChkValueRange ENDP

ChkSizeParity PROC FRAME
    .ENDPROLOG
    mov r11,rdx
    mov rax,(GENESIS_CHECK_INPUT PTR [rcx]).aux_a
    mov r8,(GENESIS_CHECK_INPUT PTR [rcx]).aux_b
    mov r9,(GENESIS_CHECK_INPUT PTR [rcx]).expected_value
    mul r8
    test rdx,rdx
    jnz @err
    mov (GENESIS_CHECK_REC PTR [r11]).observed_value,rax
    cmp rax,r9
    jne @fail
    mov eax,CHECK_PASS
    ret
@fail: mov eax,CHECK_FAIL
    ret
@err: mov eax,CHECK_ERROR
    ret
ChkSizeParity ENDP

ChkCsrTerminal PROC FRAME
    .ENDPROLOG
    mov r8,(GENESIS_CHECK_INPUT PTR [rcx]).data_ptr
    mov r9,(GENESIS_CHECK_INPUT PTR [rcx]).aux_b
    mov r10,(GENESIS_CHECK_INPUT PTR [rcx]).expected_value
    test r8,r8
    jz @err
    mov eax,DWORD PTR [r8+r9*4]
    cmp rax,r10
    jne @fail
    mov eax,CHECK_PASS
    ret
@fail: mov eax,CHECK_FAIL
    ret
@err: mov eax,CHECK_ERROR
    ret
ChkCsrTerminal ENDP

ChkCsrMonotonic PROC FRAME
    .ENDPROLOG
    mov r8,(GENESIS_CHECK_INPUT PTR [rcx]).data_ptr
    mov r9,(GENESIS_CHECK_INPUT PTR [rcx]).aux_b
    test r8,r8
    jz @err
    xor r10d,r10d
@@: cmp r10,r9
    jae @ok
    mov eax,DWORD PTR [r8+r10*4]
    mov r11d,DWORD PTR [r8+r10*4+4]
    cmp eax,r11d
    ja @fail
    inc r10
    jmp @B
@ok: mov eax,CHECK_PASS
    ret
@fail: mov eax,CHECK_FAIL
    ret
@err: mov eax,CHECK_ERROR
    ret
ChkCsrMonotonic ENDP

ChkIdBounds PROC FRAME
    .ENDPROLOG
    mov rax,(GENESIS_CHECK_INPUT PTR [rcx]).observed_value
    mov r8,(GENESIS_CHECK_INPUT PTR [rcx]).aux_a
    cmp rax,INVALID_ID
    je @fail
    cmp rax,r8
    jae @fail
    mov eax,CHECK_PASS
    ret
@fail: mov eax,CHECK_FAIL
    ret
ChkIdBounds ENDP

PUBLIC GenesisDispatchCheck
GenesisDispatchCheck PROC FRAME
    .ENDPROLOG
    test rcx,rcx
    jz @unavail
    cmp DWORD PTR [rcx].GENESIS_HYPOTHESIS.check_id,1
    jb @unavail
    cmp DWORD PTR [rcx].GENESIS_HYPOTHESIS.check_id,6
    ja @unavail
    mov eax,DWORD PTR [rcx].GENESIS_HYPOTHESIS.check_id
    dec eax
    imul rax,SIZEOF GENESIS_CHECK_DESC
    lea r11,g_CheckCatalog
    add r11,rax
    mov rax,(GENESIS_CHECK_DESC PTR [r11]).handler
    test rax,rax
    jz @unavail
    mov r9,rdx
    mov rcx,r9
    mov rdx,r8
    jmp rax
@unavail:
    mov eax,CHECK_UNAVAILABLE
    ret
GenesisDispatchCheck ENDP
END
