INCLUDE genesis_g19.inc
INCLUDE genesis_epistemic_format.inc
EPI_OK EQU 0
EPI_ERR_ARGS EQU 1
EPI_ERR_CAPACITY EQU 2
EPI_ERR_FORMAT EQU 3

.CODE
; RCX=store, RDX=destination, R8D=capacity, R9=written pointer.
PUBLIC GenesisEpistemicBuild
GenesisEpistemicBuild PROC FRAME
    push rbx
    .PUSHREG rbx
    push rsi
    .PUSHREG rsi
    push rdi
    .PUSHREG rdi
    push r12
    .PUSHREG r12
    .ENDPROLOG
    test rcx,rcx
    jz build_bad
    test rdx,rdx
    jz build_bad
    test r9,r9
    jz build_bad
    mov DWORD PTR [r9],0
    mov rbx,rcx
    mov rdi,rdx
    xor r12d,r12d
    add r12d,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_hypotheses
    add r12d,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_checks
    add r12d,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_evidence
    add r12d,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_strategies
    imul r12,64
    add r12,GEPI_PAYLOAD_OFFSET
    cmp r12d,r8d
    ja build_capacity
    mov DWORD PTR [rdi].GEPI_HDR.magic,GEPI_MAGIC
    mov WORD PTR [rdi].GEPI_HDR.version,GEPI_VERSION
    mov WORD PTR [rdi].GEPI_HDR.header_size,GEPI_HEADER_SIZE
    mov DWORD PTR [rdi].GEPI_HDR.section_count,4
    mov QWORD PTR [rdi].GEPI_HDR.generation,0
    mov QWORD PTR [rdi].GEPI_HDR.total_file_size,r12
    mov QWORD PTR [rdi].GEPI_HDR.directory_offset,80h
    mov QWORD PTR [rdi].GEPI_HDR.first_payload_off,GEPI_PAYLOAD_OFFSET
    lea rdi,[rdi+GEPI_PAYLOAD_OFFSET]
    mov rsi,QWORD PTR [rbx].GENESIS_REASONING_STORE.pHypotheses
    mov ecx,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_hypotheses
    imul ecx,16
    rep movsq
    mov rsi,QWORD PTR [rbx].GENESIS_REASONING_STORE.pChecks
    mov ecx,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_checks
    imul ecx,16
    rep movsq
    mov rsi,QWORD PTR [rbx].GENESIS_REASONING_STORE.pEvidence
    mov ecx,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_evidence
    imul ecx,16
    rep movsq
    mov rsi,QWORD PTR [rbx].GENESIS_REASONING_STORE.pStrategies
    mov ecx,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_strategies
    imul ecx,16
    rep movsq
    ; Build four descriptors after payload copy so their offsets are fixed.
    mov rdi,rdx
    mov DWORD PTR [rdi+80h].GEPI_SEC_DESC.section_id,1
    mov QWORD PTR [rdi+80h].GEPI_SEC_DESC.file_offset,GEPI_PAYLOAD_OFFSET
    mov eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_hypotheses
    imul eax,64
    mov DWORD PTR [rdi+80h].GEPI_SEC_DESC.byte_length,eax
    mov DWORD PTR [rdi+80h].GEPI_SEC_DESC.record_count,eax
    mov DWORD PTR [rdi+80h].GEPI_SEC_DESC.record_count,eax
    mov DWORD PTR [rdi+80h].GEPI_SEC_DESC.record_stride,64
    mov DWORD PTR [rdi+0B0h].GEPI_SEC_DESC.section_id,2
    mov QWORD PTR [rdi+0B0h].GEPI_SEC_DESC.file_offset,GEPI_PAYLOAD_OFFSET
    mov eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_hypotheses
    imul eax,64
    add QWORD PTR [rdi+0B0h].GEPI_SEC_DESC.file_offset,rax
    mov eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_checks
    mov DWORD PTR [rdi+0B0h].GEPI_SEC_DESC.record_count,eax
    imul eax,64
    mov DWORD PTR [rdi+0B0h].GEPI_SEC_DESC.byte_length,eax
    mov DWORD PTR [rdi+0B0h].GEPI_SEC_DESC.record_stride,64
    mov DWORD PTR [rdi+0E0h].GEPI_SEC_DESC.section_id,3
    mov QWORD PTR [rdi+0E0h].GEPI_SEC_DESC.file_offset,GEPI_PAYLOAD_OFFSET
    mov eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_hypotheses
    add eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_checks
    imul eax,64
    add QWORD PTR [rdi+0E0h].GEPI_SEC_DESC.file_offset,rax
    mov eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_evidence
    mov DWORD PTR [rdi+0E0h].GEPI_SEC_DESC.record_count,eax
    imul eax,64
    mov DWORD PTR [rdi+0E0h].GEPI_SEC_DESC.byte_length,eax
    mov DWORD PTR [rdi+0E0h].GEPI_SEC_DESC.record_stride,64
    mov DWORD PTR [rdi+110h].GEPI_SEC_DESC.section_id,4
    mov QWORD PTR [rdi+110h].GEPI_SEC_DESC.file_offset,GEPI_PAYLOAD_OFFSET
    mov eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_hypotheses
    add eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_checks
    add eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_evidence
    imul eax,64
    add QWORD PTR [rdi+110h].GEPI_SEC_DESC.file_offset,rax
    mov eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_strategies
    mov DWORD PTR [rdi+110h].GEPI_SEC_DESC.record_count,eax
    imul eax,64
    mov DWORD PTR [rdi+110h].GEPI_SEC_DESC.byte_length,eax
    mov DWORD PTR [rdi+110h].GEPI_SEC_DESC.record_stride,64
    mov DWORD PTR [r9],r12d
    xor eax,eax
    jmp build_done
build_bad: mov eax,EPI_ERR_ARGS
    jmp build_done
build_capacity: mov eax,EPI_ERR_CAPACITY
build_done:
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
GenesisEpistemicBuild ENDP

; RCX=container, EDX=available bytes. Structural validation only.
PUBLIC GenesisEpistemicValidate
GenesisEpistemicValidate PROC FRAME
    .ENDPROLOG
    test rcx,rcx
    jz validate_bad
    cmp edx,GEPI_PAYLOAD_OFFSET
    jb validate_bad
    cmp DWORD PTR [rcx].GEPI_HDR.magic,GEPI_MAGIC
    jne validate_bad
    cmp WORD PTR [rcx].GEPI_HDR.version,GEPI_VERSION
    jne validate_bad
    cmp WORD PTR [rcx].GEPI_HDR.header_size,GEPI_HEADER_SIZE
    jne validate_bad
    cmp DWORD PTR [rcx].GEPI_HDR.section_count,4
    jne validate_bad
    mov rax,QWORD PTR [rcx].GEPI_HDR.total_file_size
    cmp rax,rdx
    ja validate_bad
    cmp QWORD PTR [rcx].GEPI_HDR.directory_offset,80h
    jne validate_bad
    cmp QWORD PTR [rcx].GEPI_HDR.first_payload_off,GEPI_PAYLOAD_OFFSET
    jne validate_bad
    xor eax,eax
    ret
validate_bad:
    mov eax,EPI_ERR_FORMAT
    ret
GenesisEpistemicValidate ENDP
END
