INCLUDE genesis_g19.inc
SYNTH_OK EQU 0
SYNTH_ERR_ARGS EQU 1
SYNTH_ERR_CAPACITY EQU 2
SYNTH_ERR_STATE EQU 3
SYNTH_MAX_INPUT EQU 4096
.CONST
sUnknown DB 'Unknown: '
sUnknownLen EQU $-sUnknown
sHypothesis DB 'Hypothesis: '
sHypothesisLen EQU $-sHypothesis
sSupported DB 'Supported but unverified: '
sSupportedLen EQU $-sSupported
sVerified DB 'Verified: '
sVerifiedLen EQU $-sVerified
sRefuted DB 'Refuted: '
sRefutedLen EQU $-sRefuted
sConflicted DB 'Conflicting evidence: '
sConflictedLen EQU $-sConflicted
sStale DB 'Reverification required: '
sStaleLen EQU $-sStale
ALIGN 8
g_SynthText DQ OFFSET sUnknown,OFFSET sHypothesis,OFFSET sSupported,OFFSET sVerified,OFFSET sRefuted,OFFSET sConflicted,OFFSET sStale
g_SynthLen DD sUnknownLen,sHypothesisLen,sSupportedLen,sVerifiedLen,sRefutedLen,sConflictedLen,sStaleLen
.CODE
PUBLIC GenesisSynthesize
GenesisSynthesize PROC FRAME
    push rbx
    .PUSHREG rbx
    push rsi
    .PUSHREG rsi
    push rdi
    .PUSHREG rdi
    push r12
    .PUSHREG r12
    push r13
    .PUSHREG r13
    .ENDPROLOG
    test rcx,rcx
    jz synth_args
    test rdx,rdx
    jz synth_args
    test r9,r9
    jz synth_args
    cmp r8d,SYNTH_MAX_INPUT
    ja synth_args
    mov eax,DWORD PTR [rcx].GENESIS_HYPOTHESIS.epistemic_state
    cmp eax,EPI_STALE
    ja synth_state
    mov r10d,DWORD PTR [rcx].GENESIS_HYPOTHESIS.reasoning_flags
    test r10d,REASON_STALE
    jnz force_stale
    test r10d,REASON_CONFLICT
    jnz force_conflict
    jmp select_state
force_stale: mov eax,EPI_STALE
    jmp select_state
force_conflict: mov eax,EPI_CONFLICTED
    jmp select_state
select_state:
    mov     r14,r9                ; r14 = pUserBuffer (save before r9 is overwritten by prefix_len)
    lea r10,g_SynthLen
    mov r9d,DWORD PTR [r10+rax*4]   ; r9d = prefix_len
    lea r10,g_SynthText
    mov rsi,QWORD PTR [r10+rax*8]
    mov r13d,r8d
    mov eax,r9d
    add eax,r13d
    jc synth_capacity
    inc eax
    cmp eax,DWORD PTR [rsp+50h]
    ja synth_capacity
    mov     r11,rdx               ; r11 = pResponseBuf (source content)
    mov     rdi,r14               ; rdi = pUserBuffer (destination pointer)
    mov     ecx,r9d               ; ecx = prefix_len
    cld
    rep     movsb                 ; copy prefix string
    ; rdi now points past the prefix in pUserBuffer
    
    ; Copy pResponseBuf content after prefix (bounded NUL-terminated scan)
    mov     rsi,r11               ; rsi = pResponseBuf (source)
    xor     ecx,ecx               ; ecx = content length counter (starts at 0)
    mov     r8d,r13d              ; r8d = available_space (max bytes to scan)
copy_response:
    cmp     ecx,r8d               ; haven't exceeded available_space?
    jae     copy_done             ; stop if at limit
    cmp     BYTE PTR [rsi+rcx],0  ; NUL terminator in source?
    je      copy_done             ; stop if found NUL
    mov     al,BYTE PTR [rsi+rcx] ; copy one byte
    mov     BYTE PTR [rdi],al     ; write at current rdi position
    inc     rdi                   ; advance destination pointer
    inc     ecx                   ; increment content counter
    jmp     copy_response
copy_done:
    mov     BYTE PTR [rdi],0       ; NUL-terminate destination
    mov     eax,r9d               ; eax = prefix_len
    add     eax,ecx               ; eax = prefix_len + content_len
    ; return response_len in EAX
    jmp synth_done
synth_args: mov eax,SYNTH_ERR_ARGS
    jmp synth_done
synth_capacity: mov eax,SYNTH_ERR_CAPACITY
    jmp synth_done
synth_state: mov eax,SYNTH_ERR_STATE
synth_done:
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
GenesisSynthesize ENDP
END
