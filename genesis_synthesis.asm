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
    mov r12,QWORD PTR [rsp+68h]
    test r12,r12
    jz synth_args
    mov DWORD PTR [r12],0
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
select_state:
    lea r10,g_SynthLen
    mov ebx,DWORD PTR [r10+rax*4]
    lea r10,g_SynthText
    mov rsi,QWORD PTR [r10+rax*8]
    mov r13d,r8d
    mov eax,ebx
    add eax,r13d
    jc synth_capacity
    inc eax
    cmp eax,DWORD PTR [rsp+60h]
    ja synth_capacity
    mov r11,rdx
    mov rdi,r9
    mov ecx,ebx
    cld
    rep movsb
    mov rsi,r11
    mov ecx,r13d
    rep movsb
    mov BYTE PTR [rdi],0
    mov eax,ebx
    add eax,r13d
    mov DWORD PTR [r12],eax
    xor eax,eax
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
