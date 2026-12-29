; ==============================================================================
; rawr_b287_rgie_cognitive_runtime.asm
; Pure x64 MASM (ml64.exe) - B287 RGIE Cognitive Runtime & Controlled Hotpatcher
; ==============================================================================
option casemap:none

externdef VirtualProtect:proc
externdef FlushInstructionCache:proc
externdef GetCurrentProcess:proc

PAGE_EXECUTE_READWRITE          equ 00000040h
PAGE_EXECUTE_READ               equ 00000020h
RGIE_STATE_MAGIC                equ 52474945h
RGIE_MAX_SYMBOLS                equ 1024

RGIE_RUNTIME_CTX struct 8
    Magic                       dd ?
    SymbolCount                 dd ?
    StepCounter                 dq ?
    LastConfidenceBps           dd ?
    LastErrorCode               dd ?
    HotpatchAppliedCount        dd ?
    ReservedPad                 dd ?
    SymbolHashes                dq RGIE_MAX_SYMBOLS dup(?)
RGIE_RUNTIME_CTX ends

.code

public RgieRuntimeSize
RgieRuntimeSize proc
    mov eax, sizeof RGIE_RUNTIME_CTX
    ret
RgieRuntimeSize endp

public RgieRuntimeInit
RgieRuntimeInit proc frame
    push rdi
    .pushreg rdi
    .endprolog

    test rcx, rcx
    jz @@fail
    mov rdi, rcx
    xor eax, eax
    mov ecx, sizeof RGIE_RUNTIME_CTX
    rep stosb

    sub rdi, sizeof RGIE_RUNTIME_CTX
    mov dword ptr [rdi + RGIE_RUNTIME_CTX.Magic], RGIE_STATE_MAGIC
    mov dword ptr [rdi + RGIE_RUNTIME_CTX.LastConfidenceBps], 10000
    mov eax, 1
    jmp @@done
@@fail:
    xor eax, eax
@@done:
    pop rdi
    ret
RgieRuntimeInit endp

public RgieInternSymbol
RgieInternSymbol proc
    test rcx, rcx
    jz @@err
    cmp dword ptr [rcx + RGIE_RUNTIME_CTX.Magic], RGIE_STATE_MAGIC
    jne @@err
    test rdx, rdx
    jz @@err

    mov rax, 14695981039346656037
    mov r9, 1099511628211
    xor r10, r10
@@hash:
    cmp r10, r8
    jae @@lookup
    movzx r11d, byte ptr [rdx + r10]
    xor rax, r11
    imul rax, r9
    inc r10
    jmp @@hash

@@lookup:
    xor edx, edx
    mov r8d, dword ptr [rcx + RGIE_RUNTIME_CTX.SymbolCount]
    lea r9, [rcx + RGIE_RUNTIME_CTX.SymbolHashes]
@@scan:
    cmp edx, r8d
    jae @@insert
    cmp qword ptr [r9 + rdx*8], rax
    je @@found
    inc edx
    jmp @@scan

@@found:
    mov eax, edx
    ret

@@insert:
    cmp r8d, RGIE_MAX_SYMBOLS
    jae @@err
    mov qword ptr [r9 + r8*8], rax
    inc dword ptr [rcx + RGIE_RUNTIME_CTX.SymbolCount]
    mov eax, r8d
    ret

@@err:
    mov eax, -1
    ret
RgieInternSymbol endp

public RgieExecuteSafeMath
RgieExecuteSafeMath proc
    test rcx, rcx
    jz @@math_err
    cmp dword ptr [rcx + RGIE_RUNTIME_CTX.Magic], RGIE_STATE_MAGIC
    jne @@math_err
    mov r10, qword ptr [rsp + 40]
    test r10, r10
    jz @@math_err

    cmp edx, 0
    je @@do_add
    cmp edx, 1
    je @@do_sub
    cmp edx, 2
    je @@do_mul
    cmp edx, 3
    je @@do_div
    jmp @@math_err

@@do_add:
    mov rax, r8
    add rax, r9
    jo @@math_err
    jmp @@store
@@do_sub:
    mov rax, r8
    sub rax, r9
    jo @@math_err
    jmp @@store
@@do_mul:
    mov rax, r8
    imul rax, r9
    jo @@math_err
    jmp @@store
@@do_div:
    test r9, r9
    jz @@math_err
    mov rax, r8
    cqo
    idiv r9

@@store:
    mov qword ptr [r10], rax
    lock inc qword ptr [rcx + RGIE_RUNTIME_CTX.StepCounter]
    mov dword ptr [rcx + RGIE_RUNTIME_CTX.LastErrorCode], 0
    mov eax, 1
    ret

@@math_err:
    test rcx, rcx
    jz @@ret_zero
    mov dword ptr [rcx + RGIE_RUNTIME_CTX.LastErrorCode], 1
@@ret_zero:
    xor eax, eax
    ret
RgieExecuteSafeMath endp

; ==============================================================================
; RgieControlledHotpatch (B287 Controlled W^X Hotpatcher)
; RCX = RGIE_RUNTIME_CTX*
; RDX = pTargetCode (must be non-null)
; R8  = ExpectedOldQword (atomic CAS guard — rejects unverified target bytes)
; R9  = NewPatchQword (8-byte replacement machine instruction sequence)
; Enforces:
;   1. Owned runtime context validation (RGIE_STATE_MAGIC)
;   2. VirtualProtect RWX transition -> atomic lock cmpxchg [rdx], r9 ->
;      FlushInstructionCache -> restore prior protection
; Returns EAX = 1 if atomic hotpatch succeeded, 0 if CAS mismatch or fault.
; ==============================================================================
public RgieControlledHotpatch
RgieControlledHotpatch proc frame
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    sub rsp, 48
    .allocstack 48
    .endprolog

    test rcx, rcx
    jz @@hp_fail
    cmp dword ptr [rcx + RGIE_RUNTIME_CTX.Magic], RGIE_STATE_MAGIC
    jne @@hp_fail
    test rdx, rdx
    jz @@hp_fail

    mov rbx, rcx                ; ctx
    mov rsi, rdx                ; pTargetCode
    mov rdi, r8                 ; ExpectedOldQword
    mov r12, r9                 ; NewPatchQword

    ; Transition target page to PAGE_EXECUTE_READWRITE
    mov rcx, rsi
    mov edx, 8
    mov r8d, PAGE_EXECUTE_READWRITE
    lea r9, [rsp + 32]          ; dwOldProtect
    call VirtualProtect
    test eax, eax
    jz @@hp_fail

    ; Atomic 8-byte Compare-And-Swap against ExpectedOldQword
    mov rax, rdi
    lock cmpxchg qword ptr [rsi], r12
    jne @@restore_fail

    ; Flush CPU I-cache across patched 8 bytes
    call GetCurrentProcess
    mov rcx, rax
    mov rdx, rsi
    mov r8d, 8
    call FlushInstructionCache

    ; Restore original page protection
    mov rcx, rsi
    mov edx, 8
    mov r8d, dword ptr [rsp + 32]
    lea r9, [rsp + 36]
    call VirtualProtect

    lock inc dword ptr [rbx + RGIE_RUNTIME_CTX.HotpatchAppliedCount]
    mov eax, 1
    jmp @@hp_done

@@restore_fail:
    mov rcx, rsi
    mov edx, 8
    mov r8d, dword ptr [rsp + 32]
    lea r9, [rsp + 36]
    call VirtualProtect

@@hp_fail:
    xor eax, eax
@@hp_done:
    add rsp, 48
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
RgieControlledHotpatch endp

public RgieVerifyRuntimeState
RgieVerifyRuntimeState proc
    test rcx, rcx
    jz @@bad
    cmp dword ptr [rcx + RGIE_RUNTIME_CTX.Magic], RGIE_STATE_MAGIC
    jne @@bad
    cmp dword ptr [rcx + RGIE_RUNTIME_CTX.SymbolCount], RGIE_MAX_SYMBOLS
    ja @@bad
    cmp dword ptr [rcx + RGIE_RUNTIME_CTX.LastErrorCode], 0
    jne @@bad
    mov eax, 1
    ret
@@bad:
    xor eax, eax
    ret
RgieVerifyRuntimeState endp

end