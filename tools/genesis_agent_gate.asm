; Genesis bounded repair decision engine.
; Pure Win64 MASM: no CRT, imports, transformer, or external runtime.
OPTION CASEMAP:NONE

.code
PUBLIC GenesisAgentNext

; RCX = state, RDX = event, EAX = next state
GenesisAgentNext PROC
    cmp ecx, 0
    je  baseline_build
    cmp ecx, 1
    je  baseline_guard
    cmp ecx, 2
    je  baseline_repro
    cmp ecx, 3
    je  candidate_build
    cmp ecx, 4
    je  candidate_test
    cmp ecx, 5
    je  candidate_guard
    jmp halt_agent

baseline_build:
    test edx, edx
    jnz halt_agent
    mov eax, 1
    ret
baseline_guard:
    test edx, edx
    jnz halt_agent
    mov eax, 2
    ret
baseline_repro:
    cmp edx, 1
    jne halt_agent
    mov eax, 3
    ret
candidate_build:
    test edx, edx
    jnz rollback_agent
    mov eax, 4
    ret
candidate_test:
    test edx, edx
    jnz rollback_agent
    mov eax, 5
    ret
candidate_guard:
    test edx, edx
    jnz rollback_agent
    mov eax, 6
    ret
rollback_agent:
    mov eax, 7
    ret
halt_agent:
    mov eax, 8
    ret
GenesisAgentNext ENDP
END
