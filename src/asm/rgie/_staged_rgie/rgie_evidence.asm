INCLUDE rgie.inc
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC
__IMPL_rgie_evidence_add EQU 1
__IMPL_rgie_evidence_score EQU 1
; ==============================================================================
; RGIE ??? Evidence Association & Support Scoring (`rgie_evidence.asm`)
; Pure x64 MASM | Zero Deps | No CRT | Q16.16 Grounded Evidence Aggregation
; ==============================================================================

OPTION CASEMAP:NONE

PUBLIC rgie_evidence_add
PUBLIC rgie_evidence_score

.CONST
MAX_EVIDENCE_ITEMS      EQU 256

; Evidence Record (32 bytes):
;   [+0]  target_hash   (QWORD: hypothesis/claim hash)
;   [+8]  source_hash   (QWORD: observation/tool hash)
;   [+16] weight_q16    (DWORD: signed Q16.16 support [+65536] or refutation [-65536])
;   [+20] source_type   (DWORD: 1=raw_text, 2=arithmetic, 3=logic_proof, 4=gguf)
;   [+24] timestamp_tsc (QWORD: RDTSC stamp)
EVD_SIZE                EQU 32
EVD_TARGET              EQU 0
EVD_SOURCE              EQU 8
EVD_WEIGHT              EQU 16
EVD_TYPE                EQU 20
EVD_TSC                 EQU 24

.CODE

; ------------------------------------------------------------------------------
; rgie_evidence_add(RCX = EVD* table, RDX = DWORD* count_ptr,
;                   R8 = target_hash, R9 = source_hash,
;                   [RSP+40] = int32_t weight_q16, [RSP+48] = uint32_t source_type)
; Appends an evidence record into `table` and increments `*count_ptr`.
; Returns EAX = slot index (0..255), or -1 if full/null.
; ------------------------------------------------------------------------------
rgie_evidence_add PROC FRAME
    push    rbx
    @@rgie_evidence_add_pushreg rbx
    push    rsi
    @@rgie_evidence_add_pushreg rsi
    @@rgie_evidence_add_endprolog

    test    rcx, rcx
    jz      @@ev_err
    test    rdx, rdx
    jz      @@ev_err

    mov     eax, DWORD PTR [rdx]
    cmp     eax, MAX_EVIDENCE_ITEMS
    jae     @@ev_err

    mov     ebx, eax
    shl     rax, 5
    lea     rsi, [rcx + rax]

    mov     QWORD PTR [rsi + EVD_TARGET], r8
    mov     QWORD PTR [rsi + EVD_SOURCE], r9
    mov     eax, DWORD PTR [rsp + 56]   ; 16B pushes + 8B ret + 32B shadow = +56
    mov     DWORD PTR [rsi + EVD_WEIGHT], eax
    mov     eax, DWORD PTR [rsp + 64]
    mov     DWORD PTR [rsi + EVD_TYPE], eax

    ; Stamp hardware RDTSC (preserves RDX via R10)
    mov     r10, rdx
    rdtsc
    shl     rdx, 32
    or      rax, rdx
    mov     QWORD PTR [rsi + EVD_TSC], rax

    inc     DWORD PTR [r10]
    mov     eax, ebx
    pop     rsi
    pop     rbx
    ret

@@ev_err:
    mov     eax, -1
    pop     rsi
    pop     rbx
    ret
rgie_evidence_add ENDP

; ------------------------------------------------------------------------------
; rgie_evidence_score(RCX = const EVD* table, RDX = uint32_t count, R8 = target_hash)
; Aggregates signed Q16.16 evidence weights matching `target_hash`.
; Returns EAX = net Q16.16 evidence score (clamped to signed 32-bit).
; ------------------------------------------------------------------------------
rgie_evidence_score PROC FRAME
    @@rgie_evidence_score_endprolog
    xor     eax, eax
    test    rcx, rcx
    jz      @@sc_done
    test    edx, edx
    jz      @@sc_done

    xor     r9d, r9d                    ; idx = 0
    xor     r10, r10                    ; 64-bit accumulator
@@sc_loop:
    cmp     r9d, edx
    jae     @@sc_clamp

    mov     r11, r9
    shl     r11, 5
    cmp     QWORD PTR [rcx + r11 + EVD_TARGET], r8
    jne     @@sc_next

    movsxd  rax, DWORD PTR [rcx + r11 + EVD_WEIGHT]
    add     r10, rax

@@sc_next:
    inc     r9d
    jmp     @@sc_loop

@@sc_clamp:
    mov     rax, 07FFFFFFFh
    cmp     r10, rax
    jg      @@sc_done
    mov     rax, -2147483648
    cmp     r10, rax
    jl      @@sc_done
    mov     eax, r10d

@@sc_done:
    ret
rgie_evidence_score ENDP

END
