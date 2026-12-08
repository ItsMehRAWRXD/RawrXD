__IMPL_RgieCore_Size EQU 1
__IMPL_RgieCore_Init EQU 1
__IMPL_gIsDelim EQU 1
__IMPL_gIntern EQU 1
__IMPL_RgieCore_Intern EQU 1
__IMPL_RgieCore_Learn EQU 1
__IMPL_gRand EQU 1
__IMPL_gEspScore EQU 1
__IMPL_RgieCore_EspScore EQU 1
__IMPL_RgieCore_EdgeUpsert EQU 1
__IMPL_gAim EQU 1
__IMPL_RgieCore_Aim EQU 1
__IMPL_gRingPush EQU 1
__IMPL_gCheckBudget EQU 1
__IMPL_RgieCore_Generate EQU 1
__IMPL_RgieCore_Arithmetic EQU 1
__IMPL_RgieCore_Ping EQU 1
__IMPL_RgieCore_SetTscPerMs EQU 1
__IMPL_RgieCore_Plan EQU 1
__IMPL_RgieCore_Verify EQU 1
__IMPL_gExecId EQU 1
__IMPL_RgieCore_Tick EQU 1
__IMPL_RgieCore_Execute EQU 1
__IMPL_RgieCore_LastError EQU 1
;==============================================================================
; REAP RGIE Core Engine ??? Functional Cognitive Architecture
; Pure MASM x64 - zero external function imports - caller-owned state
;
; What this is   : the eight-function engine (perceive/associate/predict/
;                  reason/execute/evaluate/correct/generate) from scratch.
; What this is NOT: a reconstruction of any vendor's proprietary weights or
;                  undisclosed architecture (unavailable by definition).
;
; Build:  ml64.exe /nologo /c /Fo rgie_core.obj rgie_core.asm
; Link  :  into RAMF / RawrXD native runtime (no runtime imports required).
;
; ABI notes:
;   - Microsoft x64 calling convention. 5th+ args on stack at [rsp+28h].
;   - rbx = state pointer inside every internal helper (g* procs).
;   - All state lives in the caller-supplied block. No global mutable data.
;   - No CRT, no kernel32/ntdll imports. RDTSC used for latency compensation.
;==============================================================================

        option casemap:none

;----------------------------- capacity constants ----------------------------
VOCAB_MAX       EQU     256             ; unique words
TRANS_MAX       EQU     VOCAB_MAX*VOCAB_MAX
WORD_LEN_MAX    EQU     31
CTX_MAX         EQU     64              ; context ring depth
GOAL_MAX        EQU     16
PLAN_MAX        EQU     64

;----------------------------- state offsets ---------------------------------
GS_MAGIC        EQU     0               ; qword: 'GNES' signature
GS_VERSION      EQU     8               ; qword: 0x0001_0001
GS_RNG          EQU     16              ; qword: xorshift64 state
GS_VOCAB_CNT    EQU     24              ; dword
GS_FLAGS        EQU     28              ; dword
GS_VOCAB        EQU     32              ; vocab start offset
GS_VOCAB_CNT    EQU     24              ; dword: count of interned words (at offset 24)
GS_WCOUNT       EQU     GS_VOCAB + VOCAB_MAX*32   ; 32 + 8192 = 8224, 256 qword counts
GS_TRANS        EQU     GS_WCOUNT + VOCAB_MAX*8         ; 256*256 dwords
GS_CTX          EQU     GS_TRANS + TRANS_MAX*4         ; CTX_MAX dwords
GS_CTX_CNT      EQU     GS_CTX + CTX_MAX*4             ; dword
GS_CTX_HEAD     EQU     GS_CTX_CNT + 4                 ; dword (unused ring alt)
GS_SCORES       EQU     GS_CTX_HEAD + 4               ; 256 qwords (AIM out)
GS_GOAL         EQU     GS_SCORES + VOCAB_MAX*8       ; GOAL_MAX dwords
GS_GOAL_CNT     EQU     GS_GOAL + GOAL_MAX*4           ; dword
GS_PLAN         EQU     GS_GOAL_CNT + 4               ; PLAN_MAX dwords
GS_PLAN_CNT     EQU     GS_PLAN + PLAN_MAX*4           ; dword
GS_PLAN_POS     EQU     GS_PLAN_CNT + 4               ; dword
GS_PING_EWMA    EQU     GS_PLAN_POS + 4               ; qword fixed 16.16 ms
GS_TSC_PER_MS   EQU     GS_PING_EWMA + 8              ; qword (host calibrates)
GS_LAST_TSC     EQU     GS_TSC_PER_MS + 8             ; qword
GS_LAT_ACCUM    EQU     GS_LAST_TSC + 8              ; qword ticks this window
GS_LAST_ERR     EQU     GS_LAT_ACCUM + 8              ; qword
GS_EXEC_PREV    EQU     GS_LAST_ERR + 8               ; qword: last executed id
GS_SCRATCH      EQU     GS_EXEC_PREV + 8              ; 128 bytes
GS_TOTAL        EQU     GS_SCRATCH + 128

;----------------------------- flag bits -------------------------------------
FL_BUDGET       EQU     1               ; generation stopped on ping budget
FL_DRY          EQU     2               ; no confident continuation exists
FL_VERIFY_FAIL  EQU     4               ; plan/continuation failed verification
FL_CORRECTED    EQU     8               ; a failed step was auto-repaired
FL_DONE         EQU     16              ; goal plan fully executed
FL_CANCEL       EQU     32              ; host-set (PROPOSED): Generate/Execute stop at next step boundary

;----------------------------- error codes -----------------------------------
ERR_NONE        EQU     0
ERR_VOCAB_FULL  EQU     1
ERR_BAD_TOKEN   EQU     2
ERR_DIVZERO     EQU     3
ERR_BADOP       EQU     4
ERR_NULLPTR     EQU     5
ERR_BADID       EQU     6
ERR_VERIFY_BASE EQU     100             ; LAST_ERR = 100 + failed step index

GEN_MAGIC       EQU     53454E47h       ; 'GNES' (low dword)
GEN_VERSION     EQU     00010001h

; arithmetic opcodes
OP_ADD          EQU     0
OP_SUB          EQU     1
OP_MUL          EQU     2
OP_DIV          EQU     3
OP_MOD          EQU     4

;==============================================================================
        .data
; delimiter lookup: nonzero = token separator
; 256 entries, values 0/1 only (gIsDelim compares against 1).
gDelimTab LABEL BYTE
        db 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1   ; 00-0F (control)
        db 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1   ; 10-1F (control)
        db 1,1,1,0,0,0,0,1,1,1,0,0,1,0,1,1   ; 20 sp,21!,22",...,2E.,2F/
        db 0,0,0,0,0,0,0,0,0,0,1,1,0,0,0,1   ; 30-3F :3A ;3B ?3F
        db 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0   ; 40-4F (none)
        db 0,0,0,0,0,0,0,0,0,0,0,1,0,1,0,0   ; 50-5F  [5B ]5D
        db 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0   ; 60-6F (none)
        db 0,0,0,0,0,0,0,0,0,0,0,1,0,1,0,0   ; 70-7F  {7B }7D
        db 128 dup (0)                      ; 80-FF: keep bytes
gDelimTabEnd LABEL BYTE

;==============================================================================
        .code

        PUBLIC  RgieCore_Size
        PUBLIC  RgieCore_Init
        PUBLIC  RgieCore_Intern
        PUBLIC  RgieCore_Learn
        PUBLIC  RgieCore_EspScore
        PUBLIC  RgieCore_EdgeUpsert
        PUBLIC  RgieCore_Aim
        PUBLIC  RgieCore_Generate
        PUBLIC  RgieCore_Arithmetic
        PUBLIC  RgieCore_Ping
        PUBLIC  RgieCore_SetTscPerMs
        PUBLIC  RgieCore_Plan
        PUBLIC  RgieCore_Verify
        PUBLIC  RgieCore_Tick
        PUBLIC  RgieCore_Execute
        PUBLIC  RgieCore_LastError

        ; Genesis* aliases for supporting modules
        PUBLIC  GenesisIntern
        PUBLIC  GenesisLearn
        PUBLIC  GenesisEspScore
        PUBLIC  GenesisGenerate
        PUBLIC  GenesisArithmetic
        PUBLIC  GenesisPing
        PUBLIC  GenesisSetTscPerMs
        PUBLIC  GenesisPlan
        PUBLIC  GenesisVerify
        PUBLIC  GenesisTick
        PUBLIC  GenesisExecute
        PUBLIC  GenesisLastError

;------------------------------------------------------------------------------
; RgieCore_Size -> rax = required caller-owned state bytes
;------------------------------------------------------------------------------
RgieCoreImpl_Size PROC
        mov     rax, GS_TOTAL
        ret
RgieCoreImpl_Size ENDP

;------------------------------------------------------------------------------
; RgieCore_Init(rcx=state) -> rax = 0 ok / ERR_NULLPTR
; Zeroes the block, seeds RNG, sets defaults. Host must call
; RgieCore_SetTscPerMs after calibrating TSC frequency.
;------------------------------------------------------------------------------
RgieCoreImpl_Init PROC
        test    rcx, rcx
        jnz     gi_ok
        mov     eax, ERR_NULLPTR
        ret
gi_ok:
        mov     r8, rcx
        mov     rdi, rcx
        mov     rcx, GS_TOTAL
        xor     eax, eax
        rep     stosb
        mov     qword ptr [r8+GS_MAGIC], GEN_MAGIC
        mov     qword ptr [r8+GS_VERSION], GEN_VERSION
        mov     rax, 9E3779B97F4A7C15h      ; golden ratio seed (xorshift)
        mov     [r8+GS_RNG], rax
        mov     qword ptr [r8+GS_TSC_PER_MS], 3000000  ; ~3GHz default
        mov     qword ptr [r8+GS_EXEC_PREV], -1
        xor     eax, eax
        ret
RgieCoreImpl_Init ENDP

;------------------------------------------------------------------------------
; gIsDelim(al=char) -> ZF=1 if delimiter. clobbers r10,r11 only.
; Table holds 0/1, so compare against 1 (cmp ...,0 set ZF for NON-delimiters).
;------------------------------------------------------------------------------
gIsDelim PROC
        lea     r10, gDelimTab
        movzx   r11d, al
        cmp     byte ptr [r10+r11], 1
        ret
gIsDelim ENDP

;------------------------------------------------------------------------------
; gIntern(rbx=state, rdx=ptr, r8=len) -> rax = id or -1 (err in GS_LAST_ERR)
; Dictionary dedup: first byte of each 32B slot = length, then raw bytes.
;------------------------------------------------------------------------------
gIntern PROC
        push    rcx
        push    r9
        push    r10
        push    r11
        cmp     r8, WORD_LEN_MAX
        ja      gi_bad
        test    r8, r8
        jz      gi_bad
        mov     r9d, [rbx+GS_VOCAB_CNT]
        xor     r10d, r10d
gi_scan:
        cmp     r10d, r9d
        jae     gi_new
        mov     rax, r10
        shl     rax, 5
        lea     rcx, [rbx+GS_VOCAB]
        add     rcx, rax                ; slot
        movzx   r11d, byte ptr [rcx]
        cmp     r11, r8
        jne     gi_next
        xor     esi, esi
gi_cmp:
        cmp     rsi, r8
        jae     gi_found
        mov     al, [rdx+rsi]
        cmp     al, [rcx+rsi+1]
        jne     gi_next
        inc     rsi
        jmp     gi_cmp
gi_found:
        mov     eax, r10d
        jmp     gi_out
gi_next:
        inc     r10d
        jmp     gi_scan
gi_new:
        cmp     r9d, VOCAB_MAX
        jae     gi_full
        mov     eax, r9d
        mov     r10, rax
        shl     r10, 5
        lea     rcx, [rbx+GS_VOCAB]
        add     rcx, r10
        mov     [rcx], r8b
        xor     esi, esi
gi_copy:
        cmp     rsi, r8
        jae     gi_copied
        mov     al, [rdx+rsi]
        mov     [rcx+rsi+1], al
        inc     rsi
        jmp     gi_copy
gi_copied:
        ; gi_copy overwrote AL; return the new zero-based slot = ORIGINAL count.
        mov     eax, r9d                ; r9d = count loaded at gi entry, never modified
        inc     dword ptr [rbx+GS_VOCAB_CNT]
        jmp     gi_out
gi_full:
        mov     qword ptr [rbx+GS_LAST_ERR], ERR_VOCAB_FULL
        mov     rax, -1
        jmp     gi_out
gi_bad:
        mov     qword ptr [rbx+GS_LAST_ERR], ERR_BAD_TOKEN
        mov     rax, -1
gi_out:
        pop     r11
        pop     r10
        pop     r9
        pop     rcx
        ret
gIntern ENDP

;------------------------------------------------------------------------------
; RgieCore_Intern(rcx=state, rdx=ptr, r8=len) -> rax = id or -1
;------------------------------------------------------------------------------
RgieCoreImpl_Intern PROC
        push    rbx
        mov     rbx, rcx
        call    gIntern
        pop     rbx
        ret
RgieCoreImpl_Intern ENDP

;------------------------------------------------------------------------------
; RgieCore_Learn(rcx=state, rdx=text, r8=len) -> rax = tokens ingested
; Tokenizes on delimiters, interns, counts occurrences, learns transitions
; (prev -> cur) in the 256x256 dword matrix. First-order Markov backbone.
;------------------------------------------------------------------------------
RgieCoreImpl_Learn PROC
        push    rbp
        push    rbx
        push    r12
        push    r13
        push    r14
        push    r15
        sub     rsp, 8                  ; align for internal calls
        mov     rbx, rcx
        mov     r12, rdx                ; text
        mov     r13, r8                 ; len
        xor     r14, r14                ; pos
        mov     r15d, -1                ; prev id (dword sentinel)
        xor     ebp, ebp                ; token count
gl_loop:
        cmp     r14, r13
        jae     gl_done
gl_skip:
        cmp     r14, r13
        jae     gl_done
        mov     al, [r12+r14]
        call    gIsDelim
        jnz     gl_tok
        inc     r14
        jmp     gl_skip
gl_tok:
        mov     r9, r14                 ; token start (gIsDelim preserves r9)
gl_scan:
        cmp     r14, r13
        jae     gl_tend
        mov     al, [r12+r14]
        call    gIsDelim
        jz      gl_tend
        inc     r14
        jmp     gl_scan
gl_tend:
        mov     rdx, r12
        add     rdx, r9
        mov     r8, r14
        sub     r8, r9
        call    gIntern
        test    rax, rax
        js      gl_loop                 ; err already recorded
        mov     r11d, eax               ; id
        lea     r10, [rbx+GS_WCOUNT]
        inc     qword ptr [r10+r11*8]
        inc     rbp
        cmp     r15d, -1
        je      gl_setp
        mov     eax, r15d
        shl     eax, 8                  ; prev*256
        add     eax, r11d
        lea     r10, [rbx+GS_TRANS]
        inc     dword ptr [r10+rax*4]
gl_setp:
        mov     r15d, r11d
        jmp     gl_loop
gl_done:
        mov     rax, rbp
        add     rsp, 8
        pop     r15
        pop     r14
        pop     r13
        pop     r12
        pop     rbx
        pop     rbp
        ret
RgieCoreImpl_Learn ENDP

;------------------------------------------------------------------------------
; gRand(rbx=state) -> rax = xorshift64*... plain xorshift64, clobbers rdx
;------------------------------------------------------------------------------
gRand PROC
        mov     rax, [rbx+GS_RNG]
        mov     rdx, rax
        shl     rdx, 13
        xor     rax, rdx
        mov     rdx, rax
        shr     rdx, 7
        xor     rax, rdx
        mov     rdx, rax
        shl     rdx, 17
        xor     rax, rdx
        mov     [rbx+GS_RNG], rax
        ret
gRand ENDP

;------------------------------------------------------------------------------
; gEspShared(ecx=a, edx=b, rbx=state) -> eax = shared-predecessor similarity only
;   sum over predecessors p of min(trans[p][a], trans[p][b]), accumulated in 64 bits,
;   saturated at 0xFFFF; a == b -> 10000h; ids >= VOCAB_MAX -> 0, LastError ERR_BADID.
;   Used by gAim for its x8 context boost (the direct edge ctx->candidate is already the
;   AIM transition term there; adding direct edges again made generation step back along
;   reverse edges - regress P79-GENERATE/BUDGET, P82-EXECUTE). Clobbers rax, r8-r11, esi.
; No vector units required - scalar loop.
;------------------------------------------------------------------------------
gEspShared PROC
        cmp     ecx, VOCAB_MAX          ; ids index a 256-row matrix: reject out-of-range ids
        jae     ge_oob
        cmp     edx, VOCAB_MAX
        jae     ge_oob
        push    rdx                     ; keep b
        cmp     ecx, edx
        jne     ge_go
        mov     eax, 10000h             ; identical -> strong score
        pop     rdx
        ret
ge_go:
        mov     r8d, [rbx+GS_VOCAB_CNT]
        xor     r9d, r9d                ; sum (64-bit accumulate: no 32-bit wrap before saturation)
        xor     r10d, r10d              ; p
ge_loop:
        cmp     r10d, r8d
        jae     ge_done
        mov     eax, r10d
        shl     eax, 8                  ; p*256 = row base
        lea     r11, [rbx+GS_TRANS]
        mov     edx, eax                ; keep row base
        add     eax, ecx                ; + a -> index of trans[p][a]
        mov     esi, [r11+rax*4]        ; ta = trans[p][a]  (esi free: callers hold state in rbx/r12+)
        test    esi, esi
        jz      ge_next
        add     edx, dword ptr [rsp]    ; + b  -> index of trans[p][b]
        mov     edx, [r11+rdx*4]        ; tb
        cmp     esi, edx
        jbe     ge_min
        mov     esi, edx
ge_min:
        add     r9, rsi                 ; rsi = zero-extended esi; 64-bit (was add r9d: wrapped at 2^32)
ge_next:
        inc     r10d
        jmp     ge_loop
ge_done:
        mov     eax, 0FFFFh             ; saturate the 64-bit sum
        cmp     r9, rax
        jae     ge_ret
        mov     eax, r9d
ge_ret:
        pop     rdx
        ret
ge_oob:
        mov     qword ptr [rbx+GS_LAST_ERR], ERR_BADID
        xor     eax, eax
        ret
gEspShared ENDP

;------------------------------------------------------------------------------
; gEspScore(ecx=a, edx=b, rbx=state) -> eax = ESP similarity (exported by RgieCore_EspScore)
; score(a,b) = sum over predecessors p of min(trans[p][a], trans[p][b])   (shared predecessors)
;            + trans[a][b] + trans[b][a]                                (direct edges, either direction)
; 64-bit sum saturated at 0xFFFF (min(min(S,FFFF)+D,FFFF) == min(S+D,FFFF) for S,D >= 0);
; a == b -> 10000h; ids >= VOCAB_MAX -> 0, LastError ERR_BADID.
; Direct-edge term: Oh G decision 2026-12-08 02:46 ET (docs/rgie/BRIDGE_ABI_PROPOSAL.md).
; Clobbers rax, r8-r11, esi (the exported wrapper saves RSI); preserves ecx, edx.
;------------------------------------------------------------------------------
gEspScore PROC
        cmp     ecx, VOCAB_MAX
        jae     es_oob
        cmp     edx, VOCAB_MAX
        jae     es_oob
        cmp     ecx, edx
        je      es_shared_only          ; identical ids: 10000h from gEspShared, no direct term
        call    gEspShared              ; eax = shared part (<= 0FFFFh); ecx/edx preserved
        mov     r9d, eax                ; 64-bit sum (upper half zeroed)
        lea     r11, [rbx+GS_TRANS]
        mov     eax, ecx
        shl     eax, 8
        add     eax, edx                ; a*256 + b (both < VOCAB_MAX: in bounds)
        mov     esi, [r11+rax*4]        ; trans[a][b]
        add     r9, rsi
        mov     eax, edx
        shl     eax, 8
        add     eax, ecx                ; b*256 + a
        mov     esi, [r11+rax*4]        ; trans[b][a]
        add     r9, rsi
        mov     eax, 0FFFFh
        cmp     r9, rax
        jae     es_ret
        mov     eax, r9d
es_ret:
        ret
es_shared_only:
        jmp     gEspShared
es_oob:
        mov     qword ptr [rbx+GS_LAST_ERR], ERR_BADID
        xor     eax, eax
        ret
gEspScore ENDP

;------------------------------------------------------------------------------
; RgieCore_EspScore(rcx=state, edx=a, r8d=b) -> rax score
;------------------------------------------------------------------------------
RgieCoreImpl_EspScore PROC
        push    rbx
        mov     rbx, rcx
        mov     ecx, edx
        mov     edx, r8d
        call    gEspScore
        pop     rbx
        ret
RgieCoreImpl_EspScore ENDP

;------------------------------------------------------------------------------
; RgieCore_EdgeUpsert(rcx=state, edx=fromId, r8d=toId, r9d=weight) (PROPOSED, see
; docs/rgie/BRIDGE_ABI_PROPOSAL.md) -> rax = new trans[from][to] (u32, saturating) or
; -1 (LastError ERR_BADID if an id >= vocab count; null state -> -1, no LastError).
; Adds `weight` observations of the edge from -> to to the 256x256 transition matrix,
; exactly what Learn does per adjacent token pair, but addressed by id.
;------------------------------------------------------------------------------
RgieCoreImpl_EdgeUpsert PROC
        test    rcx, rcx
        jz      eu_null
        mov     r10d, [rcx+GS_VOCAB_CNT]
        cmp     edx, r10d
        jae     eu_bad
        cmp     r8d, r10d
        jae     eu_bad
        mov     eax, edx
        shl     eax, 8
        add     eax, r8d                ; index = from*256 + to  (< 65536)
        lea     r11, [rcx+GS_TRANS]
        mov     r10d, [r11+rax*4]
        add     r10d, r9d
        jnc     eu_store
        mov     r10d, 0FFFFFFFFh        ; saturate
eu_store:
        mov     [r11+rax*4], r10d
        mov     eax, r10d               ; zero-extends into rax
        ret
eu_bad:
        mov     qword ptr [rcx+GS_LAST_ERR], ERR_BADID
eu_null:
        mov     rax, -1
        ret
RgieCoreImpl_EdgeUpsert ENDP

;------------------------------------------------------------------------------
; gAim(rbx=state, rcx=ctx dword ids, edx=count) -> fills GS_SCORES (256 q),
; returns eax = vocab count. AIM rank = sum(trans[ctx_i][v] * (i+1)) with an
; ESP semantic boost against the most recent context id, scaled x8.
;------------------------------------------------------------------------------
gAim PROC
        push    r12
        push    r13
        push    r14
        push    r15
        push    rsi
        mov     r12, rcx                ; ctx
        mov     r13d, edx               ; count
        lea     rdi, [rbx+GS_SCORES]
        mov     ecx, VOCAB_MAX
        xor     eax, eax
        rep     stosq                   ; zero scores
        xor     r14d, r14d              ; i
ga_outer:
        cmp     r14d, r13d
        jae     ga_esp
        mov     eax, [r12+r14*4]
        cmp     eax, [rbx+GS_VOCAB_CNT]
        jae     ga_next
        shl     eax, 8                  ; row base (dword index)
        mov     r10d, eax
        lea     r15d, [r14d+1]          ; recency weight
        xor     r9d, r9d                ; v
ga_inner:
        cmp     r9d, [rbx+GS_VOCAB_CNT]
        jae     ga_next
        mov     ecx, r10d
        add     ecx, r9d
        lea     rsi, [rbx+GS_TRANS]
        mov     eax, [rsi+rcx*4]
        test    eax, eax
        jz      ga_vnext
        imul    rax, r15                ; t * weight
        lea     rsi, [rbx+GS_SCORES]
        add     [rsi+r9*8], rax
ga_vnext:
        inc     r9d
        jmp     ga_inner
ga_next:
        inc     r14d
        jmp     ga_outer
ga_esp:
        ; find most recent valid ctx id -> r15d
        mov     r14d, r13d
ga_find:
        test    r14d, r14d
        jz      ga_done
        dec     r14d
        mov     eax, [r12+r14*4]
        cmp     eax, [rbx+GS_VOCAB_CNT]
        jae     ga_find
        mov     r15d, eax
        xor     r9d, r9d
ga_eloop:
        cmp     r9d, [rbx+GS_VOCAB_CNT]
        jae     ga_done
        cmp     r9d, r15d               ; candidate == most recent ctx id:
        je      ga_enext                ;   identical-score boost would repeat it forever
        lea     rsi, [rbx+GS_SCORES]
        cmp     qword ptr [rsi+r9*8], 0
        je      ga_enext
        mov     ecx, r15d
        mov     edx, r9d
        push    r9                      ; gEspShared clobbers r8-r11 (r9 = its sum)
        call    gEspShared              ; rax = shared-predecessor score (see gEspShared)
        pop     r9
        shl     eax, 3                  ; x8 boost
        lea     rsi, [rbx+GS_SCORES]
        mov     ecx, eax
        add     [rsi+r9*8], rcx
ga_enext:
        inc     r9d
        jmp     ga_eloop
ga_done:
        mov     eax, [rbx+GS_VOCAB_CNT]
        pop     rsi
        pop     r15
        pop     r14
        pop     r13
        pop     r12
        ret
gAim ENDP

;------------------------------------------------------------------------------
; RgieCore_Aim(rcx=state, rdx=ctx ids, r8d=count, r9=outScores qwords[256])
; Copies GS_SCORES to caller buffer. -> rax = candidate count
;------------------------------------------------------------------------------
RgieCoreImpl_Aim PROC
        push    rbx
        push    r12
        push    r13
        mov     rbx, rcx
        mov     r12, r9                 ; out
        mov     rcx, rdx
        mov     edx, r8d
        call    gAim
        mov     r13d, eax
        mov     rdi, r12                ; dest
        lea     rsi, [rbx+GS_SCORES]    ; src
        mov     ecx, VOCAB_MAX
        rep     movsq                   ; out[256] <- scores[256]
        mov     eax, r13d
        pop     r13
        pop     r12
        pop     rbx
        ret
RgieCoreImpl_Aim ENDP

;------------------------------------------------------------------------------
; gRingPush(ecx=id, rbx=state): push id onto CTX ring (shift if full)
;------------------------------------------------------------------------------
gRingPush PROC
        push    r10
        mov     eax, [rbx+GS_CTX_CNT]
        cmp     eax, CTX_MAX
        jb      grp_push
        lea     rdi, [rbx+GS_CTX]
        mov     r10d, CTX_MAX-1
grp_shift:
        mov     eax, [rdi+4]
        mov     [rdi], eax
        add     rdi, 4
        dec     r10d
        jnz     grp_shift
        mov     [rbx+GS_CTX+(CTX_MAX-1)*4], ecx
        pop     r10
        ret
grp_push:
        mov     [rbx+GS_CTX+rax*4], ecx
        inc     dword ptr [rbx+GS_CTX_CNT]
        pop     r10
        ret
gRingPush ENDP

;------------------------------------------------------------------------------
; gCheckBudget(rbx=state) -> eax=1 if LAT_ACCUM > ewma(ms)*tsc_per_ms
; No budget limit (eax=0) while tsc_per_ms == 0 or PING_EWMA == 0, i.e. until the
; first Ping establishes an EWMA (owner decision 2026-12-08).
;------------------------------------------------------------------------------
gCheckBudget PROC
        mov     rax, [rbx+GS_TSC_PER_MS]
        test    rax, rax
        jz      cb_ok
        mov     rcx, [rbx+GS_PING_EWMA]
        test    rcx, rcx
        jz      cb_ok                   ; EWMA == 0: no Ping yet -> no budget limit
        imul    rcx, rax
        shr     rcx, 16                 ; fixed 16.16 -> ticks
        cmp     [rbx+GS_LAT_ACCUM], rcx
        jbe     cb_ok
        mov     eax, 1
        ret
cb_ok:
        xor     eax, eax
        ret
gCheckBudget ENDP

;------------------------------------------------------------------------------
; RgieCore_Generate(rcx=state, rdx=seedIds, r8d=seedCount, r9=outIds,
;                 [rsp+28h]=maxLen dword) -> rax = generated length
; Autonomous bounded continuation: AIM-scored greedy selection with RNG
; tie-break, per-token RDTSC latency accumulation vs ping budget.
;------------------------------------------------------------------------------
RgieCoreImpl_Generate PROC
        push    rbp
        mov     ebp, dword ptr [rsp+30h]        ; maxLen (5th arg)
        push    rbx
        push    r12
        push    r13
        push    r14
        push    r15
        push    rsi
        mov     rbx, rcx
        mov     r12, rdx
        mov     r13d, r8d
        mov     r14, r9
        test    rbx, rbx                ; invalid inputs: null state/out -> 0 tokens, no access
        jz      gg_null
        test    r14, r14
        jz      gg_null
        test    r12, r12
        jnz     gg_args_ok
        test    r13d, r13d              ; null seed array only valid with seedCount == 0
        jnz     gg_null
gg_args_ok:
        xor     r10d, r10d
gg_seed:
        cmp     r10d, r13d
        jae     gg_seeded
        cmp     r10d, CTX_MAX
        jae     gg_seeded
        mov     eax, [r12+r10*4]
        mov     [rbx+GS_CTX+r10*4], eax
        inc     r10d
        jmp     gg_seed
gg_seeded:
        mov     [rbx+GS_CTX_CNT], r10d
        rdtsc
        shl     rdx, 32
        or      rax, rdx
        mov     r15, rax                ; lastTsc
        xor     r13d, r13d              ; n generated
gg_loop:
        cmp     r13d, ebp               ; caller output capacity / explicit token limit
        jae     gg_done
        test    dword ptr [rbx+GS_FLAGS], FL_CANCEL
        jnz     gg_done                 ; cancellation requested by the host
        call    gCheckBudget
        test    eax, eax
        jnz     gg_budget
        lea     rcx, [rbx+GS_CTX]
        mov     edx, [rbx+GS_CTX_CNT]
        call    gAim
        xor     r9d, r9d                ; v
        xor     r10d, r10d              ; bestV
        xor     r11, r11                ; bestScore
        lea     rsi, [rbx+GS_SCORES]
gg_pick:
        cmp     r9d, [rbx+GS_VOCAB_CNT]
        jae     gg_picked
        mov     rax, [rsi+r9*8]
        cmp     rax, r11
        jb      gg_pnext
        ja      gg_take
        call    gRand                   ; tie -> random
        test    al, 1
        jz      gg_pnext
        mov     rax, r11                ; tie: gRand clobbered rax; score == bestScore
gg_take:
        mov     r11, rax
        mov     r10d, r9d
gg_pnext:
        inc     r9d
        jmp     gg_pick
gg_picked:
        test    r11, r11
        jz      gg_dry
        mov     [r14+r13*4], r10d
        inc     r13d
        mov     ecx, r10d
        call    gRingPush
        ; latency accounting (ping compensation)
        rdtsc
        shl     rdx, 32
        or      rax, rdx                ; rax = now
        sub     rax, r15                ; rax = delta
        add     [rbx+GS_LAT_ACCUM], rax
        add     r15, rax                ; r15 = now
        jmp     gg_loop
gg_budget:
        or      dword ptr [rbx+GS_FLAGS], FL_BUDGET
        jmp     gg_done
gg_null:
        xor     r13d, r13d
        jmp     gg_done
gg_dry:
        or      dword ptr [rbx+GS_FLAGS], FL_DRY
gg_done:
        mov     rax, r13
        pop     rsi
        pop     r15
        pop     r14
        pop     r13
        pop     r12
        pop     rbx
        pop     rbp
        ret
RgieCoreImpl_Generate ENDP

;------------------------------------------------------------------------------
; RgieCore_Arithmetic(rcx=state, edx=op, r8=a, r9=b, [rsp+28h]=out128)
; -> rax = 0 ok, 1 overflow, 2 div0, 4 bad op, 8 null out. Exact integer
; arithmetic, 128-bit results for mul; carry/borrow/overflow via RFLAGS.
;------------------------------------------------------------------------------
RgieCoreImpl_Arithmetic PROC
        push    rbp
        mov     rbp, [rsp+30h]          ; out128 (5th arg)
        push    rbx
        mov     rbx, rcx
        test    rbp, rbp
        jnz     ar_go
        mov     eax, ERR_NULLPTR
        jmp     ar_out
ar_go:
        cmp     edx, OP_ADD
        je      ar_add
        cmp     edx, OP_SUB
        je      ar_sub
        cmp     edx, OP_MUL
        je      ar_mul
        cmp     edx, OP_DIV
        je      ar_div
        cmp     edx, OP_MOD
        je      ar_mod
        mov     eax, ERR_BADOP
        jmp     ar_err
ar_add:
        mov     rax, r8
        add     rax, r9
        mov     [rbp], rax
        setc    al
        movzx   eax, al
        mov     [rbp+8], rax
        jmp     ar_out
ar_sub:
        mov     rax, r8
        sub     rax, r9
        mov     [rbp], rax
        setc    al
        movzx   eax, al
        mov     [rbp+8], rax
        jmp     ar_out
ar_mul:
        mov     rax, r8
        mul     r9
        mov     [rbp], rax
        mov     [rbp+8], rdx
        xor     eax, eax
        test    rdx, rdx                ; unsigned overflow iff hi != 0
        setnz   al
        jmp     ar_out
ar_div:
        test    r9, r9
        jz      ar_div0
        mov     rax, r8
        xor     edx, edx
        div     r9
        mov     [rbp], rax
        mov     qword ptr [rbp+8], 0
        xor     eax, eax
        jmp     ar_out
ar_mod:
        test    r9, r9
        jz      ar_div0
        mov     rax, r8
        xor     edx, edx
        div     r9
        mov     [rbp], rdx
        mov     qword ptr [rbp+8], 0
        xor     eax, eax
        jmp     ar_out
ar_div0:
        mov     eax, ERR_DIVZERO
ar_err:
        mov     [rbx+GS_LAST_ERR], rax
        jmp     ar_out
ar_out:
        pop     rbx
        pop     rbp
        ret
RgieCoreImpl_Arithmetic ENDP

;------------------------------------------------------------------------------
; RgieCore_Ping(rcx=state, edx=latencyMs): EWMA update (fixed 16.16, 1/8 alpha)
;------------------------------------------------------------------------------
RgieCoreImpl_Ping PROC
        mov     r8, rcx
        mov     eax, edx
        shl     rax, 16                 ; ms -> 16.16
        mov     rcx, [r8+GS_PING_EWMA]
        mov     rdx, rax
        sub     rdx, rcx
        sar     rdx, 3
        add     rcx, rdx
        mov     [r8+GS_PING_EWMA], rcx
        ret
RgieCoreImpl_Ping ENDP

;------------------------------------------------------------------------------
; RgieCore_SetTscPerMs(rcx=state, rdx=ticks): host calibration hook
;------------------------------------------------------------------------------
RgieCoreImpl_SetTscPerMs PROC
        mov     [rcx+GS_TSC_PER_MS], rdx
        ret
RgieCoreImpl_SetTscPerMs ENDP

;------------------------------------------------------------------------------
; RgieCore_Plan(rcx=state, rdx=goalIds, r8d=goalCount, r9=outPlan[PLAN_MAX])
; Goal decomposition: goals first, then each goal's top-2 learned
; continuations as subgoals. -> rax = plan length. Resets execution state.
;------------------------------------------------------------------------------
RgieCoreImpl_Plan PROC
        push    rbx
        push    r12
        push    r13
        push    r14
        push    r15
        mov     rbx, rcx
        mov     r12, rdx                ; goals
        mov     r13d, r8d
        mov     r14, r9                 ; out plan
        mov     eax, r13d
        cmp     eax, GOAL_MAX
        jbe     gp_gc
        mov     eax, GOAL_MAX
gp_gc:
        mov     r13d, eax               ; clamped goal count
        mov     [rbx+GS_GOAL_CNT], eax
        xor     ecx, ecx
gp_gcopy:                               ; store goal set in state
        cmp     ecx, r13d
        jae     gp_gdone
        mov     eax, [r12+rcx*4]
        mov     [rbx+GS_GOAL+rcx*4], eax
        inc     ecx
        jmp     gp_gcopy
gp_gdone:
        xor     r15d, r15d              ; out len
        xor     ecx, ecx
gp_pcopy:                               ; plan = goals
        cmp     ecx, r13d
        jae     gp_sub
        mov     eax, [r12+rcx*4]
        mov     [r14+r15*4], eax
        inc     r15d
        inc     ecx
        jmp     gp_pcopy
gp_sub:                                 ; subgoals: top-2 continuations each
        xor     r9d, r9d                ; goal idx (g9..g12 volatile, no calls)
        mov     r10d, [rbx+GS_VOCAB_CNT]
gp_gloop:
        cmp     r9d, r13d
        jae     gp_fin
        mov     eax, [r12+r9*4]
        cmp     eax, r10d
        jae     gp_gnext
        shl     eax, 8                  ; row base (dword index)
        lea     rsi, [rbx+rax*4+GS_TRANS] ; absolute row pointer
        xor     r11d, r11d              ; v
        xor     ecx, ecx                ; best1 val
        xor     edx, edx                ; best1 id
        xor     r8d, r8d                ; best2 val
        push    rdi                     ; best2 id
        xor     edi, edi
gp_row:
        cmp     r11d, r10d
        jae     gp_rowdone
        mov     eax, [rsi+r11*4]        ; trans[goal][v]
        cmp     eax, ecx
        jbe     gp_chk2
        mov     r8d, ecx                ; demote best1 -> best2
        mov     edi, edx
        mov     ecx, eax
        mov     edx, r11d
        jmp     gp_rnext
gp_chk2:
        cmp     eax, r8d
        jbe     gp_rnext
        mov     r8d, eax
        mov     edi, r11d
gp_rnext:
        inc     r11d
        jmp     gp_row
gp_rowdone:
        test    ecx, ecx                ; append best1 if learned
        jz      gp_pop
        cmp     r15d, PLAN_MAX
        jae     gp_pop
        mov     [r14+r15*4], edx
        inc     r15d
        test    r8d, r8d                ; append best2 if learned
        jz      gp_pop
        cmp     r15d, PLAN_MAX
        jae     gp_pop
        mov     [r14+r15*4], edi
        inc     r15d
gp_pop:
        pop     rdi
gp_gnext:
        inc     r9d
        jmp     gp_gloop
gp_fin:
        xor     ecx, ecx                ; state plan = out plan (Tick reads GS_PLAN)
gp_scopy:
        cmp     ecx, r15d
        jae     gp_sdone
        mov     eax, [r14+rcx*4]
        mov     [rbx+GS_PLAN+rcx*4], eax
        inc     ecx
        jmp     gp_scopy
gp_sdone:
        mov     [rbx+GS_PLAN_CNT], r15d
        mov     dword ptr [rbx+GS_PLAN_POS], 0
        mov     qword ptr [rbx+GS_LAT_ACCUM], 0
        mov     qword ptr [rbx+GS_EXEC_PREV], -1
        mov     dword ptr [rbx+GS_FLAGS], 0          ; fresh execution run
        mov     rax, r15
        pop     r15
        pop     r14
        pop     r13
        pop     r12
        pop     rbx
        ret
RgieCoreImpl_Plan ENDP

;------------------------------------------------------------------------------
; RgieCore_Verify(rcx=state, rdx=planIds, r8d=count) -> rax=0 pass, else step+1
; Evaluation: every adjacent pair must be linked by a learned transition
; (or be identical). Failures set FL_VERIFY_FAIL and LAST_ERR=100+idx.
;------------------------------------------------------------------------------
RgieCoreImpl_Verify PROC
        push    rbx
        push    r12
        push    r13
        push    r14
        mov     rbx, rcx
        mov     r12, rdx
        mov     r13d, r8d
        mov     r14d, [rbx+GS_VOCAB_CNT]
        xor     ecx, ecx
gv_idchk:
        cmp     ecx, r13d
        jae     gv_pairs
        cmp     [r12+rcx*4], r14d
        jae     gv_badid
        inc     ecx
        jmp     gv_idchk
gv_pairs:
        mov     ecx, 1
gv_loop:
        cmp     ecx, r13d
        jae     gv_pass
        mov     eax, [r12+rcx*4-4]      ; a
        mov     edx, [r12+rcx*4]        ; b
        cmp     eax, edx
        je      gv_next                 ; identical always fine
        shl     eax, 8
        add     eax, edx
        lea     r14, [rbx+GS_TRANS]
        cmp     dword ptr [r14+rax*4], 0
        jne     gv_next
        or      dword ptr [rbx+GS_FLAGS], FL_VERIFY_FAIL
        mov     eax, ecx
        add     eax, ERR_VERIFY_BASE
        mov     [rbx+GS_LAST_ERR], rax
        lea     eax, [ecx+1]
        jmp     gv_out
gv_next:
        inc     ecx
        jmp     gv_loop
gv_badid:
        mov     qword ptr [rbx+GS_LAST_ERR], ERR_BADID
        lea     eax, [ecx+1]
        jmp     gv_out
gv_pass:
        xor     eax, eax
gv_out:
        pop     r14
        pop     r13
        pop     r12
        pop     rbx
        ret
RgieCoreImpl_Verify ENDP

;------------------------------------------------------------------------------
; gExecId(ecx=id, rbx=state): bounded execution of one id - validates against
; previously executed id, updates ring + counts + EXEC_PREV.
; -> eax = 0 ok, 3 no learned transition (verify-style failure)
;------------------------------------------------------------------------------
gExecId PROC
        push    r10
        cmp     ecx, [rbx+GS_VOCAB_CNT]
        jae     gei_badid               ; id outside vocab -> no OOB WCOUNT write
        mov     rax, [rbx+GS_EXEC_PREV]
        cmp     rax, -1
        je      gei_go
        cmp     eax, ecx
        je      gei_go
        mov     edx, eax
        shl     edx, 8
        add     edx, ecx
        lea     r10, [rbx+GS_TRANS]
        cmp     dword ptr [r10+rdx*4], 0
        je      gei_fail
gei_go:
        call    gRingPush
        mov     eax, ecx
        mov     [rbx+GS_EXEC_PREV], rax
        lea     r10, [rbx+GS_WCOUNT]
        inc     qword ptr [r10+rcx*8]
        xor     eax, eax
        pop     r10
        ret
gei_badid:
        mov     qword ptr [rbx+GS_LAST_ERR], ERR_BADID
gei_fail:
        mov     eax, 3
        pop     r10
        ret
gExecId ENDP

;------------------------------------------------------------------------------
; RgieCore_Tick(rcx=state) -> rax: 0 working, 1 plan complete, 2 ping budget hit,
; 3 verify failure, 4 dry. One step of the autonomous execution loop.
;------------------------------------------------------------------------------
RgieCoreImpl_Tick PROC
        push    rbx
        mov     rbx, rcx
        rdtsc
        shl     rdx, 32
        or      rax, rdx
        mov     rcx, rax
        sub     rcx, [rbx+GS_LAST_TSC]
        add     [rbx+GS_LAT_ACCUM], rcx
        mov     [rbx+GS_LAST_TSC], rax
        mov     eax, [rbx+GS_PLAN_POS]
        cmp     eax, [rbx+GS_PLAN_CNT]
        jae     gt_gen
        ; execute next plan step
        mov     ecx, [rbx+GS_PLAN+rax*4]
        call    gExecId
        test    eax, eax
        jnz     gt_vfail
        inc     dword ptr [rbx+GS_PLAN_POS]
        mov     eax, [rbx+GS_PLAN_POS]
        cmp     eax, [rbx+GS_PLAN_CNT]
        jne     gt_ok
        or      dword ptr [rbx+GS_FLAGS], FL_DONE
        mov     eax, 1
        pop     rbx
        ret
gt_ok:
        xor     eax, eax
        pop     rbx
        ret
gt_gen:                                 ; no plan steps left: generate one token
        call    gCheckBudget
        test    eax, eax
        jnz     gt_budget
        lea     rcx, [rbx+GS_CTX]
        mov     edx, [rbx+GS_CTX_CNT]
        call    gAim
        xor     r9d, r9d
        xor     r10d, r10d
        xor     r11, r11
        lea     rsi, [rbx+GS_SCORES]
gt_pick:
        cmp     r9d, [rbx+GS_VOCAB_CNT]
        jae     gt_picked
        mov     rax, [rsi+r9*8]
        cmp     rax, r11
        jbe     gt_pnext
        mov     r11, rax
        mov     r10d, r9d
gt_pnext:
        inc     r9d
        jmp     gt_pick
gt_picked:
        test    r11, r11
        jz      gt_dry
        mov     ecx, r10d
        call    gExecId
        test    eax, eax
        jnz     gt_vfail
        xor     eax, eax
        pop     rbx
        ret
gt_budget:
        or      dword ptr [rbx+GS_FLAGS], FL_BUDGET
        mov     eax, 2
        pop     rbx
        ret
gt_dry:
        or      dword ptr [rbx+GS_FLAGS], FL_DRY
        mov     eax, 4
        pop     rbx
        ret
gt_vfail:
        or      dword ptr [rbx+GS_FLAGS], FL_VERIFY_FAIL
        mov     eax, 3
        pop     rbx
        ret
RgieCoreImpl_Tick ENDP

;------------------------------------------------------------------------------
; RgieCore_Execute(rcx=state, edx=maxSteps) -> rax final Tick status.
; Autonomous bounded loop: tick -> on verify failure attempt correction
; (replace failed step with best AIM continuation, up to 3 tries), continue.
;------------------------------------------------------------------------------
RgieCoreImpl_Execute PROC
        push    rbx
        push    r12
        push    r13
        push    r14
        push    r15
        sub     rsp, 20h                ; shadow space for the exported wrappers we call (entry rsp = 8 mod 16, 5 pushes -> aligned)
        mov     rbx, rcx
        mov     r12d, edx               ; remaining steps = explicit step limit
ge_loop:
        test    dword ptr [rbx+GS_FLAGS], FL_CANCEL
        jnz     ge_cancel
        test    r12d, r12d
        jz      ge_steps
        mov     rcx, rbx
        call    RgieCore_Tick
        test    eax, eax
        jz      ge_next
        cmp     eax, 3
        je      ge_correct
        jmp     ge_out                  ; 1 done / 2 budget / 4 dry
ge_next:
        dec     r12d
        jmp     ge_loop
ge_correct:
        mov     r13d, 3                 ; attempts
ge_c_loop:
        dec     r13d
        js      ge_out                  ; give up, return 3
        mov     rax, [rbx+GS_LAST_ERR]
        sub     eax, ERR_VERIFY_BASE    ; failed step idx
        jle     ge_out
        cmp     eax, [rbx+GS_PLAN_CNT]
        jae     ge_out
        ; context = plan[idx-1]; internal gAim(rbx=state, rcx=ctx, edx=count) fills GS_SCORES
        lea     rcx, [rbx+GS_PLAN+rax*4-4]
        mov     edx, 1
        call    gAim
        ; best candidate
        xor     r9d, r9d
        xor     r10d, r10d
        xor     r11, r11
        lea     rsi, [rbx+GS_SCORES]
ge_cpick:
        cmp     r9d, [rbx+GS_VOCAB_CNT]
        jae     ge_cpicked
        mov     rax, [rsi+r9*8]
        cmp     rax, r11
        jbe     ge_cpnext
        mov     r11, rax
        mov     r10d, r9d
ge_cpnext:
        inc     r9d
        jmp     ge_cpick
ge_cpicked:
        test    r11, r11
        jz      ge_out                  ; nothing learned -> uncorrectable
        mov     rax, [rbx+GS_LAST_ERR]
        sub     eax, ERR_VERIFY_BASE
        mov     [rbx+GS_PLAN+rax*4], r10d   ; replace failed step
        mov     r14, rax                ; save idx
        and     dword ptr [rbx+GS_FLAGS], not FL_VERIFY_FAIL
        mov     rcx, rbx                ; RgieCore_Verify(state, planIds, count)
        lea     rdx, [rbx+GS_PLAN]
        mov     r8d, [rbx+GS_PLAN_CNT]
        call    RgieCore_Verify
        test    eax, eax
        jz      ge_cok
        jmp     ge_c_loop               ; still failing -> retry
ge_cok:
        or      dword ptr [rbx+GS_FLAGS], FL_CORRECTED
        xor     eax, eax                ; repaired - keep executing
        jmp     ge_next
ge_steps:
        xor     eax, eax                ; step budget exhausted, still working
        jmp     ge_out
ge_cancel:
        mov     eax, 5                  ; cancelled by host (FL_CANCEL)
ge_out:
        add     rsp, 20h
        pop     r15
        pop     r14
        pop     r13
        pop     r12
        pop     rbx
        ret
RgieCoreImpl_Execute ENDP

;------------------------------------------------------------------------------
; RgieCore_LastError(rcx=state) -> rax = GS_LAST_ERR
;------------------------------------------------------------------------------
RgieCoreImpl_LastError PROC
        mov     rax, [rcx+GS_LAST_ERR]
        ret
RgieCoreImpl_LastError ENDP

;==============================================================================
; ABI-preserving export wrappers (added 2026-12-07 by Grok Bot verification run)
; The implementation procs (RgieCoreImpl_*) use RSI/RDI (rep stos/movs, scratch)
; without saving them, which violates the Windows x64 ABI and crashed every C
; caller.  Each export now saves all eight non-volatile GPRs, forwards the 5th
; stack argument unchanged, and calls the unmodified implementation.
; GenesisSize/GenesisInit/GenesisAim aliases removed: those names are owned by
; genesis_core.asm (different state layout); keeping both forced /FORCE links.
;==============================================================================
RGIE_ABI_WRAP MACRO pubname:REQ, implname:REQ, aliasname
pubname PROC FRAME
IFNB <aliasname>
aliasname::
ENDIF
        push    rbx
        .pushreg rbx
        push    rbp
        .pushreg rbp
        push    rsi
        .pushreg rsi
        push    rdi
        .pushreg rdi
        push    r12
        .pushreg r12
        push    r13
        .pushreg r13
        push    r14
        .pushreg r14
        push    r15
        .pushreg r15
        sub     rsp, 28h
        .allocstack 28h
        .endprolog
        mov     rax, [rsp+90h]          ; caller 5th arg (28h + 8*8 + 28h)
        mov     [rsp+20h], rax
        call    implname
        add     rsp, 28h
        pop     r15
        pop     r14
        pop     r13
        pop     r12
        pop     rdi
        pop     rsi
        pop     rbp
        pop     rbx
        ret
pubname ENDP
ENDM

        RGIE_ABI_WRAP RgieCore_Size, RgieCoreImpl_Size
        RGIE_ABI_WRAP RgieCore_Init, RgieCoreImpl_Init
        RGIE_ABI_WRAP RgieCore_Intern, RgieCoreImpl_Intern, GenesisIntern
        RGIE_ABI_WRAP RgieCore_Learn, RgieCoreImpl_Learn, GenesisLearn
        RGIE_ABI_WRAP RgieCore_EspScore, RgieCoreImpl_EspScore, GenesisEspScore
        RGIE_ABI_WRAP RgieCore_EdgeUpsert, RgieCoreImpl_EdgeUpsert
        RGIE_ABI_WRAP RgieCore_Aim, RgieCoreImpl_Aim
        RGIE_ABI_WRAP RgieCore_Generate, RgieCoreImpl_Generate, GenesisGenerate
        RGIE_ABI_WRAP RgieCore_Arithmetic, RgieCoreImpl_Arithmetic, GenesisArithmetic
        RGIE_ABI_WRAP RgieCore_Ping, RgieCoreImpl_Ping, GenesisPing
        RGIE_ABI_WRAP RgieCore_SetTscPerMs, RgieCoreImpl_SetTscPerMs, GenesisSetTscPerMs
        RGIE_ABI_WRAP RgieCore_Plan, RgieCoreImpl_Plan, GenesisPlan
        RGIE_ABI_WRAP RgieCore_Verify, RgieCoreImpl_Verify, GenesisVerify
        RGIE_ABI_WRAP RgieCore_Tick, RgieCoreImpl_Tick, GenesisTick
        RGIE_ABI_WRAP RgieCore_Execute, RgieCoreImpl_Execute, GenesisExecute
        RGIE_ABI_WRAP RgieCore_LastError, RgieCoreImpl_LastError, GenesisLastError

        END
