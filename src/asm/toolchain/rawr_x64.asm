; ==============================================================================
; rawr_x64.asm
; Pure MASM x64 Two-Pass Assembler & x86-64 Machine Code Encoder (Zero Deps)
; ==============================================================================

OPTION CASEMAP:NONE

EXTERNDEF GetStdHandle:PROC
EXTERNDEF WriteFile:PROC
EXTERNDEF ExitProcess:PROC

STD_OUTPUT_HANDLE   EQU -11

MAX_SYMBOLS         EQU 512
SYM_NAME_LEN        EQU 64
SYM_ENTRY_SIZE      EQU 80

MAX_FIXUPS          EQU 1024
FIXUP_ENTRY_SIZE    EQU 48

MAX_CODE_BUF        EQU 1048576

REG_RAX EQU 0
REG_RCX EQU 1
REG_RDX EQU 2
REG_RBX EQU 3
REG_RSP EQU 4
REG_RBP EQU 5
REG_RSI EQU 6
REG_RDI EQU 7
REG_R8  EQU 8
REG_R9  EQU 9
REG_R10 EQU 10
REG_R11 EQU 11
REG_R12 EQU 12
REG_R13 EQU 13
REG_R14 EQU 14
REG_R15 EQU 15
REG_INVALID EQU -1

.DATA
ALIGN 16

SymbolTable     DB (MAX_SYMBOLS * SYM_ENTRY_SIZE) DUP(0)
SymbolCount     DD 0

FixupTable      DB (MAX_FIXUPS * FIXUP_ENTRY_SIZE) DUP(0)
FixupCount      DD 0

ALIGN 16
CodeBuffer      DB MAX_CODE_BUF DUP(0)
CodeOffset      DD 0

szErrMsg        DB "RAWR_ASM: error at line %llu\n", 0
szDoneMsg       DB "RAWR_ASM: OK %llu bytes\n", 0
szFailMsg       DB "RAWR_ASM: FAILED %llu errors\n", 0

ALIGN 16
InputBuffer     DB MAX_CODE_BUF DUP(0)

.CODE

; -----------------------------------------------------------------------------
; EmitByte / EmitWord / EmitDword
; -----------------------------------------------------------------------------
EmitByte PROC
    push    rbx
    mov     ebx, DWORD PTR [CodeOffset]
    cmp     ebx, MAX_CODE_BUF - 1
    jae     @EbFail
    lea     rdx, CodeBuffer
    mov     BYTE PTR [rdx + rbx], cl
    inc     ebx
    mov     DWORD PTR [CodeOffset], ebx
    mov     eax, 1
    jmp     @EbExit
@EbFail:
    xor     eax, eax
@EbExit:
    pop     rbx
    ret
EmitByte ENDP

EmitWord PROC
    push    rbx
    mov     ebx, DWORD PTR [CodeOffset]
    cmp     ebx, MAX_CODE_BUF - 2
    jae     @EwFail
    lea     rdx, CodeBuffer
    mov     WORD PTR [rdx + rbx], cx
    add     ebx, 2
    mov     DWORD PTR [CodeOffset], ebx
    mov     eax, 1
    jmp     @EwExit
@EwFail:
    xor     eax, eax
@EwExit:
    pop     rbx
    ret
EmitWord ENDP

EmitDword PROC
    push    rbx
    mov     ebx, DWORD PTR [CodeOffset]
    cmp     ebx, MAX_CODE_BUF - 4
    jae     @EdFail
    lea     rdx, CodeBuffer
    mov     DWORD PTR [rdx + rbx], ecx
    add     ebx, 4
    mov     DWORD PTR [CodeOffset], ebx
    mov     eax, 1
    jmp     @EdExit
@EdFail:
    xor     eax, eax
@EdExit:
    pop     rbx
    ret
EmitDword ENDP

; -----------------------------------------------------------------------------
; Build_Rex_W: REX.W = 0x48 | (reg>>3)<<2 | (rm>>3)
; Input:  ECX = reg, EDX = rm
; Output: AL = REX byte
; -----------------------------------------------------------------------------
Build_Rex_W PROC
    mov     al, 48h
    test    ecx, 8
    jz      @NoRexR
    or      al, 04h
@NoRexR:
    test    edx, 8
    jz      @NoRexB
    or      al, 01h
@NoRexB:
    ret
Build_Rex_W ENDP

; -----------------------------------------------------------------------------
; Build_ModRM_RegReg: Mod=11b | (reg<<3) | rm
; Input:  ECX = reg, EDX = rm
; Output: EAX = ModR/M byte
; -----------------------------------------------------------------------------
Build_ModRM_RegReg PROC
    mov     eax, ecx
    and     eax, 7
    shl     eax, 3
    mov     edx, edx
    and     edx, 7
    or      eax, edx
    or      eax, 0C0h
    ret
Build_ModRM_RegReg ENDP

; -----------------------------------------------------------------------------
; Encode_Op_Reg64_Reg64: REX.W + Opcode + ModR/M(11, src, dst)
; Input:  CL = opcode, EDX = dst_reg, R8D = src_reg
; -----------------------------------------------------------------------------
Encode_Op_Reg64_Reg64 PROC
    push    rbx
    push    rsi
    push    rdi

    mov     ebx, ecx                    ; Opcode
    mov     esi, edx                    ; dst (rm)
    mov     edi, r8d                    ; src (reg)

    mov     ecx, edi                    ; reg = src
    mov     edx, esi                    ; rm  = dst
    call    Build_Rex_W
    mov     cl, al
    call    EmitByte

    mov     cl, bl
    call    EmitByte

    mov     ecx, edi                    ; reg = src
    mov     edx, esi                    ; rm  = dst
    call    Build_ModRM_RegReg
    mov     cl, al
    call    EmitByte

    pop     rdi
    pop     rsi
    pop     rbx
    ret
Encode_Op_Reg64_Reg64 ENDP

; -----------------------------------------------------------------------------
; Encode_Alu_Reg64_Imm32: REX.W + 81h + ModR/M(11, subop, dst) + imm32
; Input:  CL = subop, EDX = dst_reg, R8D = imm32
; -----------------------------------------------------------------------------
Encode_Alu_Reg64_Imm32 PROC
    push    rbx
    push    rsi
    push    rdi

    mov     ebx, ecx                    ; subop
    mov     esi, edx                    ; dst_reg
    mov     edi, r8d                    ; imm32

    xor     ecx, ecx                    ; reg = 0
    mov     edx, esi                    ; rm  = dst_reg
    call    Build_Rex_W
    mov     cl, al
    call    EmitByte

    mov     cl, 81h
    call    EmitByte

    mov     ecx, ebx                    ; reg = subop
    mov     edx, esi                    ; rm  = dst_reg
    call    Build_ModRM_RegReg
    mov     cl, al
    call    EmitByte

    mov     ecx, edi
    call    EmitDword

    pop     rdi
    pop     rsi
    pop     rbx
    ret
Encode_Alu_Reg64_Imm32 ENDP

; -----------------------------------------------------------------------------
; Encode_Mov_Reg64_Imm32: REX.W + C7h + ModR/M(11, 0, dst) + imm32
; Input:  ECX = dst_reg, EDX = imm32
; -----------------------------------------------------------------------------
Encode_Mov_Reg64_Imm32 PROC
    push    rbx
    push    rsi

    mov     ebx, ecx                    ; dst_reg
    mov     esi, edx                    ; imm32

    xor     ecx, ecx
    mov     edx, ebx
    call    Build_Rex_W
    mov     cl, al
    call    EmitByte

    mov     cl, 0C7h
    call    EmitByte

    xor     ecx, ecx                    ; /0
    mov     edx, ebx
    call    Build_ModRM_RegReg
    mov     cl, al
    call    EmitByte

    mov     ecx, esi
    call    EmitDword

    pop     rsi
    pop     rbx
    ret
Encode_Mov_Reg64_Imm32 ENDP

; -----------------------------------------------------------------------------
; Encode_Push_Reg64 / Encode_Pop_Reg64
; Input:  ECX = reg (0..15)
; -----------------------------------------------------------------------------
Encode_Push_Reg64 PROC
    push    rbx
    mov     ebx, ecx
    test    ebx, 8
    jz      @PushNoRex
    mov     cl, 41h                     ; REX.B
    call    EmitByte
@PushNoRex:
    mov     eax, ebx
    and     eax, 7
    add     al, 50h
    mov     cl, al
    call    EmitByte
    pop     rbx
    ret
Encode_Push_Reg64 ENDP

Encode_Pop_Reg64 PROC
    push    rbx
    mov     ebx, ecx
    test    ebx, 8
    jz      @PopNoRex
    mov     cl, 41h                     ; REX.B
    call    EmitByte
@PopNoRex:
    mov     eax, ebx
    and     eax, 7
    add     al, 58h
    mov     cl, al
    call    EmitByte
    pop     rbx
    ret
Encode_Pop_Reg64 ENDP

; -----------------------------------------------------------------------------
; Encode_Mov_Rm64_Reg64: REX.W + 89h + ModR/M(11, src, dst)
; Input:  CL = opcode (89h), EDX = dst_reg, R8D = src_reg
; -----------------------------------------------------------------------------
Encode_Mov_Rm64_Reg64 PROC
    push    rbx
    mov     ecx, r8d                    ; reg = src
    mov     edx, edx                    ; rm  = dst
    call    Build_Rex_W
    mov     cl, al
    call    EmitByte

    mov     cl, cl                      ; opcode already in CL
    call    EmitByte

    mov     ecx, r8d                    ; reg = src
    mov     edx, edx                    ; rm  = dst
    call    Build_ModRM_RegReg
    mov     cl, al
    call    EmitByte
    pop     rbx
    ret
Encode_Mov_Rm64_Reg64 ENDP

; -----------------------------------------------------------------------------
; Encode_Lea_Reg64_Mem: REX.W + 8Dh + ModR/M + SIB/Disp
; Input:  ECX = dst_reg, EDX = base_reg, R8D = index_reg (0xFFFF=none), R9D = disp32
; -----------------------------------------------------------------------------
Encode_Lea_Reg64_Mem PROC
    push    rbx
    mov     ebx, ecx                    ; dst_reg
    mov     esi, edx                    ; base_reg
    mov     edi, r8d                    ; index_reg
    mov     ecx, r9d                    ; disp32

    mov     ecx, edi                    ; reg = dst
    mov     edx, esi                    ; rm  = base
    call    Build_Rex_W
    mov     cl, al
    call    EmitByte

    mov     cl, 8Dh                     ; LEA opcode
    call    EmitByte

    ; ModR/M: mod=00, reg=dst, rm=base
    mov     eax, ecx
    and     eax, 7
    shl     eax, 3
    mov     edx, esi                    ; rm = base
    and     edx, 7
    or      eax, edx
    or      eax, 00h                    ; mod = 00
    mov     cl, al
    call    EmitByte

    ; SIB byte if needed
    mov     eax, esi                    ; base
    cmp     eax, 4
    je      @NeedSib
    cmp     edi, 0FFFFFFFFh
    je      @NoSib
    jmp     @NeedSib
@NeedSib:
    mov     eax, edi                    ; index
    and     eax, 7
    shl     eax, 3
    mov     edx, esi                    ; base
    and     edx, 7
    or      eax, edx
    or      eax, 00h                    ; scale=00
    mov     cl, al
    call    EmitByte
@NoSib:
    ; Disp32
    mov     ecx, r9d
    call    EmitDword

    pop     rbx
    ret
Encode_Lea_Reg64_Mem ENDP

; -----------------------------------------------------------------------------
; StrEqCS: Case-sensitive ASCII comparison
; Input:  RCX = str1, RDX = str2
; Output: EAX = 1 if equal, 0 otherwise
; -----------------------------------------------------------------------------
StrEqCS PROC
    push    rsi
    push    rdi
@@LoopCmp:
    mov     al, BYTE PTR [rcx]
    cmp     al, BYTE PTR [rdx]
    jne     @NotEq
    test    al, al
    jz      @IsEq
    inc     rcx
    inc     rdx
    jmp     @@LoopCmp
@IsEq:
    mov     eax, 1
    jmp     @Exit
@NotEq:
    xor     eax, eax
@Exit:
    pop     rdi
    pop     rsi
    ret
StrEqCS ENDP

; -----------------------------------------------------------------------------
; CopySymName: Copies up to SYM_NAME_LEN-1 chars into fixed slot
; Input:  RCX = dst slot, RDX = src ptr
; -----------------------------------------------------------------------------
CopySymName PROC
    push    rbx
    xor     r8d, r8d
@CopyLp:
    cmp     r8d, SYM_NAME_LEN - 1
    jae     @CopyTerm
    mov     al, BYTE PTR [rdx + r8]
    test    al, al
    jz      @CopyTerm
    mov     BYTE PTR [rcx + r8], al
    inc     r8d
    jmp     @CopyLp
@CopyTerm:
    mov     BYTE PTR [rcx + r8], 0
    pop     rbx
    ret
CopySymName ENDP

; -----------------------------------------------------------------------------
; DefineSymbol: Records label name + current CodeOffset; rejects duplicates
; Input:  RCX = label name ptr, EDX = offset
; Output: EAX = 0 on success, 1 on duplicate
; -----------------------------------------------------------------------------
DefineSymbol PROC
    push    rbx
    push    rsi
    push    rdi
    push    r12
    push    r13

    mov     r12, rcx                    ; symbol name
    mov     r13d, edx                   ; offset

    xor     esi, esi
@DupCheckLp:
    cmp     esi, DWORD PTR [SymbolCount]
    jae     @NoDup
    mov     rax, rsi
    imul    rax, rax, SYM_ENTRY_SIZE
    lea     rdi, SymbolTable
    add     rdi, rax
    mov     rcx, r12
    mov     rdx, rdi
    call    StrEqCS
    test    eax, eax
    jnz     @DupError
    inc     esi
    jmp     @DupCheckLp
@NoDup:

    mov     eax, [SymbolCount]
    imul    rax, rax, SYM_ENTRY_SIZE
    lea     rdi, SymbolTable
    add     rdi, rax

    xor     ecx, ecx
@CopySymNm:
    cmp     ecx, SYM_NAME_LEN - 1
    jae     @CopyTermSymNm
    mov     al, BYTE PTR [r12 + rcx]
    test    al, al
    jz      @CopyTermSymNm
    mov     BYTE PTR [rdi + rcx], al
    inc     ecx
    jmp     @CopySymNm
@CopyTermSymNm:
    mov     BYTE PTR [rdi + rcx], 0
    mov     DWORD PTR [rdi + 64], r13d
    mov     DWORD PTR [rdi + 68], 1

    inc     DWORD PTR [SymbolCount]
    mov     eax, 0
    jmp     @SymExit

@DupError:
    mov     eax, 1
@SymExit:
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
DefineSymbol ENDP

; -----------------------------------------------------------------------------
; AddRel32Fixup: Queues a rel32 branch/call relocation for Pass 2
; Input:  RCX = target symbol name, EDX = patch offset, R8D = next_ip
; Output: EAX = 0 on success
; -----------------------------------------------------------------------------
AddRel32Fixup PROC
    push    rbx
    push    rsi
    push    rdi
    push    r12
    push    r13
    push    r14

    mov     r12, rcx                    ; target name
    mov     r13d, edx                   ; patch offset
    mov     r14d, r8d                   ; next_ip

    mov     eax, DWORD PTR [FixupCount]
    cmp     eax, MAX_FIXUPS
    jae     @FixFail

    imul    rax, rax, FIXUP_ENTRY_SIZE
    lea     rdi, FixupTable
    add     rdi, rax

    xor     ecx, ecx
@CopyFixNm:
    cmp     ecx, 31
    jae     @CopyTermFixNm
    mov     al, BYTE PTR [r12 + rcx]
    test    al, al
    jz      @CopyTermFixNm
    mov     BYTE PTR [rdi + rcx], al
    inc     ecx
    jmp     @CopyFixNm
@CopyTermFixNm:
    mov     BYTE PTR [rdi + rcx], 0

    mov     eax, DWORD PTR [FixupCount]
    imul    eax, FIXUP_ENTRY_SIZE
    lea     rcx, FixupTable
    add     rcx, rax
    mov     DWORD PTR [rcx + 32], r13d   ; patch offset
    mov     DWORD PTR [rcx + 36], r14d   ; next_ip
    mov     DWORD PTR [rcx + 40], 0      ; rel_type = 0 (REL32)
    inc     DWORD PTR [FixupCount]

    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    xor     eax, eax
    ret

@FixFail:
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    mov     eax, 1
    ret
AddRel32Fixup ENDP

; -----------------------------------------------------------------------------
; ResolveFixups (Pass 2): Patches all rel32 targets in CodeBuffer
; Output: EAX = 0 if all resolved, 1 if unresolved symbol encountered
; -----------------------------------------------------------------------------
ResolveFixups PROC
    push    rbx
    push    rsi
    push    rdi
    push    r12
    push    r13
    sub     rsp, 20h

    xor     ebx, ebx                    ; fixup index
@FixLoop:
    cmp     ebx, DWORD PTR [FixupCount]
    jae     @FixAllResolved

    mov     eax, ebx
    imul    rax, rax, FIXUP_ENTRY_SIZE
    lea     rsi, FixupTable
    add     rsi, rax

    xor     r13d, r13d
@SymSearch:
    cmp     r13d, DWORD PTR [SymbolCount]
    jae     @UnresolvedErr
    mov     rax, r13
    imul    rax, rax, SYM_ENTRY_SIZE
    lea     rdi, SymbolTable
    add     rdi, rax
    mov     rcx, rsi
    mov     rdx, rdi
    call    StrEqCS
    test    eax, eax
    jnz     @SymFound
    inc     r13d
    jmp     @SymSearch

@SymFound:
    mov     eax, DWORD PTR [rdi + 64]   ; Target offset
    sub     eax, DWORD PTR [rsi + 36]   ; - NextIP
    mov     ecx, DWORD PTR [rsi + 32]   ; Patch offset
    lea     rdx, CodeBuffer
    mov     DWORD PTR [rdx + rcx], eax
    inc     ebx
    jmp     @FixLoop

@FixAllResolved:
    add     rsp, 20h
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    xor     eax, eax
    ret

@UnresolvedErr:
    add     rsp, 20h
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    mov     eax, 1
    ret
ResolveFixups ENDP

; -----------------------------------------------------------------------------
; ParseRegister: Maps token string ("rax".."r15") to 0..15 or REG_INVALID (-1)
; Input:  RCX = token ptr
; Output: EAX = 0..15 or -1
; -----------------------------------------------------------------------------
.DATA
RegNames    DB "rax",0,"rcx",0,"rdx",0,"rbx",0,"rsp",0,"rbp",0,"rsi",0,"rdi",0
            DB "r8",0,0,"r9",0,0,"r10",0,"r11",0,"r12",0,"r13",0,"r14",0,"r15",0

.CODE
ParseRegister PROC
    push    rbx
    push    rsi
    sub     rsp, 20h

    mov     rsi, rcx
    xor     ebx, ebx
@RegLp:
    cmp     ebx, 16
    jae     @RegNotFound
    lea     rdx, RegNames
    mov     eax, ebx
    shl     eax, 2
    add     rdx, rax
    mov     rcx, rsi
    call    StrEqCS
    test    eax, eax
    jnz     @RegMatch
    inc     ebx
    jmp     @RegLp
@RegMatch:
    mov     eax, ebx
    jmp     @RegExit
@RegNotFound:
    mov     eax, REG_INVALID
@RegExit:
    add     rsp, 20h
    pop     rsi
    pop     rbx
    ret
ParseRegister ENDP

; -----------------------------------------------------------------------------
; ParseStrictInt32: Parses decimal integer token into EAX
; Input:  RCX = token ptr, RDX = ptr to DWORD output
; Output: EAX = 1 if valid, 0 if invalid
; -----------------------------------------------------------------------------
ParseStrictInt32 PROC
    push    rbx
    push    rsi
    sub     rsp, 20h

    mov     rsi, rcx
    mov     rbx, rdx
    movzx   eax, BYTE PTR [rsi]
    test    al, al
    jz      @BadInt

    xor     r8d, r8d                    ; sign flag
    cmp     al, '-'
    jne     @CheckPlus
    mov     r8d, 1
    inc     rsi
    jmp     @DigitLp
@CheckPlus:
    cmp     al, '+'
    jne     @DigitLp
    inc     rsi

@DigitLp:
    movzx   eax, BYTE PTR [rsi]
    test    al, al
    jz      @IntDone
    cmp     al, '0'
    jb      @BadInt
    cmp     al, '9'
    ja      @BadInt
    sub     al, '0'
    movzx   eax, al
    imul    r9d, r9d, 10
    add     r9d, eax
    inc     rsi
    jmp     @DigitLp

@IntDone:
    test    r8d, r8d
    jz      @StoreInt
    neg     r9d
@StoreInt:
    mov     DWORD PTR [rbx], r9d
    mov     eax, 1
    jmp     @IntExit
@BadInt:
    xor     eax, eax
@IntExit:
    add     rsp, 20h
    pop     rsi
    pop     rbx
    ret
ParseStrictInt32 ENDP

; -----------------------------------------------------------------------------
; SkipWhitespace: RCX = ptr, returns RAX = ptr advanced past spaces/tabs/commas
; -----------------------------------------------------------------------------
SkipWhitespace PROC
    mov     rax, rcx
@SkipLp:
    mov     al, BYTE PTR [rax]
    cmp     al, ' '
    je      @Adv
    cmp     al, 9
    je      @Adv
    cmp     al, ','
    je      @Adv
    jmp     @SkipDone
@Adv:
    inc     rax
    jmp     @SkipLp
@SkipDone:
    ret
SkipWhitespace ENDP

; -----------------------------------------------------------------------------
; ReadToken: RCX = src ptr, RDX = dst buffer (64 bytes)
; -----------------------------------------------------------------------------
ReadToken PROC
    push    rbx
    mov     rbx, rdx
    xor     r8d, r8d
@RdLp:
    mov     al, BYTE PTR [rcx]
    test    al, al
    jz      @RdEnd
    cmp     al, ' '
    je      @RdEnd
    cmp     al, 9
    je      @RdEnd
    cmp     al, ','
    je      @RdEnd
    cmp     al, ';'
    je      @RdEnd
    cmp     r8d, 63
    jae     @RdSkip
    mov     BYTE PTR [rbx + r8], al
    inc     r8d
@RdSkip:
    inc     rcx
    jmp     @RdLp
@RdEnd:
    mov     BYTE PTR [rbx + r8], 0
    pop     rbx
    ret
ReadToken ENDP

; -----------------------------------------------------------------------------
; StrLen: RCX = string ptr, returns RAX = length
; -----------------------------------------------------------------------------
StrLen PROC
    push    rbx
    xor     eax, eax
@LenLp:
    cmp     BYTE PTR [rcx + rax], 0
    je      @LenDone
    inc     eax
    jmp     @LenLp
@LenDone:
    pop     rbx
    ret
StrLen ENDP

; -----------------------------------------------------------------------------
; AssembleLine: Tokenizes and encodes a single line of x64 assembly
; Input:  RCX = mutable null-terminated line buffer
; Output: EAX = 0 on success, 1 on error
; -----------------------------------------------------------------------------
.DATA
Tok0    DB 64 DUP(0)
Tok1    DB 64 DUP(0)
Tok2    DB 64 DUP(0)
Tok3    DB 32 DUP(0)

.CODE
AssembleLine PROC FRAME
    push    rbx
    .pushreg rbx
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
    sub     rsp, 20h
    .allocstack 20h
    .endprolog

    xor     eax, eax
    mov     ecx, 64
    lea     rdi, Tok0
    rep     stosb
    lea     rdi, Tok1
    rep     stosb
    lea     rdi, Tok2
    rep     stosb
    lea     rdi, Tok3
    mov     ecx, 32
    rep     stosb

    mov     rsi, rcx                    ; RSI = cursor into line buffer

    xor     r12d, r12d                  ; token slot index
@NextTokSlot:
    cmp     r12d, 4
    jae     @TokensReady

    call    SkipWhitespace
    mov     rcx, rax
    mov     rsi, rax

    cmp     r12d, 0
    je      @ReadTok0
    cmp     r12d, 1
    je      @ReadTok1
    cmp     r12d, 2
    je      @ReadTok2
    jmp     @ReadTok3

@ReadTok0:
    lea     rdx, Tok0
    call    ReadToken
    mov     rcx, rax
    mov     rsi, rax
    jmp     @TokDone
@ReadTok1:
    lea     rdx, Tok1
    call    ReadToken
    mov     rcx, rax
    mov     rsi, rax
    jmp     @TokDone
@ReadTok2:
    lea     rdx, Tok2
    call    ReadToken
    mov     rcx, rax
    mov     rsi, rax
    jmp     @TokDone
@ReadTok3:
    lea     rdx, Tok3
    call    ReadToken
    mov     rcx, rax
    mov     rsi, rax

@TokDone:
    inc     r12d
    jmp     @NextTokSlot

@TokensReady:
    cmp     BYTE PTR [Tok0], 0
    je      @LineBlank

    ; Check if Tok0 ends with ':' -> Label definition
    lea     rcx, Tok0
    call    StrLen
    dec     eax
    cmp     BYTE PTR [Tok0 + rax], ':'
    jne     @ParseMnemonic

    mov     BYTE PTR [Tok0 + rax], 0
    cmp     BYTE PTR [Tok0], 0
    je      @SyntaxErr
    cmp     BYTE PTR [Tok1], 0
    jne     @SyntaxErr

    lea     rcx, Tok0
    mov     edx, DWORD PTR [CodeOffset]
    call    DefineSymbol
    jmp     @LineDone

@ParseMnemonic:
    cmp     BYTE PTR [Tok3], 0
    jne     @SyntaxErr

    ; --- Zero-operand instructions ---
    lea     rcx, Tok0
    lea     rdx, szOpRet
    call    StrEqCS
    test    eax, eax
    jz      @NotRet
    cmp     BYTE PTR [Tok1], 0
    jne     @SyntaxErr
    mov     cl, 0C3h
    call    EmitByte
    jmp     @LineDone

@NotRet:
    lea     rcx, Tok0
    lea     rdx, szOpNop
    call    StrEqCS
    test    eax, eax
    jz      @NotNop
    cmp     BYTE PTR [Tok1], 0
    jne     @SyntaxErr
    mov     cl, 90h
    call    EmitByte
    jmp     @LineDone

@NotNop:
    lea     rcx, Tok0
    lea     rdx, szOpInt3
    call    StrEqCS
    test    eax, eax
    jz      @NotInt3
    cmp     BYTE PTR [Tok1], 0
    jne     @SyntaxErr
    mov     cl, 0CCh
    call    EmitByte
    jmp     @LineDone

@NotInt3:
    ; --- Single-operand instructions ---
    cmp     BYTE PTR [Tok1], 0
    je      @SyntaxErr

    lea     rcx, Tok0
    lea     rdx, szOpPush
    call    StrEqCS
    test    eax, eax
    jz      @NotPush
    cmp     BYTE PTR [Tok2], 0
    jne     @SyntaxErr
    lea     rcx, Tok1
    call    ParseRegister
    cmp     eax, REG_INVALID
    je      @BadRegErr
    mov     ecx, eax
    call    Encode_Push_Reg64
    jmp     @LineDone

@NotPush:
    lea     rcx, Tok0
    lea     rdx, szOpPop
    call    StrEqCS
    test    eax, eax
    jz      @NotPop
    cmp     BYTE PTR [Tok2], 0
    jne     @SyntaxErr
    lea     rcx, Tok1
    call    ParseRegister
    cmp     eax, REG_INVALID
    je      @BadRegErr
    mov     ecx, eax
    call    Encode_Pop_Reg64
    jmp     @LineDone

@NotPop:
    lea     rcx, Tok0
    lea     rdx, szOpCall
    call    StrEqCS
    test    eax, eax
    jz      @NotCall
    cmp     BYTE PTR [Tok2], 0
    jne     @SyntaxErr
    mov     cl, 0E8h
    call    EmitByte
    mov     ebx, DWORD PTR [CodeOffset]
    xor     ecx, ecx
    call    EmitDword
    lea     rcx, Tok1
    mov     edx, ebx
    mov     r8d, DWORD PTR [CodeOffset]
    call    AddRel32Fixup
    jmp     @LineDone

@NotCall:
    lea     rcx, Tok0
    lea     rdx, szOpJmp
    call    StrEqCS
    test    eax, eax
    jz      @NotJmp
    cmp     BYTE PTR [Tok2], 0
    jne     @SyntaxErr
    mov     cl, 0E9h
    call    EmitByte
    mov     ebx, DWORD PTR [CodeOffset]
    xor     ecx, ecx
    call    EmitDword
    lea     rcx, Tok1
    mov     edx, ebx
    mov     r8d, DWORD PTR [CodeOffset]
    call    AddRel32Fixup
    jmp     @LineDone

@NotJmp:
    lea     rcx, Tok0
    lea     rdx, szOpJe
    call    StrEqCS
    test    eax, eax
    jz      @NotJe
    cmp     BYTE PTR [Tok2], 0
    jne     @SyntaxErr
    mov     cl, 0Fh
    call    EmitByte
    mov     cl, 84h
    call    EmitByte
    mov     ebx, DWORD PTR [CodeOffset]
    xor     ecx, ecx
    call    EmitDword
    lea     rcx, Tok1
    mov     edx, ebx
    mov     r8d, DWORD PTR [CodeOffset]
    call    AddRel32Fixup
    jmp     @LineDone

@NotJe:
    lea     rcx, Tok0
    lea     rdx, szOpJne
    call    StrEqCS
    test    eax, eax
    jz      @NotJne
    cmp     BYTE PTR [Tok2], 0
    jne     @SyntaxErr
    mov     cl, 0Fh
    call    EmitByte
    mov     cl, 85h
    call    EmitByte
    mov     ebx, DWORD PTR [CodeOffset]
    xor     ecx, ecx
    call    EmitDword
    lea     rcx, Tok1
    mov     edx, ebx
    mov     r8d, DWORD PTR [CodeOffset]
    call    AddRel32Fixup
    jmp     @LineDone

@NotJne:
    ; --- Two-operand instructions ---
    cmp     BYTE PTR [Tok2], 0
    je      @SyntaxErr

    lea     rcx, Tok1
    call    ParseRegister
    cmp     eax, REG_INVALID
    je      @BadRegErr
    mov     r12d, eax                    ; dst reg

    lea     rcx, Tok2
    call    ParseRegister
    mov     r13d, eax                    ; src reg or REG_INVALID

    lea     rcx, Tok0
    lea     rdx, szOpMov
    call    StrEqCS
    test    eax, eax
    jz      @NotMov
    cmp     r13d, REG_INVALID
    je      @MovImm
    mov     cl, 89h
    mov     edx, r12d
    mov     r8d, r13d
    call    Encode_Op_Reg64_Reg64
    jmp     @LineDone

@MovImm:
    lea     rcx, Tok2
    lea     rdx, [rsp + 20h]
    call    ParseStrictInt32
    test    eax, eax
    jz      @BadOperandErr
    mov     ecx, r12d
    mov     edx, DWORD PTR [rsp + 20h]
    call    Encode_Mov_Reg64_Imm32
    jmp     @LineDone

@NotMov:
    lea     rcx, Tok0
    lea     rdx, szOpAdd
    call    StrEqCS
    test    eax, eax
    jz      @NotAdd
    cmp     r13d, REG_INVALID
    je      @AddImm
    mov     cl, 01h
    mov     edx, r12d
    mov     r8d, r13d
    call    Encode_Op_Reg64_Reg64
    jmp     @LineDone

@AddImm:
    lea     rcx, Tok2
    lea     rdx, [rsp + 20h]
    call    ParseStrictInt32
    test    eax, eax
    jz      @BadOperandErr
    xor     ecx, ecx
    mov     edx, r12d
    mov     r8d, DWORD PTR [rsp + 20h]
    call    Encode_Alu_Reg64_Imm32
    jmp     @LineDone

@NotAdd:
    lea     rcx, Tok0
    lea     rdx, szOpSub
    call    StrEqCS
    test    eax, eax
    jz      @NotSub
    cmp     r13d, REG_INVALID
    je      @SubImm
    mov     cl, 29h
    mov     edx, r12d
    mov     r8d, r13d
    call    Encode_Op_Reg64_Reg64
    jmp     @LineDone

@SubImm:
    lea     rcx, Tok2
    lea     rdx, [rsp + 20h]
    call    ParseStrictInt32
    test    eax, eax
    jz      @BadOperandErr
    mov     ecx, 5
    mov     edx, r12d
    mov     r8d, DWORD PTR [rsp + 20h]
    call    Encode_Alu_Reg64_Imm32
    jmp     @LineDone

@NotSub:
    lea     rcx, Tok0
    lea     rdx, szOpXor
    call    StrEqCS
    test    eax, eax
    jz      @NotXor
    cmp     r13d, REG_INVALID
    je      @XorImm
    mov     cl, 31h
    mov     edx, r12d
    mov     r8d, r13d
    call    Encode_Op_Reg64_Reg64
    jmp     @LineDone

@XorImm:
    lea     rcx, Tok2
    lea     rdx, [rsp + 20h]
    call    ParseStrictInt32
    test    eax, eax
    jz      @BadOperandErr
    mov     ecx, 6
    mov     edx, r12d
    mov     r8d, DWORD PTR [rsp + 20h]
    call    Encode_Alu_Reg64_Imm32
    jmp     @LineDone

@NotXor:
    lea     rcx, Tok0
    lea     rdx, szOpCmp
    call    StrEqCS
    test    eax, eax
    jz      @SyntaxErr
    cmp     r13d, REG_INVALID
    je      @CmpImm
    mov     cl, 39h
    mov     edx, r12d
    mov     r8d, r13d
    call    Encode_Op_Reg64_Reg64
    jmp     @LineDone

@CmpImm:
    lea     rcx, Tok2
    lea     rdx, [rsp + 20h]
    call    ParseStrictInt32
    test    eax, eax
    jz      @BadOperandErr
    mov     ecx, 7
    mov     edx, r12d
    mov     r8d, DWORD PTR [rsp + 20h]
    call    Encode_Alu_Reg64_Imm32
    jmp     @LineDone

@LineDone:
    mov     eax, 0
    jmp     @LineExit

@SyntaxErr:
    mov     eax, 1
    jmp     @LineExit

@BadRegErr:
    mov     eax, 2
    jmp     @LineExit

@BadOperandErr:
    mov     eax, 3
    jmp     @LineExit

@LineBlank:
    mov     eax, 0

@LineExit:
    add     rsp, 20h
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret

szOpMov   DB "mov", 0
szOpAdd   DB "add", 0
szOpSub   DB "sub", 0
szOpXor   DB "xor", 0
szOpCmp   DB "cmp", 0
szOpPush  DB "push", 0
szOpPop   DB "pop", 0
szOpRet   DB "ret", 0
szOpNop   DB "nop", 0
szOpInt3  DB "int3", 0
szOpJmp   DB "jmp", 0
szOpJe    DB "je", 0
szOpJne   DB "jne", 0
szOpCall  DB "call", 0

AssembleLine ENDP

; ==============================================================================
; RawrEnc_EmitRet - emits C3 (ret)
; Input:  RCX = dst buffer
; Returns: RAX = bytes written (1), or 0 if dst is null
; ==============================================================================
RawrEnc_EmitRet PROC
    test    rcx, rcx
    jz      @@err
    mov     BYTE PTR [rcx], 0C3h
    mov     eax, 1
    ret
@@err:
    xor     eax, eax
    ret
RawrEnc_EmitRet ENDP

; ==============================================================================
; RawrEnc_EmitMovRegImm64 - emits mov reg64, imm64 (REX.W + B8+r + imm64)
; Input:  RCX = dst buffer, RDX = reg index (0..15), R8 = imm64 value
; Returns: RAX = bytes written (10), or 0 if dst is null or reg invalid
; ==============================================================================
RawrEnc_EmitMovRegImm64 PROC
    test    rcx, rcx
    jz      @@err
    cmp     edx, 15
    ja      @@err
    mov     BYTE PTR [rcx], 48h       ; REX.W
    inc     rcx
    mov     al, 0B0h                  ; MOV r64, imm64 base opcode
    add     al, dl                    ; + reg index
    mov     BYTE PTR [rcx], al
    inc     rcx
    mov     QWORD PTR [rcx], r8       ; imm64
    add     rcx, 8
    mov     eax, 10                   ; total bytes: 1 REX + 1 opcode + 8 imm64
    ret
@@err:
    xor     eax, eax
    ret
RawrEnc_EmitMovRegImm64 ENDP

; ==============================================================================
; RawrEnc_EmitCallRel32 - emits call rel32 (E8 + rel32)
; Input:  RCX = dst buffer, RDX = rel32 offset
; Returns: RAX = bytes written (5), or 0 if dst is null
; ==============================================================================
RawrEnc_EmitCallRel32 PROC
    test    rcx, rcx
    jz      @@err
    mov     BYTE PTR [rcx], 0E8h
    inc     rcx
    mov     DWORD PTR [rcx], edx
    mov     eax, 5
    ret
@@err:
    xor     eax, eax
    ret
RawrEnc_EmitCallRel32 ENDP


; -----------------------------------------------------------------------------
; AssembleBuffer: Splits source text by '\n', runs Pass 1 + Pass 2
; Input:  RCX = source ptr, RDX = source length
; Output: EAX = 0 on success, 1 on error
; -----------------------------------------------------------------------------
.DATA
LineScratch DB 256 DUP(0)

.CODE
AssembleBuffer PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    sub     rsp, 20h
    .allocstack 20h
    .endprolog

    mov     rsi, rcx                    ; source ptr
    ; rdx = source length (already in rdx)

    mov     DWORD PTR [SymbolCount], 0
    mov     DWORD PTR [FixupCount], 0
    mov     DWORD PTR [CodeOffset], 0

@NextLine:
    cmp     rsi, rdx                    ; past end?
    jae     @Pass1Complete

    lea     rbx, LineScratch
    xor     ecx, ecx

@CopyLineLp:
    cmp     rsi, rdx
    jae     @LineCopied
    mov     al, BYTE PTR [rsi]
    inc     rsi
    cmp     al, 10
    je      @LineCopied
    cmp     al, 13
    je      @LineCopied
    cmp     ecx, 255
    jae     @LineCopied
    mov     BYTE PTR [rbx + rcx], al
    inc     ecx
    jmp     @CopyLineLp

@LineCopied:
    mov     BYTE PTR [rbx + rcx], 0
    lea     rcx, LineScratch
    call    AssembleLine
    test    eax, eax
    jnz     @LineError

    inc     DWORD PTR [CodeOffset]    ; placeholder: increment per line
    jmp     @NextLine

@Pass1Complete:
    call    ResolveFixups
    test    eax, eax
    jnz     @FixupError

    mov     eax, 0
    jmp     @BufferExit

@LineError:
    mov     eax, 1
    jmp     @BufferExit

@FixupError:
    mov     eax, 2

@BufferExit:
    add     rsp, 20h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
AssembleBuffer ENDP

; -----------------------------------------------------------------------------
; main Entry Point
; -----------------------------------------------------------------------------
main PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog

    xor     eax, eax
    add     rsp, 28h
    ret
main ENDP

; ==============================================================================
; RawrCoff_BuildMinimalObject
; Emits a valid AMD64 COFF .obj containing a .text section from machine code
; RCX = dst COFF output buffer
; RDX = dst buffer capacity (bytes, must be >= code_size + 60)
; R8  = src machine code ptr
; R9  = code_size (bytes)
; Returns: RAX = total COFF object size in bytes, or 0 if capacity insufficient
; ==============================================================================
RawrCoff_BuildMinimalObject PROC FRAME
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    .endprolog

    ; Verify dst_capacity >= code_size + 60 (overflow-safe check)
    lea     rax, [r9 + 60]
    cmp     rax, r9                 ; Check unsigned wrap-around
    jb      @@err_cap
    cmp     rdx, rax
    jb      @@err_cap

    mov     r12, rcx                ; R12 = immutable base pointer of COFF buffer
    mov     rsi, r8                 ; RSI = source machine code pointer

    ; Zero-initialize 60-byte header block (20B File Header + 40B Section Header)
    mov     rdi, r12
    xor     eax, eax
    mov     ecx, 15                 ; 15 dwords = 60 bytes
    rep     stosd

    ; Populate IMAGE_FILE_HEADER at [R12 + 0..19]
    mov     word ptr  [r12 + 0], 8664h  ; Machine = IMAGE_FILE_MACHINE_AMD64
    mov     word ptr  [r12 + 2], 1      ; NumberOfSections = 1
    mov     dword ptr [r12 + 8], 0      ; PointerToSymbolTable = 0
    mov     dword ptr [r12 + 12], 0     ; NumberOfSymbols = 0
    mov     word ptr  [r12 + 16], 0     ; SizeOfOptionalHeader = 0
    mov     word ptr  [r12 + 18], 0     ; Characteristics = 0

    ; Populate IMAGE_SECTION_HEADER ".text" at [R12 + 20..59]
    mov     dword ptr [r12 + 20], 7865742Eh ; ".tex"
    mov     byte ptr  [r12 + 24], 74h       ; "t"
    mov     dword ptr [r12 + 36], r9d       ; SizeOfRawData = code_size
    mov     dword ptr [r12 + 40], 60        ; PointerToRawData = 60
    mov     dword ptr [r12 + 56], 60500020h ; CNT_CODE | MEM_EXECUTE | MEM_READ | ALIGN_16BYTES

    ; Copy raw machine code payload to [R12 + 60]
    lea     rdi, [r12 + 60]
    mov     rcx, r9
    rep     movsb

    lea     rax, [r9 + 60]          ; Return total COFF .obj byte size
    jmp     @@done

@@err_cap:
    xor     eax, eax

@@done:
    pop     r12
    pop     rdi
    pop     rsi
    ret
RawrCoff_BuildMinimalObject ENDP

; ==============================================================================
; RawrPe_BuildExe64
; Emits a valid Windows x64 PE32+ executable image (1024-byte aligned)
; RCX = dst PE buffer
; RDX = dst buffer capacity (must be >= 1024 bytes)
; R8  = src machine code ptr
; R9  = code_size (must be 1..512 bytes)
; Returns: RAX = total PE file size (1024 bytes), or 0 on error
; ==============================================================================
RawrPe_BuildExe64 PROC FRAME
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    .endprolog

    ; Validate buffer capacity and code size bounds
    cmp     rdx, 1024
    jb      @@err
    test    r9, r9
    jz      @@err
    cmp     r9, 512
    ja      @@err

    mov     r12, rcx                ; R12 = immutable PE output base pointer
    mov     rsi, r8                 ; RSI = source machine code pointer

    ; Zero-fill 1024 bytes (512B headers + 512B .text file alignment)
    mov     rdi, r12
    xor     eax, eax
    mov     ecx, 256                ; 256 dwords = 1024 bytes
    rep     stosd

    ; 1. DOS Header (offset 0x00)
    mov     word ptr  [r12 + 00h], 5A4Dh        ; "MZ"
    mov     dword ptr [r12 + 3Ch], 80h          ; e_lfanew = 0x80

    ; 2. PE Signature & COFF File Header (offset 0x80)
    mov     dword ptr [r12 + 80h], 00004550h    ; "PE\0\0"
    mov     word ptr  [r12 + 84h], 8664h        ; Machine = AMD64
    mov     word ptr  [r12 + 86h], 1            ; NumberOfSections = 1
    mov     word ptr  [r12 + 94h], 0F0h         ; SizeOfOptionalHeader = 240 (0xF0)
    mov     word ptr  [r12 + 96h], 0022h        ; EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

    ; 3. Optional Header PE32+ (offset 0x98 .. 0x187)
    mov     word ptr  [r12 + 98h], 020Bh        ; Magic = PE32+ (0x20B)
    mov     dword ptr [r12 + 0A8h], 1000h       ; AddressOfEntryPoint = 0x1000
    mov     rax, 0140000000h                    ; ImageBase = 0x140000000
    mov     qword ptr [r12 + 0B0h], rax
    mov     dword ptr [r12 + 0B8h], 1000h       ; SectionAlignment = 0x1000
    mov     dword ptr [r12 + 0BCh], 200h        ; FileAlignment = 0x200 (512)
    mov     word ptr  [r12 + 0C0h], 6           ; MajorOperatingSystemVersion = 6
    mov     word ptr  [r12 + 0C8h], 6           ; MajorSubsystemVersion = 6
    mov     dword ptr [r12 + 0D0h], 2000h       ; SizeOfImage = 0x2000
    mov     dword ptr [r12 + 0D4h], 200h        ; SizeOfHeaders = 0x200
    mov     word ptr  [r12 + 0DCh], 3           ; Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI
    mov     word ptr  [r12 + 0DEh], 8160h       ; HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT | TERMINAL_SERVER_AWARE
    mov     qword ptr [r12 + 0E0h], 100000h     ; SizeOfStackReserve
    mov     qword ptr [r12 + 0E8h], 1000h       ; SizeOfStackCommit
    mov     qword ptr [r12 + 0F0h], 100000h     ; SizeOfHeapReserve
    mov     qword ptr [r12 + 0F8h], 1000h       ; SizeOfHeapCommit
    mov     dword ptr [r12 + 104h], 16          ; NumberOfRvaAndSizes = 16

    ; 4. Section Header ".text" (offset 0x188 .. 0x1AF)
    mov     dword ptr [r12 + 188h], 7865742Eh   ; ".tex"
    mov     byte ptr  [r12 + 18Ch], 74h         ; "t"
    mov     dword ptr [r12 + 190h], r9d         ; VirtualSize = code_size
    mov     dword ptr [r12 + 194h], 1000h       ; VirtualAddress = 0x1000
    mov     dword ptr [r12 + 198h], 200h        ; SizeOfRawData = 0x200
    mov     dword ptr [r12 + 19Ch], 200h        ; PointerToRawData = 0x200
    mov     dword ptr [r12 + 1ACh], 60000020h   ; CNT_CODE | MEM_EXECUTE | MEM_READ

    ; 5. Copy machine code at file offset 0x200 (512)
    lea     rdi, [r12 + 200h]
    mov     rcx, r9
    rep     movsb

    mov     rax, 1024
    jmp     @@done

@@err:
    xor     eax, eax

@@done:
    pop     r12
    pop     rdi
    pop     rsi
    ret
RawrPe_BuildExe64 ENDP

END
