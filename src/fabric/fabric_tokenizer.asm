; fabric_tokenizer.asm - x64 MASM byte-level BPE tokenizer for the
; deepseek-v3 and kimi-k2 pre-tokenizers. No CRT dependency.

option casemap:none
INCLUDE fabric_model.inc
includelib kernel32.lib

EXTERN VirtualAlloc:PROC
EXTERN VirtualFree:PROC
EXTERN FabricArenaAlloc:PROC
EXTERN FabricArenaFree:PROC
EXTERN FabricHashBytes:PROC
EXTERN FabricBytesEqual:PROC
EXTERN FabricModelFindMeta:PROC
EXTERN FabricModelNum:PROC

PUBLIC FabricTokenizerLoad
PUBLIC FabricTokenizerFree
PUBLIC FabricTokenizerEncode
PUBLIC FabricTokenizerDecode
PUBLIC FabricTokenizerIsStop
PUBLIC FabricTokenizerInfo

FNV_SEED EQU 0CBF29CE484222325h

TK_ARENA   EQU 0
TK_TOKENS  EQU 24
TK_NTOK    EQU 32
TK_TYPES   EQU 40
TK_IDS     EQU 48
TK_IDMASK  EQU 56
TK_MERGES  EQU 64
TK_NMERGE  EQU 72
TK_MHASH   EQU 80
TK_MMASK   EQU 88
TK_SPEC    EQU 96
TK_NSPEC   EQU 104
TK_KIMI    EQU 112
TK_ADDBOS  EQU 116
TK_BOS     EQU 120
TK_EOS     EQU 124
TK_STOP1   EQU 128
TK_STOP2   EQU 132
TK_PRE     EQU 136
TK_BUCKET  EQU 144          ; 257 dwords: offsets into TK_SPEC by first byte
TK_BYTECP  EQU 1176         ; 256 words
TK_CPBYTE  EQU 1688         ; 512 words, 0FFFFh = none
TK_SIZE    EQU 2720

MG_L       EQU 0
MG_LL      EQU 8
MG_R       EQU 16
MG_RL      EQU 24
MG_RANK    EQU 32
MG_SIZE    EQU 40

X_TOK      EQU 0
X_OUT      EQU 8
X_NOUT     EQU 16
X_CPS      EQU 24
X_CLS      EQU 32
X_N        EQU 40
X_WORD     EQU 48
X_PART     EQU 56
X_RANK     EQU 64
X_WOFF     EQU 72
X_SIZE     EQU 80

C_OTHER  EQU 0
C_LETTER EQU 1
C_NUMBER EQU 2
C_MARK   EQU 3
C_PUNCT  EQU 4
C_SPACE  EQU 5
C_UPPER  EQU 6
C_LOWER  EQU 7

.const
kModel   BYTE 'tokenizer.ggml.model', 0
kPre     BYTE 'tokenizer.ggml.pre', 0
kTokens  BYTE 'tokenizer.ggml.tokens', 0
kMerges  BYTE 'tokenizer.ggml.merges', 0
kTypes   BYTE 'tokenizer.ggml.token_type', 0
kBos     BYTE 'tokenizer.ggml.bos_token_id', 0
kEos     BYTE 'tokenizer.ggml.eos_token_id', 0
kAddBos  BYTE 'tokenizer.ggml.add_bos_token', 0
kGpt2    BYTE 'gpt2', 0
kDeep    BYTE 'deepseek-v3', 0
kKimi    BYTE 'kimi-k2', 0
kStopA   BYTE '[EOS]'
kStopB   BYTE '<|im_end|>'
ALIGN 8
kNeg1    REAL8 -1.0
kHan     DWORD 4E00h, 9FFFh, 3400h, 4DBFh, 20000h, 2FA1Fh, 0F900h, 0FAFFh, 2E80h, 2FDFh
         DWORD 3005h, 3005h, 3007h, 3007h, 3021h, 3029h, 3038h, 303Bh, 30000h, 323AFh
HAN_N    EQU 10
kClasses LABEL DWORD
INCLUDE fabric_unicode.inc
CLASS_N  EQU ($ - kClasses) / 4

.code

; TAlloc(tok, bytes)
TAlloc PROC PRIVATE
    add rcx, TK_ARENA
    jmp FabricArenaAlloc
TAlloc ENDP

; Meta(model, cstr)
Meta PROC PRIVATE
    xor r8d, r8d
mt_l:
    cmp byte ptr [rdx+r8], 0
    je mt_f
    inc r8
    jmp mt_l
mt_f:
    jmp FabricModelFindMeta
Meta ENDP

; TextIs(meta or 0, cstr) -> EAX
TextIs PROC PRIVATE
    xor eax, eax
    test rcx, rcx
    jz ti_o
    mov r8, qword ptr [rcx+K_TEXTLEN]
    mov r9, qword ptr [rcx+K_TEXT]
    xor r10d, r10d
ti_l:
    mov r11b, byte ptr [rdx+r10]
    test r11b, r11b
    jz ti_e
    cmp r10, r8
    jae ti_o
    cmp r11b, byte ptr [r9+r10]
    jne ti_o
    inc r10
    jmp ti_l
ti_e:
    cmp r10, r8
    sete al
ti_o:
    ret
TextIs ENDP

; HashSize(n) -> power of two >= 2n
HashSize PROC PRIVATE
    mov eax, 16
    add rcx, rcx
hs_l:
    cmp rax, rcx
    jae hs_o
    shl rax, 1
    jmp hs_l
hs_o:
    ret
HashSize ENDP

; FindId(tok, ptr, len) -> EAX id or -1
FindId PROC PRIVATE FRAME
    FN_ENTER
    mov rbx, rcx
    mov rsi, rdx
    mov rdi, r8
    mov rcx, rsi
    mov rdx, rdi
    mov r8, FNV_SEED
    call FabricHashBytes
    mov r12, qword ptr [rbx+TK_IDMASK]
    and rax, r12
    mov r13, rax
    mov r14, qword ptr [rbx+TK_IDS]
fi_l:
    mov eax, dword ptr [r14+r13*4]
    test eax, eax
    jz fi_no
    lea r15d, [rax-1]
    mov rax, r15
    shl rax, 4
    add rax, qword ptr [rbx+TK_TOKENS]
    cmp qword ptr [rax+8], rdi
    jne fi_n
    mov rcx, qword ptr [rax]
    mov rdx, rsi
    mov r8, rdi
    call FabricBytesEqual
    test eax, eax
    jz fi_n
    mov eax, r15d
    FN_LEAVE
fi_n:
    inc r13
    and r13, r12
    jmp fi_l
fi_no:
    mov eax, -1
    FN_LEAVE
FindId ENDP

; PairHash(l, ll, r, rl)
PairHash PROC PRIVATE FRAME
    FN_ENTER
    mov rbx, r8
    mov rsi, r9
    mov r8, FNV_SEED
    call FabricHashBytes
    xor rax, 20h
    mov rcx, 100000001B3h
    imul rax, rcx
    mov rcx, rbx
    mov rdx, rsi
    mov r8, rax
    call FabricHashBytes
    FN_LEAVE
PairHash ENDP

; FindRank(tok, l, ll, r, rl) -> EAX rank or 7FFFFFFFh
FindRank PROC PRIVATE FRAME
    FN_ENTER
    mov rbx, rcx
    mov rsi, rdx
    mov rdi, r8
    mov r12, r9
    mov r13, qword ptr [rsp+FN_ARG5]
    mov rcx, rsi
    mov rdx, rdi
    mov r8, r12
    mov r9, r13
    call PairHash
    and rax, qword ptr [rbx+TK_MMASK]
    mov r14, rax
fr_l:
    mov rax, qword ptr [rbx+TK_MHASH]
    mov eax, dword ptr [rax+r14*4]
    test eax, eax
    jz fr_no
    dec eax
    imul r15, rax, MG_SIZE
    add r15, qword ptr [rbx+TK_MERGES]
    cmp qword ptr [r15+MG_LL], rdi
    jne fr_n
    cmp qword ptr [r15+MG_RL], r13
    jne fr_n
    mov rcx, qword ptr [r15+MG_L]
    mov rdx, rsi
    mov r8, rdi
    call FabricBytesEqual
    test eax, eax
    jz fr_n
    mov rcx, qword ptr [r15+MG_R]
    mov rdx, r12
    mov r8, r13
    call FabricBytesEqual
    test eax, eax
    jz fr_n
    mov eax, dword ptr [r15+MG_RANK]
    FN_LEAVE
fr_n:
    inc r14
    and r14, qword ptr [rbx+TK_MMASK]
    jmp fr_l
fr_no:
    mov eax, 7FFFFFFFh
    FN_LEAVE
FindRank ENDP

; FabricTokenizerLoad(model, uint32_t* error) -> tokenizer or 0
FabricTokenizerLoad PROC FRAME
    FN_ENTER
    mov r15, rcx
    mov qword ptr [rsp+60h], rdx
    xor eax, eax
    mov qword ptr [rsp+40h], rax
    mov qword ptr [rsp+48h], rax
    mov qword ptr [rsp+50h], rax
    lea rcx, [rsp+40h]
    mov edx, TK_SIZE
    call FabricArenaAlloc
    mov ebp, 4
    test rax, rax
    jz tl_none
    mov rbx, rax
    mov rax, qword ptr [rsp+40h]
    mov qword ptr [rbx+A_HEAD], rax
    mov rax, qword ptr [rsp+48h]
    mov qword ptr [rbx+A_CUR], rax
    mov rax, qword ptr [rsp+50h]
    mov qword ptr [rbx+A_END], rax

    mov ebp, 1
    mov rcx, r15
    lea rdx, kModel
    call Meta
    mov rcx, rax
    lea rdx, kGpt2
    call TextIs
    test eax, eax
    jz tl_fail

    mov ebp, 2
    mov rcx, r15
    lea rdx, kPre
    call Meta
    mov rsi, rax
    mov rcx, rsi
    lea rdx, kDeep
    call TextIs
    lea rcx, kDeep
    test eax, eax
    jnz tl_pre
    mov rcx, rsi
    lea rdx, kKimi
    call TextIs
    test eax, eax
    jz tl_fail
    mov dword ptr [rbx+TK_KIMI], 1
    lea rcx, kKimi
tl_pre:
    mov qword ptr [rbx+TK_PRE], rcx

    mov ebp, 3
    mov rcx, r15
    lea rdx, kTokens
    call Meta
    mov r12, rax
    mov rcx, r15
    lea rdx, kMerges
    call Meta
    mov r13, rax
    mov rcx, r15
    lea rdx, kTypes
    call Meta
    mov r14, rax
    test r12, r12
    jz tl_fail
    test r13, r13
    jz tl_fail
    test r14, r14
    jz tl_fail
    ; Token and merge lists are string arrays; types is a numeric array.
    cmp dword ptr [r12+K_TYPE], 9
    jne tl_fail
    cmp dword ptr [r12+K_ETYPE], 8
    jne tl_fail
    cmp dword ptr [r13+K_TYPE], 9
    jne tl_fail
    cmp dword ptr [r13+K_ETYPE], 8
    jne tl_fail
    mov rsi, qword ptr [r12+K_COUNT]
    cmp dword ptr [r14+K_TYPE], 9
    jne tl_fail
    cmp dword ptr [r14+K_ETYPE], 8
    je tl_fail
    cmp rsi, qword ptr [r14+K_COUNT]
    jne tl_fail
    mov rax, qword ptr [r12+K_ARRAY]
    mov qword ptr [rbx+TK_TOKENS], rax
    mov qword ptr [rbx+TK_NTOK], rsi

    mov ebp, 4
    mov rcx, rbx
    lea rdx, [rsi*4+4]
    call TAlloc
    test rax, rax
    jz tl_fail
    mov qword ptr [rbx+TK_TYPES], rax
    mov rdi, rax
    mov rdx, qword ptr [r14+K_ARRAY]
    xor ecx, ecx
tl_ty:
    cmp rcx, rsi
    jae tl_ids
    cvttsd2si eax, qword ptr [rdx+rcx*8]
    mov dword ptr [rdi+rcx*4], eax
    inc rcx
    jmp tl_ty

tl_ids:
    mov rcx, rsi
    call HashSize
    lea rcx, [rax-1]
    mov qword ptr [rbx+TK_IDMASK], rcx
    lea rdx, [rax*4]
    mov rcx, rbx
    call TAlloc
    test rax, rax
    jz tl_fail
    mov qword ptr [rbx+TK_IDS], rax
    xor edi, edi
tl_id:
    cmp rdi, rsi
    jae tl_spec
    mov rax, rdi
    shl rax, 4
    add rax, qword ptr [rbx+TK_TOKENS]
    mov r14, rax
    mov rcx, rbx
    mov rdx, qword ptr [r14]
    mov r8, qword ptr [r14+8]
    call FindId
    cmp eax, -1
    jne tl_idn
    mov rcx, qword ptr [r14]
    mov rdx, qword ptr [r14+8]
    mov r8, FNV_SEED
    call FabricHashBytes
    mov rcx, qword ptr [rbx+TK_IDS]
tl_idp:
    and rax, qword ptr [rbx+TK_IDMASK]
    cmp dword ptr [rcx+rax*4], 0
    je tl_idput
    inc rax
    jmp tl_idp
tl_idput:
    lea edx, [rdi+1]
    mov dword ptr [rcx+rax*4], edx
tl_idn:
    inc rdi
    jmp tl_id

tl_spec:
    mov rcx, rbx
    lea rdx, [rsi*4+4]
    call TAlloc
    test rax, rax
    jz tl_fail
    mov qword ptr [rbx+TK_SPEC], rax
    ; Count specials per first byte.
    xor edi, edi
tl_sc:
    cmp rdi, rsi
    jae tl_sb
    mov rcx, rbx
    mov rdx, rdi
    call SpecByte
    test eax, eax
    js tl_scn
    inc dword ptr [rbx+TK_BUCKET+rax*4+4]
tl_scn:
    inc rdi
    jmp tl_sc
tl_sb:
    xor ecx, ecx
tl_sbl:
    mov eax, dword ptr [rbx+TK_BUCKET+rcx*4]
    add dword ptr [rbx+TK_BUCKET+rcx*4+4], eax
    inc ecx
    cmp ecx, 256
    jb tl_sbl
    mov eax, dword ptr [rbx+TK_BUCKET+256*4]
    mov qword ptr [rbx+TK_NSPEC], rax
    ; Fill buckets, inserting each special by descending length.
    mov rcx, rbx
    mov edx, 1024
    call TAlloc
    test rax, rax
    jz tl_fail
    mov r14, rax
    xor edi, edi
tl_sf:
    cmp rdi, rsi
    jae tl_mg
    mov rcx, rbx
    mov rdx, rdi
    call SpecByte
    test eax, eax
    js tl_sfn
    mov ecx, dword ptr [rbx+TK_BUCKET+rax*4]
    mov edx, dword ptr [r14+rax*4]
    inc dword ptr [r14+rax*4]
    add rdx, rcx
    mov r8, qword ptr [rbx+TK_SPEC]
    mov r9, qword ptr [rbx+TK_TOKENS]
    mov r10, rdi
    shl r10, 4
    mov r10, qword ptr [r9+r10+8]
tl_ins:
    cmp rdx, rcx
    jbe tl_put
    mov eax, dword ptr [r8+rdx*4-4]
    mov r11, rax
    shl r11, 4
    cmp qword ptr [r9+r11+8], r10
    jae tl_put
    mov dword ptr [r8+rdx*4], eax
    dec rdx
    jmp tl_ins
tl_put:
    mov dword ptr [r8+rdx*4], edi
tl_sfn:
    inc rdi
    jmp tl_sf

tl_mg:
    mov rsi, qword ptr [r13+K_COUNT]
    mov rcx, rbx
    imul rdx, rsi, MG_SIZE
    add rdx, MG_SIZE
    call TAlloc
    test rax, rax
    jz tl_fail
    mov qword ptr [rbx+TK_MERGES], rax
    mov rcx, rsi
    call HashSize
    lea rcx, [rax-1]
    mov qword ptr [rbx+TK_MMASK], rcx
    lea rdx, [rax*4]
    mov rcx, rbx
    call TAlloc
    test rax, rax
    jz tl_fail
    mov qword ptr [rbx+TK_MHASH], rax
    xor edi, edi
tl_m:
    cmp rdi, rsi
    jae tl_bytes
    mov rax, rdi
    shl rax, 4
    add rax, qword ptr [r13+K_ARRAY]
    mov rcx, qword ptr [rax]
    mov rdx, qword ptr [rax+8]
    xor r8d, r8d
tl_ms:
    cmp r8, rdx
    jae tl_mn
    cmp byte ptr [rcx+r8], ' '
    je tl_mfound
    inc r8
    jmp tl_ms
tl_mfound:
    mov r12, qword ptr [rbx+TK_NMERGE]
    imul r14, r12, MG_SIZE
    add r14, qword ptr [rbx+TK_MERGES]
    mov qword ptr [r14+MG_L], rcx
    mov qword ptr [r14+MG_LL], r8
    lea rax, [rcx+r8+1]
    mov qword ptr [r14+MG_R], rax
    sub rdx, r8
    dec rdx
    mov qword ptr [r14+MG_RL], rdx
    mov qword ptr [r14+MG_RANK], rdi
    mov qword ptr [rsp+20h], rdx
    mov rcx, rbx
    mov rdx, qword ptr [r14+MG_L]
    mov r8, qword ptr [r14+MG_LL]
    mov r9, qword ptr [r14+MG_R]
    call FindRank
    cmp eax, 7FFFFFFFh
    jne tl_mn
    mov rcx, qword ptr [r14+MG_L]
    mov rdx, qword ptr [r14+MG_LL]
    mov r8, qword ptr [r14+MG_R]
    mov r9, qword ptr [r14+MG_RL]
    call PairHash
    mov rcx, qword ptr [rbx+TK_MHASH]
tl_mp:
    and rax, qword ptr [rbx+TK_MMASK]
    cmp dword ptr [rcx+rax*4], 0
    je tl_mput
    inc rax
    jmp tl_mp
tl_mput:
    inc r12
    mov dword ptr [rcx+rax*4], r12d
    mov qword ptr [rbx+TK_NMERGE], r12
tl_mn:
    inc rdi
    jmp tl_m

tl_bytes:
    lea rdi, [rbx+TK_CPBYTE]
    mov eax, 0FFFFh
    mov ecx, 512
    rep stosw
    mov edx, 256
    xor ecx, ecx
tl_b:
    mov eax, ecx
    cmp ecx, 33
    jb tl_bx
    cmp ecx, 126
    jbe tl_bs
    cmp ecx, 161
    jb tl_bx
    cmp ecx, 173
    jne tl_bs
tl_bx:
    mov eax, edx
    inc edx
tl_bs:
    mov word ptr [rbx+TK_BYTECP+rcx*2], ax
    mov word ptr [rbx+TK_CPBYTE+rax*2], cx
    inc ecx
    cmp ecx, 256
    jb tl_b

    mov rcx, r15
    lea rdx, kBos
    movsd xmm2, qword ptr kNeg1
    call FabricModelNum
    cvttsd2si eax, xmm0
    mov dword ptr [rbx+TK_BOS], eax
    mov rcx, r15
    lea rdx, kEos
    movsd xmm2, qword ptr kNeg1
    call FabricModelNum
    cvttsd2si eax, xmm0
    mov dword ptr [rbx+TK_EOS], eax
    mov rcx, r15
    lea rdx, kAddBos
    xorps xmm2, xmm2
    call FabricModelNum
    xorps xmm1, xmm1
    ucomisd xmm0, xmm1
    setne al
    setp cl
    or al, cl
    movzx eax, al
    mov dword ptr [rbx+TK_ADDBOS], eax

    mov rcx, rbx
    lea rdx, kStopA
    mov r8d, 5
    call StopId
    mov dword ptr [rbx+TK_STOP1], eax
    mov rcx, rbx
    lea rdx, kStopB
    mov r8d, 10
    call StopId
    mov dword ptr [rbx+TK_STOP2], eax

    mov rcx, qword ptr [rsp+60h]
    test rcx, rcx
    jz tl_ok
    mov dword ptr [rcx], 0
tl_ok:
    mov rax, rbx
    FN_LEAVE
tl_fail:
    mov rcx, rbx
    call FabricTokenizerFree
tl_none:
    mov rcx, qword ptr [rsp+60h]
    test rcx, rcx
    jz tl_z
    mov dword ptr [rcx], ebp
tl_z:
    xor eax, eax
    FN_LEAVE
FabricTokenizerLoad ENDP

; SpecByte(tok, id) -> first byte of a special token or -1
SpecByte PROC PRIVATE
    mov rax, qword ptr [rcx+TK_TYPES]
    mov eax, dword ptr [rax+rdx*4]
    sub eax, 3
    cmp eax, 1
    ja sb_no
    shl rdx, 4
    add rdx, qword ptr [rcx+TK_TOKENS]
    cmp qword ptr [rdx+8], 0
    je sb_no
    mov rax, qword ptr [rdx]
    movzx eax, byte ptr [rax]
    ret
sb_no:
    mov eax, -1
    ret
SpecByte ENDP

; StopId(tok, ptr, len) -> id if control token, else -1
StopId PROC PRIVATE FRAME
    FN_ENTER
    mov rbx, rcx
    call FindId
    cmp eax, -1
    je si_o
    mov rcx, qword ptr [rbx+TK_TYPES]
    cmp dword ptr [rcx+rax*4], 3
    je si_o
    mov eax, -1
si_o:
    FN_LEAVE
StopId ENDP

FabricTokenizerFree PROC
    test rcx, rcx
    jz tf_o
    jmp FabricArenaFree
tf_o:
    ret
FabricTokenizerFree ENDP

; FabricTokenizerInfo(tok, FabricTokenizerInfoBlock*)
FabricTokenizerInfo PROC
    mov rax, qword ptr [rcx+TK_NTOK]
    mov qword ptr [rdx], rax
    mov rax, qword ptr [rcx+TK_PRE]
    mov qword ptr [rdx+8], rax
    mov eax, dword ptr [rcx+TK_BOS]
    mov dword ptr [rdx+16], eax
    mov eax, dword ptr [rcx+TK_EOS]
    mov dword ptr [rdx+20], eax
    ret
FabricTokenizerInfo ENDP

FabricTokenizerIsStop PROC
    mov eax, 1
    cmp edx, dword ptr [rcx+TK_EOS]
    je is_o
    cmp edx, -1
    je is_no
    cmp edx, dword ptr [rcx+TK_STOP1]
    je is_o
    cmp edx, dword ptr [rcx+TK_STOP2]
    je is_o
is_no:
    xor eax, eax
is_o:
    ret
FabricTokenizerIsStop ENDP

; Cls(cp) -> EAX class. Clobbers rax, r8-r11.
Cls PROC PRIVATE
    lea r8d, [rcx*8+7]
    lea r9, kClasses
    xor r10d, r10d
    mov r11d, CLASS_N
cl_l:
    cmp r10, r11
    jae cl_d
    lea rax, [r10+r11]
    shr rax, 1
    cmp dword ptr [r9+rax*4], r8d
    ja cl_h
    lea r10, [rax+1]
    jmp cl_l
cl_h:
    mov r11, rax
    jmp cl_l
cl_d:
    mov eax, dword ptr [r9+r10*4-4]
    and eax, 7
    ret
Cls ENDP

; Utf8Next(ptr, end) -> EAX cp, RDX next
Utf8Next PROC PRIVATE
    movzx eax, byte ptr [rcx]
    inc rcx
    xor r8d, r8d
    cmp eax, 80h
    jb un_o
    mov r8d, 1
    cmp eax, 0E0h
    jb un_m
    mov r8d, 2
    cmp eax, 0F0h
    jb un_m
    mov r8d, 3
un_m:
    mov r9d, 3Fh
    xchg rcx, r8
    shr r9d, cl
    xchg rcx, r8
    and eax, r9d
un_l:
    test r8d, r8d
    jz un_o
    cmp rcx, rdx
    jae un_o
    movzx r9d, byte ptr [rcx]
    and r9d, 3Fh
    shl eax, 6
    or eax, r9d
    inc rcx
    dec r8d
    jmp un_l
un_o:
    mov rdx, rcx
    ret
Utf8Next ENDP

; PutUtf8(dst, cp) -> RAX next
PutUtf8 PROC PRIVATE
    mov rax, rcx
    cmp edx, 80h
    jb pu1
    cmp edx, 800h
    jb pu2
    cmp edx, 10000h
    jb pu3
    mov r8d, edx
    shr r8d, 18
    or r8b, 0F0h
    mov byte ptr [rax], r8b
    inc rax
    mov r8d, edx
    shr r8d, 12
    and r8b, 3Fh
    or r8b, 80h
    mov byte ptr [rax], r8b
    inc rax
    jmp pu_m
pu3:
    mov r8d, edx
    shr r8d, 12
    or r8b, 0E0h
    mov byte ptr [rax], r8b
    inc rax
    jmp pu_m
pu2:
    mov r8d, edx
    shr r8d, 6
    or r8b, 0C0h
    mov byte ptr [rax], r8b
    inc rax
    jmp pu_t
pu_m:
    mov r8d, edx
    shr r8d, 6
    and r8b, 3Fh
    or r8b, 80h
    mov byte ptr [rax], r8b
    inc rax
pu_t:
    and dl, 3Fh
    or dl, 80h
pu1:
    mov byte ptr [rax], dl
    inc rax
    ret
PutUtf8 ENDP

; FabricTokenizerDecode(tok, id, dst, cap) -> length (writes only if it fits)
FabricTokenizerDecode PROC FRAME
    FN_ENTER
    mov rbx, rcx
    mov rdi, r8
    mov r12, r9
    xor eax, eax
    test edx, edx
    js td_o
    mov esi, edx
    cmp rsi, qword ptr [rbx+TK_NTOK]
    jae td_o
    mov rax, qword ptr [rbx+TK_TYPES]
    mov r13d, dword ptr [rax+rsi*4]
    shl rsi, 4
    add rsi, qword ptr [rbx+TK_TOKENS]
    mov r14, qword ptr [rsi]
    mov r15, qword ptr [rsi+8]
    add r15, r14
    xor ebp, ebp
    sub r13d, 3
    cmp r13d, 1
    ja td_l
    mov rbp, qword ptr [rsi+8]
    cmp rbp, r12
    ja td_ret
    mov rsi, r14
    mov rcx, rbp
    rep movsb
    jmp td_ret
td_l:
    cmp r14, r15
    jae td_ret
    mov rcx, r14
    mov rdx, r15
    call Utf8Next
    mov r14, rdx
    lea rcx, [rsp+40h]
    cmp eax, 512
    jae td_raw
    movzx edx, word ptr [rbx+TK_CPBYTE+rax*2]
    cmp edx, 0FFFFh
    je td_raw
    mov byte ptr [rcx], dl
    lea rax, [rcx+1]
    jmp td_cp
td_raw:
    mov edx, eax
    call PutUtf8
td_cp:
    lea rsi, [rsp+40h]
    sub rax, rsi
    lea rcx, [rbp+rax]
    cmp rcx, r12
    ja td_skip
    mov rcx, rax
    rep movsb
td_skip:
    add rbp, rax
    jmp td_l
td_ret:
    mov rax, rbp
td_o:
    FN_LEAVE
FabricTokenizerDecode ENDP

; Emit(ctx=rbx, eax=id)
EMIT MACRO
    mov rcx, qword ptr [rbx+X_NOUT]
    mov rdx, qword ptr [rbx+X_OUT]
    mov dword ptr [rdx+rcx*4], eax
    inc qword ptr [rbx+X_NOUT]
ENDM

; PairRank(ctx, i) -> EAX rank of parts i and i+1
PairRank PROC PRIVATE FRAME
    FN_ENTER
    mov rbx, rcx
    mov rsi, qword ptr [rbx+X_PART]
    mov rdi, qword ptr [rbx+X_WORD]
    mov eax, dword ptr [rsi+rdx*4]
    mov ecx, dword ptr [rsi+rdx*4+4]
    mov r8d, dword ptr [rsi+rdx*4+8]
    sub r8, rcx
    mov qword ptr [rsp+20h], r8
    lea r9, [rdi+rcx]
    sub rcx, rax
    mov r8, rcx
    lea rdx, [rdi+rax]
    mov rcx, qword ptr [rbx+X_TOK]
    call FindRank
    FN_LEAVE
PairRank ENDP

; Bpe(ctx, b, e): encode code points [b, e)
Bpe PROC PRIVATE FRAME
    FN_ENTER
    mov rbx, rcx
    mov r12, rdx
    mov r13, r8
    mov r14, qword ptr [rbx+X_TOK]
    mov rdi, qword ptr [rbx+X_WORD]
    mov rsi, qword ptr [rbx+X_WOFF]
    xor ebp, ebp
    ; Re-encode code points into the word buffer's scratch half.
    mov rcx, qword ptr [rbx+X_CPS]
    mov r15, rcx
bp_u:
    cmp r12, r13
    jae bp_map
    mov rcx, rsi
    mov edx, dword ptr [r15+r12*4]
    call PutUtf8
    mov rsi, rax
    inc r12
    jmp bp_u
bp_map:
    mov r12, qword ptr [rbx+X_WOFF]
    mov r13, qword ptr [rbx+X_PART]
bp_m:
    cmp r12, rsi
    jae bp_md
    mov rax, rdi
    sub rax, qword ptr [rbx+X_WORD]
    mov dword ptr [r13+rbp*4], eax
    inc rbp
    movzx eax, byte ptr [r12]
    movzx edx, word ptr [r14+TK_BYTECP+rax*2]
    mov rcx, rdi
    call PutUtf8
    mov rdi, rax
    inc r12
    jmp bp_m
bp_md:
    sub rdi, qword ptr [rbx+X_WORD]
    mov dword ptr [r13+rbp*4], edi
    mov r15, qword ptr [rbx+X_RANK]
    xor r12d, r12d
bp_r0:
    lea rax, [r12+1]
    cmp rax, rbp
    jae bp_loop
    mov rcx, rbx
    mov rdx, r12
    call PairRank
    mov dword ptr [r15+r12*4], eax
    inc r12
    jmp bp_r0
bp_loop:
    cmp rbp, 1
    jbe bp_emit
    mov eax, 7FFFFFFFh
    xor ecx, ecx
    xor edx, edx
    lea r8, [rbp-1]
bp_best:
    cmp dword ptr [r15+rcx*4], eax
    jge bp_bn
    mov eax, dword ptr [r15+rcx*4]
    mov rdx, rcx
bp_bn:
    inc rcx
    cmp rcx, r8
    jb bp_best
    cmp eax, 7FFFFFFFh
    je bp_emit
    mov r12, rdx
    ; Remove the boundary after part r12.
    lea rcx, [r12+1]
bp_sh:
    cmp rcx, rbp
    jae bp_shd
    mov eax, dword ptr [r13+rcx*4+4]
    mov dword ptr [r13+rcx*4], eax
    mov eax, dword ptr [r15+rcx*4]
    mov dword ptr [r15+rcx*4-4], eax
    inc rcx
    jmp bp_sh
bp_shd:
    dec rbp
    test r12, r12
    jz bp_right
    mov rcx, rbx
    lea rdx, [r12-1]
    call PairRank
    mov dword ptr [r15+r12*4-4], eax
bp_right:
    lea rax, [r12+1]
    cmp rax, rbp
    jae bp_loop
    mov rcx, rbx
    mov rdx, r12
    call PairRank
    mov dword ptr [r15+r12*4], eax
    jmp bp_loop

bp_emit:
    xor r12d, r12d
    mov rdi, qword ptr [rbx+X_WORD]
bp_e:
    cmp r12, rbp
    jae bp_o
    mov esi, dword ptr [r13+r12*4]
    mov r8d, dword ptr [r13+r12*4+4]
    sub r8, rsi
    add rsi, rdi
    mov qword ptr [rsp+40h], r8
    mov rcx, r14
    mov rdx, rsi
    call FindId
    cmp eax, -1
    je bp_fb
    EMIT
    jmp bp_en
bp_fb:
    mov rax, qword ptr [rsp+40h]
    add rax, rsi
    mov qword ptr [rsp+48h], rax
bp_f:
    cmp rsi, qword ptr [rsp+48h]
    jae bp_en
    mov rcx, rsi
    mov rdx, qword ptr [rsp+48h]
    call Utf8Next
    mov rsi, rdx
    lea rcx, [rsp+50h]
    mov edx, eax
    call PutUtf8
    lea rdx, [rsp+50h]
    mov r8, rax
    sub r8, rdx
    mov rcx, r14
    call FindId
    cmp eax, -1
    je bp_f
    EMIT
    jmp bp_f
bp_en:
    inc r12
    jmp bp_e
bp_o:
    FN_LEAVE
Bpe ENDP

; Splitting helpers. rsi = cps, rdi = classes.
; IsL(class) -> EAX
IsL PROC PRIVATE
    mov eax, 1
    cmp ecx, C_LETTER
    je il_o
    cmp ecx, C_UPPER
    jae il_o
    xor eax, eax
il_o:
    ret
IsL ENDP

IsHan PROC PRIVATE
    lea r8, kHan
    mov r9d, HAN_N
ih_l:
    cmp ecx, dword ptr [r8]
    jb ih_n
    cmp ecx, dword ptr [r8+4]
    jbe ih_y
ih_n:
    add r8, 8
    dec r9d
    jnz ih_l
    xor eax, eax
    ret
ih_y:
    mov eax, 1
    ret
IsHan ENDP

IsCjk PROC PRIVATE
    mov eax, 1
    lea edx, [rcx-4E00h]
    cmp edx, 9FA5h-4E00h
    jbe ic_o
    lea edx, [rcx-3040h]
    cmp edx, 0BFh
    jbe ic_o
    xor eax, eax
ic_o:
    ret
IsCjk ENDP

IsNl PROC PRIVATE
    xor eax, eax
    cmp ecx, 10
    sete al
    cmp ecx, 13
    sete dl
    or al, dl
    ret
IsNl ENDP

IsAlpha PROC PRIVATE
    or ecx, 20h
    sub ecx, 'a'
    xor eax, eax
    cmp ecx, 25
    setbe al
    ret
IsAlpha ENDP

; WsRun(p, end) with rsi/rdi -> RAX
WsRun PROC PRIVATE
    mov r8, rcx
    xor r9d, r9d
ws_l:
    cmp r8, rdx
    jae ws_d
    cmp byte ptr [rdi+r8], C_SPACE
    jne ws_d
    mov eax, dword ptr [rsi+r8*4]
    inc r8
    cmp eax, 10
    je ws_n
    cmp eax, 13
    jne ws_l
ws_n:
    mov r9, r8
    jmp ws_l
ws_d:
    mov rax, r9
    test rax, rax
    jnz ws_o
    mov rax, r8
    mov r10, r8
    sub r10, rcx
    cmp r10, 1
    jbe ws_o
    cmp r8, rdx
    jae ws_o
    dec rax
ws_o:
    ret
WsRun ENDP

; Lm(x, end) -> EAX letter or mark
Lm PROC PRIVATE
    xor eax, eax
    cmp rcx, rdx
    jae lm_o
    movzx ecx, byte ptr [rdi+rcx]
    mov eax, 1
    cmp ecx, C_MARK
    je lm_o
    jmp IsL
lm_o:
    ret
Lm ENDP

; KWord(x, end)
KWord PROC PRIVATE
    xor eax, eax
    cmp rcx, rdx
    jae kw_o
    mov r10, rcx
    mov ecx, dword ptr [rsi+r10*4]
    call IsHan
    test eax, eax
    jnz kw_no
    mov rcx, r10
    jmp Lm
kw_no:
    xor eax, eax
kw_o:
    ret
KWord ENDP

KUpper PROC PRIVATE
    mov r11, rcx
    call KWord
    test eax, eax
    jz ku_o
    cmp byte ptr [rdi+r11], C_LOWER
    setne al
ku_o:
    ret
KUpper ENDP

KLower PROC PRIVATE
    mov r11, rcx
    call KWord
    test eax, eax
    jz kl_o
    cmp byte ptr [rdi+r11], C_UPPER
    setne al
kl_o:
    ret
KLower ENDP

KSym PROC PRIVATE
    xor eax, eax
    cmp rcx, rdx
    jae ks_o
    movzx ecx, byte ptr [rdi+rcx]
    cmp ecx, C_SPACE
    je ks_o
    cmp ecx, C_NUMBER
    je ks_o
    call IsL
    xor eax, 1
ks_o:
    ret
KSym ENDP

; LowerAscii(cp)
LoA PROC PRIVATE
    mov eax, ecx
    sub ecx, 'A'
    cmp ecx, 25
    ja la_o
    add eax, 32
la_o:
    ret
LoA ENDP

; Contract(x, end) -> RAX
Contract PROC PRIVATE
    mov r10, rcx
    lea rax, [rcx+1]
    cmp rax, rdx
    jae ct_no
    cmp dword ptr [rsi+r10*4], 27h
    jne ct_no
    mov ecx, dword ptr [rsi+r10*4+4]
    call LoA
    mov r11d, eax
    lea rax, [r10+2]
    cmp r11d, 's'
    je ct_o
    cmp r11d, 't'
    je ct_o
    cmp r11d, 'm'
    je ct_o
    cmp r11d, 'd'
    je ct_o
    cmp rax, rdx
    jae ct_no
    mov ecx, dword ptr [rsi+r10*4+8]
    call LoA
    mov r8d, eax
    lea rax, [r10+3]
    cmp r11d, 'l'
    jne ct_e
    cmp r8d, 'l'
    je ct_o
    jmp ct_no
ct_e:
    cmp r8d, 'e'
    jne ct_no
    cmp r11d, 'r'
    je ct_o
    cmp r11d, 'v'
    je ct_o
ct_no:
    mov rax, r10
ct_o:
    ret
Contract ENDP

; SplitKimi(ctx)
SplitKimi PROC PRIVATE FRAME
    FN_ENTER
    mov rbx, rcx
    mov rsi, qword ptr [rbx+X_CPS]
    mov rdi, qword ptr [rbx+X_CLS]
    mov r15, qword ptr [rbx+X_N]
    xor r12d, r12d
sk_l:
    cmp r12, r15
    jae sk_o
    mov r13, r12
    movzx ebp, byte ptr [rdi+r12]
    mov ecx, dword ptr [rsi+r12*4]
    call IsHan
    test eax, eax
    jz sk_w
sk_h:
    inc r13
    cmp r13, r15
    jae sk_emit
    mov ecx, dword ptr [rsi+r13*4]
    call IsHan
    test eax, eax
    jnz sk_h
    jmp sk_emit
sk_w:
    mov rcx, r12
    mov rdx, r15
    call KWord
    test eax, eax
    jnz sk_word
    mov ecx, dword ptr [rsi+r12*4]
    call IsNl
    test eax, eax
    jnz sk_num
    mov ecx, ebp
    call IsL
    test eax, eax
    jnz sk_num
    cmp ebp, C_NUMBER
    je sk_num
    lea rcx, [r12+1]
    mov rdx, r15
    call KWord
    test eax, eax
    jz sk_num
    inc r13
sk_word:
    mov r14, r13
sk_u:
    mov rcx, r13
    mov rdx, r15
    call KUpper
    test eax, eax
    jz sk_ud
    inc r13
    jmp sk_u
sk_ud:
    mov rcx, r13
    mov rdx, r15
    call KLower
    test eax, eax
    jz sk_back
sk_lo:
    inc r13
    mov rcx, r13
    mov rdx, r15
    call KLower
    test eax, eax
    jnz sk_lo
    jmp sk_ct
sk_back:
    mov qword ptr [rsp+40h], r13
sk_bl:
    mov rax, qword ptr [rsp+40h]
    cmp rax, r14
    jbe sk_ct
    lea rcx, [rax-1]
    mov rdx, r15
    call KLower
    test eax, eax
    jnz sk_bt
    dec qword ptr [rsp+40h]
    jmp sk_bl
sk_bt:
    mov r13, qword ptr [rsp+40h]
sk_ct:
    mov rcx, r13
    mov rdx, r15
    call Contract
    mov r13, rax
    jmp sk_emit
sk_num:
    cmp ebp, C_NUMBER
    jne sk_sym
sk_nl:
    inc r13
    cmp r13, r15
    jae sk_emit
    mov rax, r13
    sub rax, r12
    cmp rax, 3
    jae sk_emit
    cmp byte ptr [rdi+r13], C_NUMBER
    je sk_nl
    jmp sk_emit
sk_sym:
    mov rcx, r12
    mov rdx, r15
    call KSym
    test eax, eax
    jnz sk_s
    cmp dword ptr [rsi+r12*4], ' '
    jne sk_sp
    lea rcx, [r12+1]
    mov rdx, r15
    call KSym
    test eax, eax
    jz sk_sp
    inc r13
sk_s:
    mov rcx, r13
    mov rdx, r15
    call KSym
    test eax, eax
    jz sk_snl
    inc r13
    jmp sk_s
sk_snl:
    cmp r13, r15
    jae sk_emit
    mov ecx, dword ptr [rsi+r13*4]
    call IsNl
    test eax, eax
    jz sk_emit
    inc r13
    jmp sk_snl
sk_sp:
    cmp ebp, C_SPACE
    jne sk_one
    mov rcx, r12
    mov rdx, r15
    call WsRun
    mov r13, rax
    jmp sk_emit
sk_one:
    inc r13
sk_emit:
    mov rcx, rbx
    mov rdx, r12
    mov r8, r13
    call Bpe
    mov r12, r13
    jmp sk_l
sk_o:
    FN_LEAVE
SplitKimi ENDP

; DeepStage(ctx, b, e)
DeepStage PROC PRIVATE FRAME
    FN_ENTER
    mov rbx, rcx
    mov r12, rdx
    mov r15, r8
    mov rsi, qword ptr [rbx+X_CPS]
    mov rdi, qword ptr [rbx+X_CLS]
ds_l:
    cmp r12, r15
    jae ds_o
    mov r13, r12
    movzx ebp, byte ptr [rdi+r12]
    mov r14d, dword ptr [rsi+r12*4]
    cmp r14d, 128
    jae ds_lm
    cmp ebp, C_PUNCT
    jne ds_lm
    lea rax, [r12+1]
    cmp rax, r15
    jae ds_lm
    mov ecx, dword ptr [rsi+rax*4]
    call IsAlpha
    test eax, eax
    jz ds_lm
    lea r13, [r12+2]
ds_a:
    cmp r13, r15
    jae ds_emit
    mov ecx, dword ptr [rsi+r13*4]
    call IsAlpha
    test eax, eax
    jz ds_emit
    inc r13
    jmp ds_a
ds_lm:
    mov rcx, r12
    mov rdx, r15
    call Lm
    test eax, eax
    jnz ds_w
    mov ecx, r14d
    call IsNl
    test eax, eax
    jnz ds_p
    mov ecx, ebp
    call IsL
    test eax, eax
    jnz ds_p
    cmp ebp, C_PUNCT
    je ds_p
    lea rcx, [r12+1]
    mov rdx, r15
    call Lm
    test eax, eax
    jz ds_p
    inc r13
ds_w:
    mov rcx, r13
    mov rdx, r15
    call Lm
    test eax, eax
    jz ds_emit
    inc r13
    jmp ds_w
ds_p:
    cmp ebp, C_PUNCT
    je ds_pl
    cmp r14d, ' '
    jne ds_sp
    lea rax, [r12+1]
    cmp rax, r15
    jae ds_sp
    cmp byte ptr [rdi+rax], C_PUNCT
    jne ds_sp
    inc r13
ds_pl:
    cmp r13, r15
    jae ds_emit
    cmp byte ptr [rdi+r13], C_PUNCT
    jne ds_pn
    inc r13
    jmp ds_pl
ds_pn:
    cmp r13, r15
    jae ds_emit
    mov ecx, dword ptr [rsi+r13*4]
    call IsNl
    test eax, eax
    jz ds_emit
    inc r13
    jmp ds_pn
ds_sp:
    cmp ebp, C_SPACE
    jne ds_ot
    mov rcx, r12
    mov rdx, r15
    call WsRun
    mov r13, rax
    jmp ds_emit
ds_ot:
    inc r13
ds_ol:
    cmp r13, r15
    jae ds_emit
    movzx eax, byte ptr [rdi+r13]
    cmp eax, C_OTHER
    je ds_on
    cmp eax, C_NUMBER
    jne ds_emit
ds_on:
    inc r13
    jmp ds_ol
ds_emit:
    mov rcx, rbx
    mov rdx, r12
    mov r8, r13
    call Bpe
    mov r12, r13
    jmp ds_l
ds_o:
    FN_LEAVE
DeepStage ENDP

SplitDeep PROC PRIVATE FRAME
    FN_ENTER
    mov rbx, rcx
    mov rsi, qword ptr [rbx+X_CPS]
    mov rdi, qword ptr [rbx+X_CLS]
    mov r15, qword ptr [rbx+X_N]
    xor r12d, r12d
    xor r13d, r13d
sd_l:
    cmp r12, r15
    jae sd_end
    cmp byte ptr [rdi+r12], C_NUMBER
    je sd_hit
    mov ecx, dword ptr [rsi+r12*4]
    call IsCjk
    test eax, eax
    jnz sd_hit
    inc r12
    jmp sd_l
sd_hit:
    cmp r12, r13
    jbe sd_run
    mov rcx, rbx
    mov rdx, r13
    mov r8, r12
    call DeepStage
sd_run:
    lea r14, [r12+1]
    cmp byte ptr [rdi+r12], C_NUMBER
    jne sd_c
sd_n:
    cmp r14, r15
    jae sd_e
    mov rax, r14
    sub rax, r12
    cmp rax, 3
    jae sd_e
    cmp byte ptr [rdi+r14], C_NUMBER
    jne sd_e
    inc r14
    jmp sd_n
sd_c:
    cmp r14, r15
    jae sd_e
    mov ecx, dword ptr [rsi+r14*4]
    call IsCjk
    test eax, eax
    jz sd_e
    inc r14
    jmp sd_c
sd_e:
    mov rcx, rbx
    mov rdx, r12
    mov r8, r14
    call DeepStage
    mov r12, r14
    mov r13, r14
    jmp sd_l
sd_end:
    cmp r12, r13
    jbe sd_o
    mov rcx, rbx
    mov rdx, r13
    mov r8, r12
    call DeepStage
sd_o:
    FN_LEAVE
SplitDeep ENDP

; Plain(ctx, ptr, len)
Plain PROC PRIVATE FRAME
    FN_ENTER
    mov rbx, rcx
    test r8, r8
    jz pl_o
    mov r12, rdx
    lea r13, [rdx+r8]
    mov rsi, qword ptr [rbx+X_CPS]
    mov rdi, qword ptr [rbx+X_CLS]
    xor ebp, ebp
pl_d:
    cmp r12, r13
    jae pl_s
    mov rcx, r12
    mov rdx, r13
    call Utf8Next
    mov r12, rdx
    mov dword ptr [rsi+rbp*4], eax
    mov ecx, eax
    call Cls
    mov byte ptr [rdi+rbp], al
    inc rbp
    jmp pl_d
pl_s:
    mov qword ptr [rbx+X_N], rbp
    mov rcx, rbx
    mov rax, qword ptr [rbx+X_TOK]
    cmp dword ptr [rax+TK_KIMI], 0
    je pl_deep
    call SplitKimi
    jmp pl_o
pl_deep:
    call SplitDeep
pl_o:
    FN_LEAVE
Plain ENDP

; FabricTokenizerEncode(tok, text, len, int32_t* out) -> count or -1
; out must hold len + 1 entries.
FabricTokenizerEncode PROC FRAME
    FN_ENTER
    mov r15, rcx
    mov r12, rdx
    mov r13, r8
    mov r14, r9
    cmp r13, 10000000h
    ja te_no
    ; ctx + cps(4) + cls(1) + woff(4) + word(8) + part(16) + rank(16) per byte
    imul rdx, r13, 64
    add rdx, 1024
    xor ecx, ecx
    mov r8d, 3000h
    mov r9d, 4
    call VirtualAlloc
    test rax, rax
    jz te_no
    mov rbx, rax
    mov qword ptr [rbx+X_TOK], r15
    mov qword ptr [rbx+X_OUT], r14
    lea rax, [rbx+X_SIZE]
    mov qword ptr [rbx+X_CPS], rax
    lea rax, [rax+r13*4+16]
    mov qword ptr [rbx+X_CLS], rax
    lea rax, [rax+r13+16]
    mov qword ptr [rbx+X_WOFF], rax
    lea rax, [rax+r13*4+16]
    mov qword ptr [rbx+X_WORD], rax
    lea rax, [rax+r13*8+16]
    mov qword ptr [rbx+X_PART], rax
    lea rax, [rax+r13*8+16]
    lea rax, [rax+r13*8+16]
    mov qword ptr [rbx+X_RANK], rax

    cmp dword ptr [r15+TK_ADDBOS], 0
    je te_go
    mov eax, dword ptr [r15+TK_BOS]
    test eax, eax
    js te_go
    EMIT
te_go:
    xor esi, esi                    ; pos
te_l:
    cmp rsi, r13
    jae te_done
    mov rdi, rsi
te_scan:
    cmp rdi, r13
    jae te_rest
    movzx eax, byte ptr [r12+rdi]
    mov ebp, dword ptr [r15+TK_BUCKET+rax*4]
    mov ecx, dword ptr [r15+TK_BUCKET+rax*4+4]
    mov qword ptr [rsp+40h], rcx
te_c:
    cmp rbp, qword ptr [rsp+40h]
    jae te_sn
    mov rax, qword ptr [r15+TK_SPEC]
    mov eax, dword ptr [rax+rbp*4]
    mov qword ptr [rsp+48h], rax
    shl rax, 4
    add rax, qword ptr [r15+TK_TOKENS]
    mov r8, qword ptr [rax+8]
    mov qword ptr [rsp+50h], r8
    mov rcx, r13
    sub rcx, rdi
    cmp r8, rcx
    ja te_cn
    mov rcx, qword ptr [rax]
    lea rdx, [r12+rdi]
    call FabricBytesEqual
    test eax, eax
    jnz te_hit
te_cn:
    inc rbp
    jmp te_c
te_sn:
    inc rdi
    jmp te_scan
te_hit:
    mov rcx, rbx
    lea rdx, [r12+rsi]
    mov r8, rdi
    sub r8, rsi
    call Plain
    mov eax, dword ptr [rsp+48h]
    EMIT
    mov rsi, rdi
    add rsi, qword ptr [rsp+50h]
    jmp te_l
te_rest:
    mov rcx, rbx
    lea rdx, [r12+rsi]
    mov r8, r13
    sub r8, rsi
    call Plain
te_done:
    mov rsi, qword ptr [rbx+X_NOUT]
    mov rcx, rbx
    xor edx, edx
    mov r8d, 8000h
    call VirtualFree
    mov rax, rsi
    FN_LEAVE
te_no:
    mov rax, -1
    FN_LEAVE
FabricTokenizerEncode ENDP

END
