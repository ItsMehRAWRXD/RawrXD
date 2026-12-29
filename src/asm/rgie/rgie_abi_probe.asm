; ==============================================================================
; rgie_abi_probe.asm  -  Windows x64 ABI conformance probe (test infrastructure)
; Written 2026-12-07 by Grok Bot verification run. Native MASM64, no imports.
; AbiProbeCall(fn, a1, a2, a3, a4, a5, a6) -> rax = fn(a1..a6)
;   Loads distinct canaries into RBX,RBP,RSI,RDI,R12-R15 and XMM6-XMM15, calls fn,
;   then compares every non-volatile register against its canary.
;   AbiProbeLastMask() -> bit0..7 = GPR clobbered (rbx,rbp,rsi,rdi,r12..r15),
;                         bit8..17 = XMM6..XMM15 clobbered, bit18 = DF left set.
;   AbiProbeLastXmm0() -> low qword of XMM0 after the call (float/double returns).
; ==============================================================================
option casemap:none
.const
align 16
AbiXmmCanary LABEL XMMWORD
        dq 05EED000000000633h, 07ACE000000060077h   ; xmm6
        dq 05EED000000000733h, 07ACE000000070077h   ; xmm7
        dq 05EED000000000833h, 07ACE000000080077h   ; xmm8
        dq 05EED000000000933h, 07ACE000000090077h   ; xmm9
        dq 05EED000000000A33h, 07ACE0000000A0077h   ; xmm10
        dq 05EED000000000B33h, 07ACE0000000B0077h   ; xmm11
        dq 05EED000000000C33h, 07ACE0000000C0077h   ; xmm12
        dq 05EED000000000D33h, 07ACE0000000D0077h   ; xmm13
        dq 05EED000000000E33h, 07ACE0000000E0077h   ; xmm14
        dq 05EED000000000F33h, 07ACE0000000F0077h   ; xmm15
.data
align 8
g_AbiLastMask  dq 0
g_AbiLastXmm0  dq 0
.code
PUBLIC AbiProbeCall
PUBLIC AbiProbeLastMask
PUBLIC AbiProbeLastXmm0
AbiProbeCall PROC FRAME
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
        sub     rsp, 0D8h
        .allocstack 0D8h
        movdqa  xmmword ptr [rsp+030h], xmm6
        .savexmm128 xmm6, 030h
        movdqa  xmmword ptr [rsp+040h], xmm7
        .savexmm128 xmm7, 040h
        movdqa  xmmword ptr [rsp+050h], xmm8
        .savexmm128 xmm8, 050h
        movdqa  xmmword ptr [rsp+060h], xmm9
        .savexmm128 xmm9, 060h
        movdqa  xmmword ptr [rsp+070h], xmm10
        .savexmm128 xmm10, 070h
        movdqa  xmmword ptr [rsp+080h], xmm11
        .savexmm128 xmm11, 080h
        movdqa  xmmword ptr [rsp+090h], xmm12
        .savexmm128 xmm12, 090h
        movdqa  xmmword ptr [rsp+0A0h], xmm13
        .savexmm128 xmm13, 0A0h
        movdqa  xmmword ptr [rsp+0B0h], xmm14
        .savexmm128 xmm14, 0B0h
        movdqa  xmmword ptr [rsp+0C0h], xmm15
        .savexmm128 xmm15, 0C0h
        .endprolog
        mov     r10, rcx                ; target
        mov     rax, [rsp+148h]         ; a5 (caller [rsp+30h])
        mov     [rsp+20h], rax
        mov     rax, [rsp+150h]         ; a6 (caller [rsp+38h])
        mov     [rsp+28h], rax
        mov     rcx, rdx                ; a1
        mov     rdx, r8                 ; a2
        mov     r8, r9                  ; a3
        mov     r9, [rsp+140h]          ; a4 (caller [rsp+28h])
        mov     rbx, 0C0DE0000000000A1h
        mov     rbp, 0C0DE00000000A102h
        mov     rsi, 0C0DE000000A10003h
        mov     rdi, 0C0DE0000A1000004h
        mov     r12, 0C0DE00A100000005h
        mov     r13, 0C0DE0000000000A7h
        mov     r14, 0C0DE00000000A107h
        mov     r15, 0C0DE000000A10008h
        lea     rax, AbiXmmCanary
        movdqa  xmm6, xmmword ptr [rax+0]
        movdqa  xmm7, xmmword ptr [rax+16]
        movdqa  xmm8, xmmword ptr [rax+32]
        movdqa  xmm9, xmmword ptr [rax+48]
        movdqa  xmm10, xmmword ptr [rax+64]
        movdqa  xmm11, xmmword ptr [rax+80]
        movdqa  xmm12, xmmword ptr [rax+96]
        movdqa  xmm13, xmmword ptr [rax+112]
        movdqa  xmm14, xmmword ptr [rax+128]
        movdqa  xmm15, xmmword ptr [rax+144]
        call    r10
        mov     r11, rax                ; preserve result
        movq    qword ptr [g_AbiLastXmm0], xmm0
        xor     r10d, r10d
        mov     rax, 0C0DE0000000000A1h
        cmp     rbx, rax
        je      @F
        or      r10d, 1
@@:
        mov     rax, 0C0DE00000000A102h
        cmp     rbp, rax
        je      @F
        or      r10d, 2
@@:
        mov     rax, 0C0DE000000A10003h
        cmp     rsi, rax
        je      @F
        or      r10d, 4
@@:
        mov     rax, 0C0DE0000A1000004h
        cmp     rdi, rax
        je      @F
        or      r10d, 8
@@:
        mov     rax, 0C0DE00A100000005h
        cmp     r12, rax
        je      @F
        or      r10d, 16
@@:
        mov     rax, 0C0DE0000000000A7h
        cmp     r13, rax
        je      @F
        or      r10d, 32
@@:
        mov     rax, 0C0DE00000000A107h
        cmp     r14, rax
        je      @F
        or      r10d, 64
@@:
        mov     rax, 0C0DE000000A10008h
        cmp     r15, rax
        je      @F
        or      r10d, 128
@@:
        lea     rax, AbiXmmCanary
        movdqa  xmm0, xmmword ptr [rax+0]
        pcmpeqb xmm0, xmm6
        pmovmskb ecx, xmm0
        cmp     ecx, 0FFFFh
        je      @F
        or      r10d, 256
@@:
        movdqa  xmm0, xmmword ptr [rax+16]
        pcmpeqb xmm0, xmm7
        pmovmskb ecx, xmm0
        cmp     ecx, 0FFFFh
        je      @F
        or      r10d, 512
@@:
        movdqa  xmm0, xmmword ptr [rax+32]
        pcmpeqb xmm0, xmm8
        pmovmskb ecx, xmm0
        cmp     ecx, 0FFFFh
        je      @F
        or      r10d, 1024
@@:
        movdqa  xmm0, xmmword ptr [rax+48]
        pcmpeqb xmm0, xmm9
        pmovmskb ecx, xmm0
        cmp     ecx, 0FFFFh
        je      @F
        or      r10d, 2048
@@:
        movdqa  xmm0, xmmword ptr [rax+64]
        pcmpeqb xmm0, xmm10
        pmovmskb ecx, xmm0
        cmp     ecx, 0FFFFh
        je      @F
        or      r10d, 4096
@@:
        movdqa  xmm0, xmmword ptr [rax+80]
        pcmpeqb xmm0, xmm11
        pmovmskb ecx, xmm0
        cmp     ecx, 0FFFFh
        je      @F
        or      r10d, 8192
@@:
        movdqa  xmm0, xmmword ptr [rax+96]
        pcmpeqb xmm0, xmm12
        pmovmskb ecx, xmm0
        cmp     ecx, 0FFFFh
        je      @F
        or      r10d, 16384
@@:
        movdqa  xmm0, xmmword ptr [rax+112]
        pcmpeqb xmm0, xmm13
        pmovmskb ecx, xmm0
        cmp     ecx, 0FFFFh
        je      @F
        or      r10d, 32768
@@:
        movdqa  xmm0, xmmword ptr [rax+128]
        pcmpeqb xmm0, xmm14
        pmovmskb ecx, xmm0
        cmp     ecx, 0FFFFh
        je      @F
        or      r10d, 65536
@@:
        movdqa  xmm0, xmmword ptr [rax+144]
        pcmpeqb xmm0, xmm15
        pmovmskb ecx, xmm0
        cmp     ecx, 0FFFFh
        je      @F
        or      r10d, 131072
@@:
        pushfq
        pop     rax
        test    eax, 400h
        jz      @F
        or      r10d, 262144
        cld
@@:
        mov     qword ptr [g_AbiLastMask], r10
        mov     rax, r11
        movdqa  xmm6, xmmword ptr [rsp+030h]
        movdqa  xmm7, xmmword ptr [rsp+040h]
        movdqa  xmm8, xmmword ptr [rsp+050h]
        movdqa  xmm9, xmmword ptr [rsp+060h]
        movdqa  xmm10, xmmword ptr [rsp+070h]
        movdqa  xmm11, xmmword ptr [rsp+080h]
        movdqa  xmm12, xmmword ptr [rsp+090h]
        movdqa  xmm13, xmmword ptr [rsp+0A0h]
        movdqa  xmm14, xmmword ptr [rsp+0B0h]
        movdqa  xmm15, xmmword ptr [rsp+0C0h]
        add     rsp, 0D8h
        pop     r15
        pop     r14
        pop     r13
        pop     r12
        pop     rdi
        pop     rsi
        pop     rbp
        pop     rbx
        ret
AbiProbeCall ENDP

AbiProbeLastMask PROC
        mov     rax, qword ptr [g_AbiLastMask]
        ret
AbiProbeLastMask ENDP

AbiProbeLastXmm0 PROC
        mov     rax, qword ptr [g_AbiLastXmm0]
        ret
AbiProbeLastXmm0 ENDP
END




