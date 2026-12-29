; ============================================================================
; greed_win64.asm — Windows hardware discovery and bounded disk reads
; Windows x64 MASM, links against kernel32 only
; ============================================================================
OPTION CASEMAP:NONE

INCLUDE greed_native.inc

EXTERN GlobalMemoryStatusEx:PROC
EXTERN GetActiveProcessorCount:PROC
EXTERN GetDiskFreeSpaceExW:PROC
EXTERN SetFilePointerEx:PROC
EXTERN ReadFile:PROC

PUBLIC gr_discover_host
PUBLIC gr_read_exact

.code

; ---------------------------------------------------------------------------
; gr_discover_host — populate GR_RESOURCE from Windows APIs
; RCX = GR_RESOURCE*, RDX = optional UTF-16 storage directory
; ---------------------------------------------------------------------------

gr_discover_host PROC FRAME

    push    rbx
    .pushreg rbx

    push    rsi
    .pushreg rsi

    sub     rsp, 88h
    .allocstack 88h

    .endprolog

    mov     rbx, rcx
    mov     rsi, rdx

    test    rbx, rbx
    jz      gdh_fail

    xor     eax, eax

    mov     [rbx+00h], rax
    mov     [rbx+08h], rax
    mov     [rbx+10h], rax
    mov     [rbx+18h], rax
    mov     [rbx+20h], rax
    mov     [rbx+28h], rax
    mov     [rbx+30h], rax
    mov     [rbx+38h], rax
    mov     [rbx+40h], rax
    mov     [rbx+48h], rax

    ; MEMORYSTATUSEX dwLength = 64 at rsp+20h

    mov     DWORD PTR [rsp+20h], 64

    lea     rcx, [rsp+20h]

    call    GlobalMemoryStatusEx

    test    eax, eax
    jz      gdh_fail

    mov     rax, [rsp+28h]
    mov     [rbx].GR_RESOURCE.RamTotal, rax

    mov     rax, [rsp+30h]
    mov     [rbx].GR_RESOURCE.RamAvailable, rax

    mov     ecx, 0FFFFh

    call    GetActiveProcessorCount

    test    eax, eax
    jz      gdh_fail

    mov     [rbx].GR_RESOURCE.CpuWorkers, rax

    test    rsi, rsi
    jz      gdh_success

    mov     rcx, rsi

    lea     rdx, [rsp+60h]
    lea     r8,  [rsp+68h]
    lea     r9,  [rsp+70h]

    call    GetDiskFreeSpaceExW

    test    eax, eax
    jz      gdh_fail

    mov     rax, [rsp+60h]

    mov     [rbx].GR_RESOURCE.DiskAvailable, rax

gdh_success:

    mov     eax, GR_OK
    jmp     gdh_done

gdh_fail:

    xor     eax, eax

gdh_done:

    add     rsp, 88h

    pop     rsi
    pop     rbx

    ret

gr_discover_host ENDP

; ---------------------------------------------------------------------------
; gr_read_exact — synchronous read at absolute offset
; RCX = file handle, RDX = offset, R8 = buffer, R9 = byte count (<= 4GB)
; ---------------------------------------------------------------------------

gr_read_exact PROC FRAME

    push    rbx
    .pushreg rbx

    push    rsi
    .pushreg rsi

    push    rdi
    .pushreg rdi

    push    r12
    .pushreg r12

    sub     rsp, 48h
    .allocstack 48h

    .endprolog

    mov     rbx, rcx
    mov     rsi, rdx
    mov     rdi, r8
    mov     r12, r9

    cmp     rbx, -1
    je      gre_fail

    test    rbx, rbx
    jz      gre_fail

    test    rsi, rsi
    js      gre_fail

    test    r12, r12
    jz      gre_success

    test    rdi, rdi
    jz      gre_fail

    mov     rax, 0FFFFFFFFh

    cmp     r12, rax
    ja      gre_fail

    mov     rax, rdi
    add     rax, r12
    jc        gre_fail

    mov     rax, rsi
    add     rax, r12
    jc        gre_fail

    js        gre_fail

    mov     rcx, rbx
    mov     rdx, rsi

    xor     r8d, r8d
    xor     r9d, r9d

    call    SetFilePointerEx

    test    eax, eax
    jz        gre_fail

gre_loop:

    test    r12, r12
    jz        gre_success

    mov     DWORD PTR [rsp+30h], 0

    mov     rcx, rbx
    mov     rdx, rdi
    mov     r8d, r12d

    lea     r9, [rsp+30h]

    mov     QWORD PTR [rsp+20h], 0

    call    ReadFile

    test    eax, eax
    jz        gre_fail

    mov     eax, DWORD PTR [rsp+30h]

    test    eax, eax
    jz        gre_fail

    cmp     rax, r12
    ja        gre_fail

    add     rdi, rax
    sub     r12, rax

    jmp       gre_loop

gre_success:

    mov     eax, GR_OK
    jmp       gre_done

gre_fail:

    xor     eax, eax

gre_done:

    add     rsp, 48h

    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx

    ret

gr_read_exact ENDP

END
