;==============================================================================
; fabric_physical.asm - Fabric Physical Storage
; x64 MASM module. Uses kernel32 only.
;
; Each FabricStore owns one file handle and a bounded table of resident
; 4096-byte pages. The FabricPhysical* / FabricPage* entry points operate on
; a single default store.
;
; Page lifecycle:
;   Acquire  loads the page (or reuses a resident one) and takes a pin.
;   Release  drops one pin; the page stays resident.
;   Evict    writes an unpinned page back to the file and frees its slot.
;==============================================================================

option casemap:none

EXTERN VirtualAlloc:PROC
EXTERN VirtualFree:PROC
EXTERN CreateFileW:PROC
EXTERN SetFilePointerEx:PROC
EXTERN SetEndOfFile:PROC
EXTERN GetFileSizeEx:PROC
EXTERN WriteFile:PROC
EXTERN ReadFile:PROC
EXTERN CloseHandle:PROC

includelib kernel32.lib

GENERIC_RW            EQU 0C0000000h
FILE_SHARE_RW         EQU 3
CREATE_ALWAYS         EQU 2
OPEN_EXISTING         EQU 3
FILE_ATTRIBUTE_NORMAL EQU 80h
MEM_COMMIT_RESERVE    EQU 3000h
MEM_RELEASE           EQU 8000h
PAGE_READWRITE        EQU 4

PAGE_BYTES            EQU 4096
PAGE_SHIFT            EQU 12

; Store layout
ST_HANDLE             EQU 00h
ST_SIZE               EQU 08h
ST_RESIDENT           EQU 10h
ST_SLOTS              EQU 40h
SLOT_COUNT            EQU 128
SLOT_BYTES            EQU 32
SL_PAGE               EQU 00h
SL_USED               EQU 08h
SL_PINS               EQU 10h
ST_ARENA              EQU 2000h
ST_TOTAL              EQU ST_ARENA + SLOT_COUNT * PAGE_BYTES

; Common frame: 7 pushes + 80h keeps RSP 16-byte aligned.
FRAME_BYTES           EQU 80h
ARG5                  EQU FRAME_BYTES + 7*8 + 28h

PROLOGUE MACRO
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    push r13
    .pushreg r13
    push r14
    .pushreg r14
    push r15
    .pushreg r15
    sub rsp, FRAME_BYTES
    .allocstack FRAME_BYTES
    .endprolog
ENDM

EPILOGUE MACRO
    add rsp, FRAME_BYTES
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
ENDM

.const
ALIGN 16
g_SHA256_K:
    dd 428a2f98h, 71374491h, 0b5c0fbcfh, 0e9b5dba5h
    dd 3956c25bh, 59f111f1h, 923f82a4h, 0ab1c5ed5h
    dd 0d807aa98h, 12835b01h, 243185beh, 550c7dc3h
    dd 72be5d74h, 80deb1feh, 9bdc06a7h, 0c19bf174h
    dd 0e49b69c1h, 0efbe4786h, 0fc19dc6h, 240ca1cch
    dd 2de92c6fh, 4a7484aah, 5cb0a9dch, 76f988dah
    dd 983e5152h, 0a831c66dh, 0b00327c8h, 0bf597fc7h
    dd 0c6e00bf3h, 0d5a79147h, 06ca6351h, 14292967h
    dd 27b70a85h, 2e1b2138h, 4d2c6dfch, 53380d13h
    dd 650a7354h, 766a0abbh, 81c2c92eh, 92722c85h
    dd 0a2bfe8a1h, 0a81a664bh, 0c24b8b70h, 0c76c51a3h
    dd 0d192e819h, 0d6990624h, 0f40e3585h, 106aa070h
    dd 19a4c116h, 1e376c08h, 2748774ch, 34b0bcb5h
    dd 391c0cb3h, 4ed8aa4ah, 5b9cca4fh, 682e6ff3h
    dd 748f82eeh, 78a5636fh, 84c87814h, 8cc70208h
    dd 90befffah, 0a4506cebh, 0bef9a3f7h, 0c67178f2h
g_SHA256_H:
    dd 6a09e667h, 0bb67ae85h, 3c6ef372h, 0a54ff53ah
    dd 510e527fh, 9b05688ch, 1f83d9abh, 5be0cd19h

.data
ALIGN 8
g_default_store       dq 0
g_initialized         dq 0

.code

;------------------------------------------------------------------------------
; FabricStoreOpenCommon(path, size, create_flag) -> store or 0
;------------------------------------------------------------------------------
FabricStoreOpenCommon PROC PRIVATE FRAME
    PROLOGUE
    mov rbx, rcx                      ; path
    mov rsi, rdx                      ; requested size
    mov edi, r8d                      ; create flag

    test rbx, rbx
    jz soc_fail
    test edi, edi
    jz soc_open
    test rsi, rsi
    jz soc_fail
    js soc_fail

soc_open:
    mov rcx, rbx
    mov edx, GENERIC_RW
    mov r8d, FILE_SHARE_RW
    xor r9d, r9d
    mov eax, OPEN_EXISTING
    test edi, edi
    jz soc_disp
    mov eax, CREATE_ALWAYS
soc_disp:
    mov qword ptr [rsp+20h], rax
    mov qword ptr [rsp+28h], FILE_ATTRIBUTE_NORMAL
    mov qword ptr [rsp+30h], 0
    call CreateFileW
    cmp rax, -1
    je soc_fail
    mov r12, rax                      ; file handle

    test edi, edi
    jz soc_query
    mov rcx, r12
    mov rdx, rsi
    xor r8d, r8d
    xor r9d, r9d                      ; FILE_BEGIN
    call SetFilePointerEx
    test eax, eax
    jz soc_close
    mov rcx, r12
    call SetEndOfFile
    test eax, eax
    jz soc_close

soc_query:
    mov rcx, r12
    lea rdx, [rsp+40h]
    call GetFileSizeEx
    test eax, eax
    jz soc_close

    xor ecx, ecx
    mov edx, ST_TOTAL
    mov r8d, MEM_COMMIT_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz soc_close

    mov [rax+ST_HANDLE], r12
    mov rcx, [rsp+40h]
    mov [rax+ST_SIZE], rcx
    jmp soc_done

soc_close:
    mov rcx, r12
    call CloseHandle
soc_fail:
    xor eax, eax
soc_done:
    EPILOGUE
FabricStoreOpenCommon ENDP

FabricStoreCreate PROC
    mov r8d, 1
    jmp FabricStoreOpenCommon
FabricStoreCreate ENDP

FabricStoreOpen PROC
    xor edx, edx
    xor r8d, r8d
    jmp FabricStoreOpenCommon
FabricStoreOpen ENDP

FabricStoreQuerySize PROC
    xor eax, eax
    test rcx, rcx
    jz sqs_done
    mov rax, [rcx+ST_SIZE]
sqs_done:
    ret
FabricStoreQuerySize ENDP

FabricStoreQueryResidency PROC
    xor eax, eax
    test rcx, rcx
    jz sqr_done
    mov rax, [rcx+ST_RESIDENT]
sqr_done:
    ret
FabricStoreQueryResidency ENDP

;------------------------------------------------------------------------------
; FabricStoreClose(store) -> 1/0. Resident pages are discarded; callers evict
; pages they want persisted.
;------------------------------------------------------------------------------
FabricStoreClose PROC FRAME
    PROLOGUE
    mov rbx, rcx
    test rbx, rbx
    jz sc_fail
    mov rcx, [rbx+ST_HANDLE]
    call CloseHandle
    mov esi, eax
    mov rcx, rbx
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree
    xor eax, eax
    test esi, esi
    setnz al
    jmp sc_done
sc_fail:
    xor eax, eax
sc_done:
    EPILOGUE
FabricStoreClose ENDP

;------------------------------------------------------------------------------
; FabricStoreIo(store, offset, buffer, length, bytes_out, write_flag)
;------------------------------------------------------------------------------
FabricStoreIo PROC PRIVATE FRAME
    PROLOGUE
    mov rbx, rcx
    mov rsi, rdx
    mov rdi, r8
    mov r12, r9
    mov r13, [rsp+ARG5]
    mov r14, [rsp+ARG5+8]

    test r13, r13
    jz sio_fail
    mov qword ptr [r13], 0
    test rbx, rbx
    jz sio_fail
    test r12, r12
    jz sio_ok
    test rdi, rdi
    jz sio_fail
    mov rax, r12
    shr rax, 32
    jnz sio_fail
    mov rax, rsi
    add rax, r12
    jc sio_fail
    cmp rax, [rbx+ST_SIZE]
    ja sio_fail

    ; OVERLAPPED at [rsp+40h]
    xor eax, eax
    mov [rsp+40h], rax
    mov [rsp+48h], rax
    mov [rsp+50h], rsi
    mov [rsp+58h], rax
    mov [rsp+60h], rax
    lea rax, [rsp+40h]
    mov [rsp+20h], rax

    mov rcx, [rbx+ST_HANDLE]
    mov rdx, rdi
    mov r8d, r12d
    lea r9, [rsp+60h]
    test r14, r14
    jnz sio_write
    call ReadFile
    jmp sio_check
sio_write:
    call WriteFile
sio_check:
    test eax, eax
    jz sio_fail
    mov eax, dword ptr [rsp+60h]
    mov [r13], rax
    cmp rax, r12
    jne sio_fail
sio_ok:
    mov eax, 1
    jmp sio_done
sio_fail:
    xor eax, eax
sio_done:
    EPILOGUE
FabricStoreIo ENDP

STORE_IO_ENTRY MACRO name, flag
name PROC FRAME
    sub rsp, 38h
    .allocstack 38h
    .endprolog
    mov rax, [rsp+60h]
    mov [rsp+20h], rax
    mov qword ptr [rsp+28h], flag
    call FabricStoreIo
    add rsp, 38h
    ret
name ENDP
ENDM

STORE_IO_ENTRY FabricStoreReadAt, 0
STORE_IO_ENTRY FabricStoreWriteAt, 1

;------------------------------------------------------------------------------
; FabricStoreFindSlot(store, page_id) -> slot index or -1 (leaf)
;------------------------------------------------------------------------------
FabricStoreFindSlot PROC PRIVATE
    xor eax, eax
    lea r8, [rcx+ST_SLOTS]
sfs_loop:
    cmp qword ptr [r8+SL_USED], 0
    je sfs_next
    cmp [r8+SL_PAGE], rdx
    je sfs_done
sfs_next:
    add r8, SLOT_BYTES
    inc eax
    cmp eax, SLOT_COUNT
    jb sfs_loop
    mov rax, -1
sfs_done:
    ret
FabricStoreFindSlot ENDP

;------------------------------------------------------------------------------
; FabricStorePageAcquire(store, page_id) -> page address or 0
;------------------------------------------------------------------------------
FabricStorePageAcquire PROC FRAME
    PROLOGUE
    mov rbx, rcx
    mov rsi, rdx
    test rbx, rbx
    jz spa_fail

    mov rax, rsi
    shr rax, 64-PAGE_SHIFT
    jnz spa_fail
    mov r12, rsi
    shl r12, PAGE_SHIFT               ; file offset
    mov rax, r12
    add rax, PAGE_BYTES
    jc spa_fail
    cmp rax, [rbx+ST_SIZE]
    ja spa_fail

    call FabricStoreFindSlot
    cmp rax, -1
    je spa_load
    mov rdi, rax
    shl rdi, 5
    lea rdi, [rbx+rdi+ST_SLOTS]
    inc qword ptr [rdi+SL_PINS]
    shl rax, PAGE_SHIFT
    lea rax, [rbx+rax+ST_ARENA]
    jmp spa_done

spa_load:
    xor r13d, r13d
    lea rdi, [rbx+ST_SLOTS]
spa_scan:
    cmp qword ptr [rdi+SL_USED], 0
    je spa_found
    add rdi, SLOT_BYTES
    inc r13d
    cmp r13d, SLOT_COUNT
    jb spa_scan
    jmp spa_fail

spa_found:
    mov r14, r13
    shl r14, PAGE_SHIFT
    lea r14, [rbx+r14+ST_ARENA]
    mov rcx, rbx
    mov rdx, r12
    mov r8, r14
    mov r9d, PAGE_BYTES
    lea rax, [rsp+40h]
    mov [rsp+20h], rax
    mov qword ptr [rsp+28h], 0
    call FabricStoreIo
    test eax, eax
    jz spa_fail

    mov [rdi+SL_PAGE], rsi
    mov qword ptr [rdi+SL_USED], 1
    mov qword ptr [rdi+SL_PINS], 1
    add qword ptr [rbx+ST_RESIDENT], PAGE_BYTES
    mov rax, r14
    jmp spa_done

spa_fail:
    xor eax, eax
spa_done:
    EPILOGUE
FabricStorePageAcquire ENDP

;------------------------------------------------------------------------------
; FabricStorePageRelease(store, page_id) -> 1/0
;------------------------------------------------------------------------------
FabricStorePageRelease PROC
    test rcx, rcx
    jz spr_fail
    call FabricStoreFindSlot
    cmp rax, -1
    je spr_fail
    shl rax, 5
    lea rax, [rcx+rax+ST_SLOTS]
    cmp qword ptr [rax+SL_PINS], 0
    je spr_fail
    dec qword ptr [rax+SL_PINS]
    mov eax, 1
    ret
spr_fail:
    xor eax, eax
    ret
FabricStorePageRelease ENDP

;------------------------------------------------------------------------------
; FabricStorePageEvict(store, page_id) -> 1/0
;------------------------------------------------------------------------------
FabricStorePageEvict PROC FRAME
    PROLOGUE
    mov rbx, rcx
    mov rsi, rdx
    test rbx, rbx
    jz spe_fail
    call FabricStoreFindSlot
    cmp rax, -1
    je spe_fail
    mov rdi, rax
    shl rdi, 5
    lea rdi, [rbx+rdi+ST_SLOTS]
    cmp qword ptr [rdi+SL_PINS], 0
    jne spe_fail

    mov r8, rax
    shl r8, PAGE_SHIFT
    lea r8, [rbx+r8+ST_ARENA]
    mov rcx, rbx
    mov rdx, rsi
    shl rdx, PAGE_SHIFT
    mov r9d, PAGE_BYTES
    lea rax, [rsp+40h]
    mov [rsp+20h], rax
    mov qword ptr [rsp+28h], 1
    call FabricStoreIo
    test eax, eax
    jz spe_fail

    mov qword ptr [rdi+SL_USED], 0
    sub qword ptr [rbx+ST_RESIDENT], PAGE_BYTES
    mov eax, 1
    jmp spe_done
spe_fail:
    xor eax, eax
spe_done:
    EPILOGUE
FabricStorePageEvict ENDP

;------------------------------------------------------------------------------
; Default-store wrappers
;------------------------------------------------------------------------------
FabricPhysicalInit PROC
    mov qword ptr [g_initialized], 1
    mov eax, 1
    ret
FabricPhysicalInit ENDP

FabricDefaultReplace PROC PRIVATE FRAME
    PROLOGUE
    mov rbx, rcx
    mov rsi, rdx
    mov edi, r8d
    cmp qword ptr [g_initialized], 0
    je fdr_fail
    mov rcx, [g_default_store]
    test rcx, rcx
    jz fdr_open
    mov qword ptr [g_default_store], 0
    call FabricStoreClose
fdr_open:
    mov rcx, rbx
    mov rdx, rsi
    mov r8d, edi
    call FabricStoreOpenCommon
    test rax, rax
    jz fdr_fail
    mov [g_default_store], rax
    mov eax, 1
    jmp fdr_done
fdr_fail:
    xor eax, eax
fdr_done:
    EPILOGUE
FabricDefaultReplace ENDP

FabricPhysicalCreate PROC
    mov r8d, 1
    jmp FabricDefaultReplace
FabricPhysicalCreate ENDP

FabricPhysicalOpen PROC
    xor edx, edx
    xor r8d, r8d
    jmp FabricDefaultReplace
FabricPhysicalOpen ENDP

FabricPhysicalClose PROC
    mov rcx, [g_default_store]
    mov qword ptr [g_default_store], 0
    jmp FabricStoreClose
FabricPhysicalClose ENDP

DEFAULT_IO_ENTRY MACRO name, flag
name PROC FRAME
    sub rsp, 38h
    .allocstack 38h
    .endprolog
    mov [rsp+20h], r9
    mov qword ptr [rsp+28h], flag
    mov r9, r8
    mov r8, rdx
    mov rdx, rcx
    mov rcx, [g_default_store]
    call FabricStoreIo
    add rsp, 38h
    ret
name ENDP
ENDM

DEFAULT_IO_ENTRY FabricPhysicalReadAt, 0
DEFAULT_IO_ENTRY FabricPhysicalWriteAt, 1

FabricPageAcquire PROC
    mov rdx, rcx
    mov rcx, [g_default_store]
    jmp FabricStorePageAcquire
FabricPageAcquire ENDP

FabricPageRelease PROC
    mov rdx, rcx
    mov rcx, [g_default_store]
    jmp FabricStorePageRelease
FabricPageRelease ENDP

FabricPageEvict PROC
    mov rdx, rcx
    mov rcx, [g_default_store]
    jmp FabricStorePageEvict
FabricPageEvict ENDP

FabricQueryResidency PROC
    mov rcx, [g_default_store]
    jmp FabricStoreQueryResidency
FabricQueryResidency ENDP

FabricQueryPhysicalSize PROC
    mov rcx, [g_default_store]
    jmp FabricStoreQuerySize
FabricQueryPhysicalSize ENDP

;------------------------------------------------------------------------------
; FabricMemoryCopy(dst, src, count) -> dst
;------------------------------------------------------------------------------
FabricMemoryCopy PROC
    mov rax, rcx
    test r8, r8
    jz mc_done
    mov r9, rsi
    mov r10, rdi
    mov rdi, rcx
    mov rsi, rdx
    mov rcx, r8
    cld
    rep movsb
    mov rsi, r9
    mov rdi, r10
mc_done:
    ret
FabricMemoryCopy ENDP

;------------------------------------------------------------------------------
; FabricShaBlock(H, block)
;------------------------------------------------------------------------------
FabricShaBlock PROC PRIVATE FRAME
    push rbx
    .pushreg rbx
    push rbp
    .pushreg rbp
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    push r13
    .pushreg r13
    push r14
    .pushreg r14
    push r15
    .pushreg r15
    sub rsp, 118h
    .allocstack 118h
    .endprolog

    mov [rsp+100h], rcx
    mov rbp, rsp                      ; W[64]

    xor r8d, r8d
sb_load:
    mov eax, [rdx+r8*4]
    bswap eax
    mov [rbp+r8*4], eax
    inc r8d
    cmp r8d, 16
    jb sb_load

sb_extend:
    mov eax, [rbp+r8*4-60]            ; W[i-15]
    mov ecx, eax
    ror ecx, 7
    mov edx, eax
    ror edx, 18
    xor ecx, edx
    shr eax, 3
    xor ecx, eax
    mov eax, [rbp+r8*4-8]             ; W[i-2]
    mov edx, eax
    ror edx, 17
    mov r9d, eax
    ror r9d, 19
    xor edx, r9d
    shr eax, 10
    xor edx, eax
    add ecx, edx
    add ecx, [rbp+r8*4-64]            ; W[i-16]
    add ecx, [rbp+r8*4-28]            ; W[i-7]
    mov [rbp+r8*4], ecx
    inc r8d
    cmp r8d, 64
    jb sb_extend

    mov r8, [rsp+100h]
    mov eax, [r8+00h]
    mov ebx, [r8+04h]
    mov ecx, [r8+08h]
    mov edx, [r8+0Ch]
    mov esi, [r8+10h]
    mov edi, [r8+14h]
    mov r12d, [r8+18h]
    mov r13d, [r8+1Ch]
    xor r14d, r14d
    lea r15, g_SHA256_K

sb_round:
    ; T1 = h + S1(e) + Ch(e,f,g) + K[i] + W[i]
    mov r8d, esi
    ror r8d, 6
    mov r9d, esi
    ror r9d, 11
    xor r8d, r9d
    mov r9d, esi
    ror r9d, 25
    xor r8d, r9d
    add r8d, r13d
    mov r9d, esi
    and r9d, edi
    mov r10d, esi
    not r10d
    and r10d, r12d
    xor r9d, r10d
    add r8d, r9d
    add r8d, [r15+r14*4]
    add r8d, [rbp+r14*4]

    ; T2 = S0(a) + Maj(a,b,c)
    mov r9d, eax
    ror r9d, 2
    mov r10d, eax
    ror r10d, 13
    xor r9d, r10d
    mov r10d, eax
    ror r10d, 22
    xor r9d, r10d
    mov r10d, eax
    and r10d, ebx
    mov r11d, eax
    xor r11d, ebx
    and r11d, ecx
    xor r10d, r11d
    add r9d, r10d

    mov r13d, r12d
    mov r12d, edi
    mov edi, esi
    lea esi, [rdx+r8]
    mov edx, ecx
    mov ecx, ebx
    mov ebx, eax
    lea eax, [r8+r9]

    inc r14d
    cmp r14d, 64
    jb sb_round

    mov r8, [rsp+100h]
    add [r8+00h], eax
    add [r8+04h], ebx
    add [r8+08h], ecx
    add [r8+0Ch], edx
    add [r8+10h], esi
    add [r8+14h], edi
    add [r8+18h], r12d
    add [r8+1Ch], r13d

    add rsp, 118h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    ret
FabricShaBlock ENDP

;------------------------------------------------------------------------------
; FabricSHA256(input, length, output) -> 1/0
;------------------------------------------------------------------------------
FabricSHA256 PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    sub rsp, 88h
    .allocstack 88h
    .endprolog

    mov rbx, rcx                      ; input cursor
    mov rsi, rdx                      ; remaining
    mov rdi, r8                       ; output
    mov r12, rdx                      ; total length
    test rdi, rdi
    jz sha_fail
    test rsi, rsi
    jz sha_init
    test rbx, rbx
    jz sha_fail

sha_init:
    lea rcx, [rsp+20h]
    lea rdx, g_SHA256_H
    mov r8d, 32
    call FabricMemoryCopy

sha_blocks:
    cmp rsi, 64
    jb sha_tail
    lea rcx, [rsp+20h]
    mov rdx, rbx
    call FabricShaBlock
    add rbx, 64
    sub rsi, 64
    jmp sha_blocks

sha_tail:
    xor eax, eax
    mov ecx, 8
    lea rdx, [rsp+40h]
sha_zero1:
    mov [rdx], rax
    add rdx, 8
    dec ecx
    jnz sha_zero1

    lea rcx, [rsp+40h]
    mov rdx, rbx
    mov r8, rsi
    call FabricMemoryCopy
    mov byte ptr [rsp+rsi+40h], 80h

    cmp rsi, 56
    jb sha_length
    lea rcx, [rsp+20h]
    lea rdx, [rsp+40h]
    call FabricShaBlock
    xor eax, eax
    mov ecx, 8
    lea rdx, [rsp+40h]
sha_zero2:
    mov [rdx], rax
    add rdx, 8
    dec ecx
    jnz sha_zero2

sha_length:
    mov rax, r12
    shl rax, 3
    bswap rax
    mov [rsp+78h], rax
    lea rcx, [rsp+20h]
    lea rdx, [rsp+40h]
    call FabricShaBlock

    xor ecx, ecx
sha_out:
    mov eax, [rsp+rcx*4+20h]
    bswap eax
    mov [rdi+rcx*4], eax
    inc ecx
    cmp ecx, 8
    jb sha_out
    mov eax, 1
    jmp sha_done

sha_fail:
    xor eax, eax
sha_done:
    add rsp, 88h
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
FabricSHA256 ENDP

END
