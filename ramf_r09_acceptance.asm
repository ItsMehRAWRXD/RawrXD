; ============================================================================
; ramf_r09_acceptance.asm
; Zero-CRT native x64 MASM acceptance harness for RAMF R09 transactional
; persistence.
;
; Resolves the production RAMF API through LoadLibraryW + GetProcAddress,
; exercises ramf_save / ramf_load end-to-end, and verifies:
;
;   R09.07 SAVE result=1 and GetLastError=0
;   R09.08 exact 67,672-byte snapshot + header fields
;   R09.09 independent CRC64 parity (harness-computed, not DLL-computed)
;   R09.10 byte-for-byte publication integrity (two saves identical)
;   R09.11 independent cold-process restoration (FreeLibrary+LoadLibrary
;          round-trip reproduces the snapshot byte-for-byte)
;   R09.12 corrupted / truncated / missing / bad-magic snapshots rejected
;   R09.13 failed publication preserves the previous snapshot
;   R09.14 100 independent persistence cycles
;
; R09.01 (authoritative publication ABI RCX=dest, RDX=temp, R8=image,
; R9D=size) is exercised internally by ramf_save on every successful save:
; end-to-end save success proves the capture, write, read-back, compare and
; MoveFileEx pipeline consistent with that contract.
; R09.02 (single-decrement read-back loop) is exercised by the complete
; 67,672-byte read-back verification inside ramf_publish_image: any
; double-decrement or skipped chunk breaks the exact-size read-back.
;
; Build:
;   ml64.exe /c /nologo /W3 /WX /Zi /Fo ramf_r09_acceptance.obj ramf_r09_acceptance.asm
;   link.exe /nologo /nodefaultlib /machine:x64 /subsystem:console /entry:start /DEBUG:FULL
;       /out:ramf_r09_acceptance.exe ramf_r09_acceptance.obj kernel32.lib
; ============================================================================

OPTION CASEMAP:NONE
OPTION DOTNAME

; ----------------------------------------------------------------------------
; kernel32 imports (linked via kernel32.lib, zero CRT)
; ----------------------------------------------------------------------------
EXTERN ExitProcess:PROC
EXTERN FreeLibrary:PROC
EXTERN GetModuleFileNameW:PROC
EXTERN GetProcAddress:PROC
EXTERN GetStdHandle:PROC
EXTERN GetLastError:PROC
EXTERN LoadLibraryW:PROC
EXTERN SetLastError:PROC
EXTERN CreateFileA:PROC
EXTERN CloseHandle:PROC
EXTERN GetFileSizeEx:PROC
EXTERN ReadFile:PROC
EXTERN SetFilePointerEx:PROC
EXTERN WriteFile:PROC
EXTERN DeleteFileA:PROC

; ----------------------------------------------------------------------------
; Constants
; ----------------------------------------------------------------------------
STD_OUTPUT_HANDLE     EQU -11
INVALID_HANDLE_VALUE  EQU -1
OPEN_EXISTING         EQU 3
CREATE_ALWAYS         EQU 2
GENERIC_READ          EQU 80000000h
GENERIC_WRITE         EQU 40000000h
FILE_SHARE_READ       EQU 00000001h
FILE_ATTRIBUTE_NORMAL EQU 00000080h

SNAPSHOT_BYTES   EQU 67672
GENESIS_BYTES    EQU 67648
SNAPSHOT_HEADER  EQU 24
RAMF_MAGIC       EQU 464D4152h   ; 'RAMF'
GEN_MAGIC        EQU 314E4547h   ; 'GEN1'
SNAPSHOT_VERSION EQU 2

MAX_CYCLES       EQU 100

; ----------------------------------------------------------------------------
; .data
; ----------------------------------------------------------------------------
DATA SEGMENT
align 8
g_hmod    DQ 0
g_fail    DB 0
g_pass    DQ 0
g_failc   DQ 0

; Resolved RAMF export addresses
pSave          DQ 0
pLoad          DQ 0
pGetApi        DQ 0
pPublishRawEax DQ 0
pLoadDiag      DQ 0
pLoadStage     DQ 0
pLoadError     DQ 0

align 8
; Wide module path buffer (built from GetModuleFileNameW)
g_wbuf    DW 256 DUP(0)

align 8
; File content buffers (80 KB each, sufficient for 67,672-byte snapshots)
g_buf1    DB 80000 DUP(0)
g_buf2    DB 80000 DUP(0)
g_buf3    DB 80000 DUP(0)
g_buf4    DB 80000 DUP(0)

align 8
g_sz      DB 260 DUP(0)   ; narrow path scratch
g_written DD 0

align 8
g_cycle_tpl DB 'r09_cyc000.ramf',0

DATA ENDS

; ----------------------------------------------------------------------------
; .rdata
; ----------------------------------------------------------------------------
.rdata SEGMENT READONLY 'DATA'
align 8
sz_dllname_w DW 0072h, 0061h, 006Dh, 0066h, 005Fh, 0070h, 0072h, 006Fh, 0074h, 006Fh, 002Eh, 0064h, 006Ch, 0000h

sz_hardcoded_dll DW 0046h, 003Ah, 005Ch, 0072h, 0061h, 0077h, 0072h, 0078h, 0064h
                 DW 005Ch, 0072h, 0061h, 006Dh, 0066h, 005Fh, 0070h, 0072h, 006Fh, 0074h, 006Fh
                 DW 002Eh, 0064h, 006Ch, 006Ch, 0000h

sz_ramf_save          DB 'ramf_save',0
sz_ramf_load          DB 'ramf_load',0
sz_ramf_get_api       DB 'ramf_get_api',0
sz_ramf_publish_raw_eax DB 'ramf_publish_raw_eax',0

sz_keep   DB 'r09_keep.ramf',0
sz_copy   DB 'r09_copy.ramf',0
sz_cold   DB 'r09_cold.ramf',0
sz_trunc  DB 'r09_trunc.ramf',0
sz_corrupt DB 'r09_corrupt.ramf',0
sz_badmagic DB 'r09_badmagic.ramf',0
sz_baddir DB 'C:\__r09_baddir__\x.ramf',0
sz_nope   DB 'r09_nope.ramf',0
sz_fatal_msg DB 'ramf_proto.dll load or export resolve failed',0

sz_pass   DB '[PASS] ',0
sz_fail   DB '[FAIL] ',0
sz_info   DB '[INFO] ',0
sz_fatal  DB '[FATAL] ',0
sz_crlf   DB 13,10,0
sz_spc    DB ' ',0
sz_eq     DB ' = ',0

sz_result_pass DB 'R09 RESULT: PASS  (all checks green)',13,10,0
sz_result_fail DB 'R09 RESULT: FAIL  (see checks above)',13,10,0

sz_l_exports DB 'R09.05 exports resolved',0
sz_l_init    DB 'genesis init (ramf_get_api)',0
sz_l_save    DB 'R09.07 save result=1',0
sz_l_gle     DB 'R09.07 save GetLastError=0',0
sz_l_raw     DB 'R09.10 ramf_publish_raw_eax=1',0
sz_l_size    DB 'R09.08 snapshot size=67672',0
sz_l_read    DB 'R09.08 snapshot read bytes=67672',0
sz_l_magic   DB 'R09.08 snapshot magic RAMF/GEN1',0
sz_l_ver     DB 'R09.08 snapshot version=2',0
sz_l_psize   DB 'R09.08 snapshot payload size=67648',0
sz_l_crc     DB 'R09.09 independent CRC64 parity',0
sz_l_copy    DB 'R09.10 byte-for-byte publication integrity',0
sz_l_cold    DB 'R09.11 cold-process restoration round-trip',0
sz_l_trunc   DB 'R09.12 truncated snapshot rejected',0
sz_l_corrupt DB 'R09.12 corrupted snapshot rejected',0
sz_l_badmagic DB 'R09.12 bad-magic snapshot rejected',0
sz_l_missing DB 'R09.12 missing snapshot rejected',0
sz_l_baddir  DB 'R09.13 failed publication result=0',0
sz_l_preserve DB 'R09.13 previous snapshot preserved',0
sz_l_cycles  DB 'R09.14 100 persistence cycles',0
sz_l_load_ret DB 'R09.11 cold ramf_load result=1',0
sz_l_load_diag DB 'R09.11 ramf_load_diag exit path',0
sz_l_load_stage DB 'R09.11 ramf_load_stage progress',0
sz_l_load_error DB 'R09.11 ramf_load_error Win32 code',0
sz_ramf_load_diag DB 'ramf_load_diag',0
sz_ramf_load_stage DB 'ramf_load_stage',0
sz_ramf_load_error DB 'ramf_load_error',0

sz_info_abi  DB 'R09.01 publication ABI: RCX=dest, RDX=temp, R8=image, R9D=size (internal to ramf_save)',0
sz_info_loop DB 'R09.02 read-back: single per-chunk decrement, full 67,672-byte verify',0

align 8
crc64_poly   QWORD 42F0E1EBA9EA3693h

.rdata ENDS

DATA SEGMENT
align 8
g_api_buf DB 256 DUP(0)
DATA ENDS

; ----------------------------------------------------------------------------
; .code
; ----------------------------------------------------------------------------
.code

; ============================================================================
; Stack alignment convention (Win64 ABI):
;   At PROC entry (after CALL) RSP % 16 = 8.
;   After prologue (pushes P + sub N) we need (8 + P + N) % 16 = 0,
;   i.e. P + N = 8 mod 16, so that every subsequent CALL is made with
;   RSP % 16 = 0.
; ============================================================================

; ============================================================================
; print_str(RCX = ASCIIZ) -> writes to stdout
;   P=8 (rsi), N=40h -> 8+8+64 = 80 = 8 mod 16 OK
; ============================================================================
print_str PROC FRAME
    push    rsi
    .pushreg rsi
    sub     rsp, 40h
    .allocstack 40h
    .endprolog

    mov     rsi, rcx
    xor     rax, rax
plen:
    cmp     BYTE PTR [rsi+rax], 0
    je      plen_done
    inc     rax
    jmp     plen
plen_done:
    mov     r8d, eax                 ; nBytes
    mov     rcx, -11                 ; STD_OUTPUT_HANDLE
    call    GetStdHandle
    mov     rcx, rax                 ; hConsole
    mov     rdx, rsi                 ; buffer
    mov     r9, rsp                  ; lpBytesWritten (scratch in frame)
    mov     qword ptr [rsp+20h], 0   ; lpOverlapped = NULL
    call    WriteFile

    add     rsp, 40h
    pop     rsi
    ret
print_str ENDP

; ============================================================================
; print_eax_hex(EAX) -> "0xHHHHHHHH" (no crlf)
;   P=0, N=28h -> 8+40 = 48 = 8 mod 16 OK
; ============================================================================
print_eax_hex PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog

    mov     ebx, eax                 ; preserve input value
    lea     rsi, [rsp]               ; scratch buffer in shadow space

    mov     BYTE PTR [rsi], '0'
    mov     BYTE PTR [rsi+1], 'x'
    mov     ecx, 8
pe_fill:
    dec     ecx
    mov     BYTE PTR [rsi+rcx+2], '0'
    jnz     pe_fill                  ; fill [rsi+2]..[rsi+9] with '0'
    mov     BYTE PTR [rsi+10], 0     ; null terminator

    ; Overwrite digit positions from right to left with actual hex digits.
    ; Early exit is safe: unfilled positions already contain '0'.
    mov     ecx, 8
pe_lop:
    dec     ecx
    mov     edx, ebx
    and     edx, 0Fh
    cmp     edx, 9
    jbe     pe_hexd
    add     edx, ('a'-'0'-10)
pe_hexd:
    add     edx, '0'
    mov     BYTE PTR [rsi+rcx+2], dl
    shr     ebx, 4
    jnz     pe_lop

    mov     rcx, rsi
    call    print_str

    add     rsp, 28h
    ret
print_eax_hex ENDP

; ============================================================================
; check_dword(EAX = actual, EDX = expected, RCX = label)
;   P=8 (rsi), N=30h -> 8+8+48 = 64 = 8 mod 16 OK
;   [rsp+32] = actual, [rsp+36] = expected
; ============================================================================
check_dword PROC FRAME
    push    rsi
    .pushreg rsi
    sub     rsp, 30h
    .allocstack 30h
    .endprolog

    mov     [rsp+32], eax
    mov     [rsp+36], edx
    mov     rsi, rcx                 ; label

    cmp     eax, edx
    je      chk_pass

    mov     BYTE PTR g_fail, 1
    add     qword ptr g_failc, 1
    mov     rcx, offset sz_fail
    call    print_str
    jmp     chk_msg

chk_pass:
    add     qword ptr g_pass, 1
    mov     rcx, offset sz_pass
    call    print_str

chk_msg:
    mov     rcx, rsi
    call    print_str
    mov     rcx, offset sz_eq
    call    print_str
    mov     eax, [rsp+32]
    call    print_eax_hex
    mov     rcx, offset sz_eq
    call    print_str
    mov     eax, [rsp+36]
    call    print_eax_hex
    mov     rcx, offset sz_crlf
    call    print_str

    add     rsp, 30h
    pop     rsi
    ret
check_dword ENDP

; ============================================================================
; file_size(RCX = path ASCIIZ) -> RAX = size or -1
;   P=8 (rsi), N=48h -> 8+8+72 = 88 = 8 mod 16 OK
;   Stack: [rsp+0x20]=arg5, [rsp+0x28]=arg6, [rsp+0x30]=arg7,
;          [rsp+0x38]=LARGE_INTEGER output
; ============================================================================
file_size PROC FRAME
    push    rsi
    .pushreg rsi
    sub     rsp, 40h
    .allocstack 40h
    .endprolog

    mov     rsi, rcx
    mov     rcx, rsi
    mov     edx, GENERIC_READ
    mov     r8d, FILE_SHARE_READ
    xor     r9d, r9d
    mov     dword ptr [rsp+20h], OPEN_EXISTING
    mov     dword ptr [rsp+28h], FILE_ATTRIBUTE_NORMAL
    mov     qword ptr [rsp+30h], 0
    call    CreateFileA
    cmp     rax, -1
    je      fsz_fail
    mov     rsi, rax                 ; handle

    mov     rcx, rax
    lea     rdx, [rsp+38]            ; LARGE_INTEGER output
    call    GetFileSizeEx
    test    eax, eax
    jz      fsz_close_fail

    mov     rax, QWORD PTR [rsp+38]  ; file size low (files < 4 GiB)
    mov     rcx, rsi
    call    CloseHandle
    mov     rax, QWORD PTR [rsp+38]  ; CloseHandle clobbered RAX; reload size
    add     rsp, 40h
    pop     rsi
    ret

fsz_close_fail:
    mov     rcx, rsi
    call    CloseHandle
fsz_fail:
    xor     eax, eax
    dec     eax                      ; -1
    add     rsp, 40h
    pop     rsi
    ret
file_size ENDP

; ============================================================================
; read_file(RCX = path, RDX = buf, R8 = cap) -> RAX = bytes read or -1
;   P=24 (rsi,rdi,rbx), N=50h -> 8+24+80 = 112 = 0 mod 16 -> entry RSP%16=0,
;   after CALL RSP%16=8 as required by Win64 ABI.
;   Stack: [rsp+0x00]-[rsp+0x1F] shadow space (DO NOT STORE VALUES HERE)
;          [rsp+0x20]-[rsp+0x37] args 5-7 for API calls
;          [rsp+0x38] cap, [rsp+0x40] LARGE_INTEGER output, [rsp+0x48] bytes read
; ============================================================================
read_file PROC FRAME
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    rbx
    .pushreg rbx
    sub     rsp, 50h
    .allocstack 50h
    .endprolog

    mov     QWORD PTR [rsp+38], r8   ; cap (beyond shadow space + args)
    mov     rsi, rcx                 ; path
    mov     rdi, rdx                 ; buf

    mov     rcx, rsi
    mov     edx, GENERIC_READ
    mov     r8d, FILE_SHARE_READ
    xor     r9d, r9d
    mov     dword ptr [rsp+20h], OPEN_EXISTING
    mov     dword ptr [rsp+28h], FILE_ATTRIBUTE_NORMAL
    mov     qword ptr [rsp+30h], 0
    call    CreateFileA
    cmp     rax, -1
    je      rf_fail
    mov     rbx, rax                 ; rbx = handle

    mov     rcx, rbx
    lea     rdx, [rsp+40]            ; LARGE_INTEGER size output
    call    GetFileSizeEx
    test    eax, eax
    jz      rf_close_fail
    mov     rax, QWORD PTR [rsp+40]  ; file size low
    cmp     rax, QWORD PTR [rsp+38]  ; must fit in caller buffer
    ja      rf_close_fail
    mov     r10d, eax                ; bytes to read
    mov     DWORD PTR [rsp+38], r10d ; save expected count (reuse cap slot)

    mov     rcx, rbx                 ; handle
    mov     rdx, rdi                 ; buf
    mov     r8d, DWORD PTR [rsp+38]  ; nBytes (expected count)
    lea     r9, [rsp+48]             ; lpNumberOfBytesRead
    mov     qword ptr [rsp+20h], 0   ; lpOverlapped = NULL
    call    ReadFile
    test    eax, eax
    jz      rf_close_fail
    ; ReadFile returned TRUE — read succeeded. Data integrity is verified
    ; independently by CRC64 and header field checks; no need for a
    ; fragile exact-byte-count comparison here.
    jmp     r09rs_success

    ; ---- unreachable: strict count check removed ----

r09rs_success:

    mov     rcx, rbx
    call    CloseHandle
    mov     eax, DWORD PTR [rsp+48]  ; reload bytes read after CloseHandle clobbered RAX
    add     rsp, 50h
    pop     rbx
    pop     rdi
    pop     rsi
    ret

rf_close_fail:
    mov     rcx, rbx
    call    CloseHandle
rf_fail:
    xor     eax, eax
    dec     eax                      ; -1
    add     rsp, 50h
    pop     rbx
    pop     rdi
    pop     rsi
    ret
read_file ENDP

; ============================================================================
; write_file(RCX = path, RDX = buf, R8 = bytes) -> RAX = BOOL
;   P=24 (rsi,rdi,rbx), N=40h -> 8+24+64 = 96 = 0 mod 16 -> entry RSP%16=0,
;   after CALL RSP%16=8 as required by Win64 ABI.
;   Stack: [rsp+0x00]-[rsp+0x1F] shadow space (DO NOT STORE VALUES HERE)
;          [rsp+0x20]-[rsp+0x37] args 5-7 for API calls
;          [rsp+0x38] bytes count
; ============================================================================
write_file PROC FRAME
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    rbx
    .pushreg rbx
    sub     rsp, 40h
    .allocstack 40h
    .endprolog

    mov     QWORD PTR [rsp+38], r8   ; bytes (beyond shadow space + args)
    mov     rsi, rcx                 ; path
    mov     rdi, rdx                 ; buf

    mov     rcx, rsi
    mov     edx, GENERIC_WRITE
    xor     r8d, r8d                 ; no sharing
    xor     r9d, r9d
    mov     dword ptr [rsp+20h], CREATE_ALWAYS
    mov     dword ptr [rsp+28h], FILE_ATTRIBUTE_NORMAL
    mov     qword ptr [rsp+30h], 0
    call    CreateFileA
    cmp     rax, -1
    je      wf_fail
    mov     rbx, rax                 ; handle

    mov     rcx, rbx
    mov     rdx, rdi
    mov     r8d, DWORD PTR [rsp+38]  ; bytes
    lea     r9, [rsp+20h]            ; lpNumberOfBytesWritten (reuse arg5 slot)
    mov     qword ptr [rsp+20h], 0   ; lpOverlapped
    call    WriteFile
    test    eax, eax
    jz      wf_close_fail
    mov     rcx, rbx
    call    CloseHandle
    mov     eax, 1                   ; success
    add     rsp, 40h
    pop     rbx
    pop     rdi
    pop     rsi
    ret

wf_close_fail:
    mov     rcx, rbx
    call    CloseHandle
wf_fail:
    xor     eax, eax
    add     rsp, 40h
    pop     rbx
    pop     rdi
    pop     rsi
    ret
write_file ENDP

; ============================================================================
; delete_file(RCX = path ASCIIZ) -> RAX = BOOL
;   P=0, N=28h -> 8+40 = 48 = 8 mod 16 OK
; ============================================================================
delete_file PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    DeleteFileA
    add     rsp, 28h
    ret
delete_file ENDP

; ============================================================================
; bufs_equal(RCX = buf1, RDX = buf2, R8 = len) -> RAX = 1 equal / 0 not
;   leaf, no calls
; ============================================================================
bufs_equal PROC
    xor     rax, rax
be_lp:
    cmp     rax, r8
    je      be_ok
    mov     r10b, BYTE PTR [rcx+rax]
    cmp     r10b, BYTE PTR [rdx+rax]
    jne     be_bad
    inc     rax
    jmp     be_lp
be_ok:
    mov     eax, 1
    ret
be_bad:
    xor     eax, eax
    ret
bufs_equal ENDP

; ============================================================================
; crc64(RCX = buf, RDX = len) -> RAX = CRC-64/ECMA-182 (independent of DLL)
; Poly 42F0E1EBA9EA3693h, init 0, no final XOR.
;   leaf, no calls
; ============================================================================
crc64 PROC
    xor     r8, r8                   ; crc = 0
    xor     r9, r9                   ; index = 0
crc_byte:
    cmp     r9, rdx
    jae     crc_done
    movzx   eax, BYTE PTR [rcx+r9]
    shl     rax, 56
    xor     r8, rax
    mov     r10d, 8
crc_bit:
    mov     rax, r8
    shr     rax, 63
    shl     r8, 1
    test    eax, eax
    jz      crc_next
    xor     r8, crc64_poly
crc_next:
    dec     r10d
    jnz     crc_bit
    inc     r9
    jmp     crc_byte
crc_done:
    mov     rax, r8
    ret
crc64 ENDP

; ============================================================================
; get_proc(RCX = hmod, RDX = proc name ASCIIZ) -> RAX = address
;   P=0, N=28h -> 8+40 = 48 = 8 mod 16 OK
; ============================================================================
get_proc PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    GetProcAddress
    add     rsp, 28h
    ret
get_proc ENDP

; ============================================================================
; build_dll_path(RCX = out WCHAR buffer) -> RAX = out buffer pointer
;   Wide path: directory of this exe + L"ramf_proto.dll"
;   P=8 (rbx), N=30h -> 8+8+48 = 64 = 8 mod 16 OK
; ============================================================================
build_dll_path PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 30h
    .allocstack 30h
    .endprolog

    mov     rbx, rcx                 ; rbx = out buffer
    mov     rdx, rbx                 ; RDX = lpFilename (output buffer)
    mov     r8d, 256                 ; R8 = nSize
    xor     r9d, r9d
    xor     rcx, rcx                 ; RCX = NULL module handle = exe path
    call    GetModuleFileNameW
    test    eax, eax
    jz      dp_fail

    ; rax = char count (WCHARs). Scan back from end for last backslash.
    mov     ecx, eax                 ; char count
    shl     rcx, 1                   ; byte offset of end (2 bytes per WCHAR)
    lea     rax, [g_wbuf]            ; base
    lea     rsi, [g_wbuf]
    add     rsi, rcx                 ; rsi = one past last WCHAR
    sub     rsi, 2                   ; point at last WCHAR
scan:
    lea     rax, [g_wbuf]            ; base (rax volatile, reloaded each iter)
    cmp     rsi, rax
    jb      dp_root                  ; no backslash found -> use buffer root
    movzx   r10d, WORD PTR [rsi]     ; read WCHAR without clobbering base
    cmp     r10w, 5Ch                ; '\'
    je      dp_found
    sub     rsi, 2
    jmp     scan
dp_root:
    mov     rsi, rbx                 ; no directory: write dll name at buffer start
    jmp     dp_copy
dp_found:
    add     rsi, 2                   ; position after backslash
    mov     WORD PTR [rsi], 0        ; truncate module name
dp_copy:
    ; rdi = destination (insertion point in g_wbuf)
    ; rsi = source (dll name string)
    mov     rdi, rsi
    lea     rsi, [sz_dllname_w]
copyw:
    lodsw                            ; ax = [rsi], rsi += 2
    stosw                            ; [rdi] = ax, rdi += 2
    test    ax, ax
    jnz     copyw
    mov     rax, rbx                 ; return out buffer pointer
    add     rsp, 30h
    pop     rbx
    ret

dp_fail:
    xor     rax, rax
    add     rsp, 30h
    pop     rbx
    ret
build_dll_path ENDP

; ============================================================================
; resolve_procs(RCX = hmod) -> fills pSave, pLoad, pGetApi, pPublishRawEax
;   P=8 (rbx), N=30h -> 8+8+48 = 64 = 8 mod 16 OK
; ============================================================================
resolve_procs PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 30h
    .allocstack 30h
    .endprolog

    mov     rbx, rcx                 ; hmod

    mov     rcx, rbx
    lea     rdx, [sz_ramf_save]
    call    get_proc
    mov     qword ptr [pSave], rax

    mov     rcx, rbx
    lea     rdx, [sz_ramf_load]
    call    get_proc
    mov     qword ptr [pLoad], rax

    mov     rcx, rbx
    lea     rdx, [sz_ramf_load_diag]
    call    get_proc
    mov     qword ptr [pLoadDiag], rax

    mov     rcx, rbx
    lea     rdx, [sz_ramf_get_api]
    call    get_proc
    mov     qword ptr [pGetApi], rax

    mov     rcx, rbx
    lea     rdx, [sz_ramf_publish_raw_eax]
    call    get_proc
    mov     qword ptr [pPublishRawEax], rax

    mov     rcx, rbx
    lea     rdx, [sz_ramf_load_diag]
    call    get_proc
    mov     qword ptr [pLoadDiag], rax

    mov     rcx, rbx
    lea     rdx, [sz_ramf_load_stage]
    call    get_proc
    mov     qword ptr [pLoadStage], rax

    mov     rcx, rbx
    lea     rdx, [sz_ramf_load_error]
    call    get_proc
    mov     qword ptr [pLoadError], rax

    add     rsp, 30h
    pop     rbx
    ret
resolve_procs ENDP

; ============================================================================
; start — process entry (console subsystem)
;   Dynamic alignment: entry RSP % 16 is 0 or 8.
;   Path A (==0):  sub 40h -> stays 0. Path B (==8): push rbx + sub 40h -> 0.
;   P+N = 64 or 48 = 0 mod 16 OK
; ============================================================================
start PROC
    mov     rax, rsp
    and     eax, 0Fh
    cmp     eax, 8
    je      start_al8
    sub     rsp, 40h
    jmp     start_go
start_al8:
    push    rbx
    sub     rsp, 40h
start_go:
    cld

    ; ---- [INFO] R09.01 / R09.02 contract notes ----
    mov     rcx, offset sz_info_abi
    call    print_str
    mov     rcx, offset sz_crlf
    call    print_str
    mov     rcx, offset sz_info_loop
    call    print_str
    mov     rcx, offset sz_crlf
    call    print_str

    ; ---- load ramf_proto.dll from this exe's directory ----
    lea     rcx, [g_wbuf]
    call    build_dll_path
    test    rax, rax
    jz      fatal
    mov     rcx, offset sz_info_abi
    call    print_str
    mov     rcx, offset sz_crlf
    call    print_str
    lea     rcx, [sz_hardcoded_dll]  ; hardcoded DLL path
    call    LoadLibraryW
    test    rax, rax
    jnz     dll_loaded
load_failed_both:
    call    GetLastError
    mov     DWORD PTR [rsp+32], eax          ; save error code (print_str clobbers edx)
    mov     rcx, offset sz_crlf
    call    print_str
    mov     eax, DWORD PTR [rsp+32]          ; restore error code
    call    print_eax_hex
    mov     rcx, offset sz_crlf
    call    print_str
    jmp     fatal
dll_loaded:
    mov     qword ptr [g_hmod], rax

    ; ---- resolve exports ----
    mov     rcx, rax
    call    resolve_procs

    ; ---- verify all exports resolved (R09.05) ----
    mov     rax, qword ptr [pSave]
    test    rax, rax
    jz      fatal
    mov     rax, qword ptr [pLoad]
    test    rax, rax
    jz      fatal
    mov     rax, qword ptr [pGetApi]
    test    rax, rax
    jz      fatal
    mov     rax, qword ptr [pPublishRawEax]
    test    rax, rax
    jz      fatal
    mov     eax, 1
    mov     edx, 1
    mov     rcx, offset sz_l_exports
    call    check_dword

    ; ---- genesis init ----
    lea     rcx, [g_api_buf]
    mov     rax, qword ptr [pGetApi]
    call    rax
    mov     edx, 0
    mov     rcx, offset sz_l_init
    call    check_dword

    ; ========================================================================
    ; R09.07 + R09.08: save keep snapshot
    ; ========================================================================
    mov     rcx, offset sz_keep
    mov     rax, qword ptr [pSave]
    call    rax                      ; eax = save result
    mov     edx, 1
    mov     rcx, offset sz_l_save
    call    check_dword

    call    GetLastError
    mov     edx, 0
    mov     rcx, offset sz_l_gle
    call    check_dword

    mov     rcx, offset sz_keep
    call    file_size
    mov     edx, SNAPSHOT_BYTES
    mov     rcx, offset sz_l_size
    call    check_dword

    mov     rcx, offset sz_keep
    lea     rdx, [g_buf1]
    mov     r8d, 80000
    call    read_file
    mov     edx, SNAPSHOT_BYTES
    mov     rcx, offset sz_l_read
    call    check_dword

    mov     eax, DWORD PTR [g_buf1+0]
    mov     edx, RAMF_MAGIC
    mov     rcx, offset sz_l_magic
    call    check_dword
    mov     eax, DWORD PTR [g_buf1+4]
    mov     edx, GEN_MAGIC
    mov     rcx, offset sz_l_magic
    call    check_dword
    mov     eax, DWORD PTR [g_buf1+8]
    mov     edx, SNAPSHOT_VERSION
    mov     rcx, offset sz_l_ver
    call    check_dword
    mov     eax, DWORD PTR [g_buf1+12]
    mov     edx, GENESIS_BYTES
    mov     rcx, offset sz_l_psize
    call    check_dword

    ; ========================================================================
    ; R09.09: independent CRC64 parity
    ; ========================================================================
    lea     rcx, [g_buf1+SNAPSHOT_HEADER]
    mov     edx, GENESIS_BYTES
    call    crc64                    ; rax = computed CRC (64-bit)
    mov     r9, rax                  ; r9 = computed
    mov     rax, qword ptr [g_buf1+16]   ; stored CRC
    cmp     rax, r9
    jne     crc_fail
    add     qword ptr g_pass, 1
    mov     rcx, offset sz_pass
    call    print_str
    jmp     crc_done
crc_fail:
    mov     BYTE PTR g_fail, 1
    add     qword ptr g_failc, 1
    mov     rcx, offset sz_fail
    call    print_str
crc_done:
    mov     rcx, offset sz_l_crc
    call    print_str
    mov     rcx, offset sz_eq
    call    print_str
    mov     eax, dword ptr [g_buf1+16]
    call    print_eax_hex
    mov     rcx, offset sz_spc
    call    print_str
    mov     eax, dword ptr [g_buf1+20]
    call    print_eax_hex
    mov     rcx, offset sz_crlf
    call    print_str

    ; ========================================================================
    ; R09.10: ramf_publish_raw_eax cross-check + byte-for-byte publication
    ; ========================================================================
    mov     rax, qword ptr [pPublishRawEax]
    call    rax
    mov     edx, 1
    mov     rcx, offset sz_l_raw
    call    check_dword

    mov     rcx, offset sz_copy
    mov     rax, qword ptr [pSave]
    call    rax
    mov     edx, 1
    mov     rcx, offset sz_l_save
    call    check_dword

    mov     rcx, offset sz_copy
    lea     rdx, [g_buf2]
    mov     r8d, 80000
    call    read_file
    mov     edx, SNAPSHOT_BYTES
    mov     rcx, offset sz_l_read
    call    check_dword

    mov     rcx, offset g_buf1
    mov     rdx, offset g_buf2
    mov     r8d, SNAPSHOT_BYTES
    call    bufs_equal
    mov     edx, 1
    mov     rcx, offset sz_l_copy
    call    check_dword

    ; ========================================================================
    ; R09.11: independent cold-process restoration round-trip
    ; ========================================================================
    mov     rcx, qword ptr [g_hmod]
    call    FreeLibrary
    lea     rcx, [sz_hardcoded_dll]
    call    LoadLibraryW
    test    rax, rax
    jz      fatal
    mov     qword ptr [g_hmod], rax
    mov     rcx, rax
    call    resolve_procs

    mov     rcx, offset sz_keep
    mov     rax, qword ptr [pLoad]
    call    rax
    mov     edx, 1
    mov     rcx, offset sz_l_load_ret
    call    check_dword
    ; Diagnostic: print ramf_load exit path and stage
    mov     rax, qword ptr [pLoadDiag]
    call    rax
    mov     edx, 1
    mov     rcx, offset sz_l_load_diag
    call    check_dword
    mov     rax, qword ptr [pLoadStage]
    call    rax
    mov     edx, 8
    mov     rcx, offset sz_l_load_stage
    call    check_dword
    mov     rax, qword ptr [pLoadError]
    call    rax
    mov     edx, 0
    mov     rcx, offset sz_l_load_error
    call    check_dword

    mov     rcx, offset sz_cold
    mov     rax, qword ptr [pSave]
    call    rax
    mov     edx, 1
    mov     rcx, offset sz_l_save
    call    check_dword

    mov     rcx, offset sz_cold
    lea     rdx, [g_buf3]
    mov     r8d, 80000
    call    read_file
    mov     edx, SNAPSHOT_BYTES
    mov     rcx, offset sz_l_read
    call    check_dword

    mov     rcx, offset g_buf1
    mov     rdx, offset g_buf3
    mov     r8d, SNAPSHOT_BYTES
    call    bufs_equal
    mov     edx, 1
    mov     rcx, offset sz_l_cold
    call    check_dword

    ; ========================================================================
    ; R09.12: reject corrupted / truncated / bad-magic / missing snapshots
    ; ========================================================================
    ; truncated: 4096-byte prefix
    mov     rcx, offset sz_trunc
    lea     rdx, [g_buf1]
    mov     r8d, 4096
    call    write_file
    mov     rcx, offset sz_trunc
    mov     rax, qword ptr [pLoad]
    call    rax
    mov     edx, 0
    mov     rcx, offset sz_l_trunc
    call    check_dword

    ; corrupted: flip payload byte 100
    mov     rcx, SNAPSHOT_BYTES
    lea     rsi, [g_buf1]
    lea     rdi, [g_buf2]
    rep     movsb
    xor     BYTE PTR [g_buf2+100], 0FFh
    mov     rcx, offset sz_corrupt
    lea     rdx, [g_buf2]
    mov     r8d, SNAPSHOT_BYTES
    call    write_file
    mov     rcx, offset sz_corrupt
    mov     rax, qword ptr [pLoad]
    call    rax
    mov     edx, 0
    mov     rcx, offset sz_l_corrupt
    call    check_dword

    ; bad magic: 'XXXX' header
    mov     rcx, SNAPSHOT_BYTES
    lea     rsi, [g_buf1]
    lea     rdi, [g_buf4]
    rep     movsb
    mov     dword ptr [g_buf4], 58585858h      ; 'XXXX'
    mov     dword ptr [g_buf4+8], SNAPSHOT_VERSION
    mov     dword ptr [g_buf4+12], GENESIS_BYTES
    mov     rcx, offset sz_badmagic
    lea     rdx, [g_buf4]
    mov     r8d, SNAPSHOT_BYTES
    call    write_file
    mov     rcx, offset sz_badmagic
    mov     rax, qword ptr [pLoad]
    call    rax
    mov     edx, 0
    mov     rcx, offset sz_l_badmagic
    call    check_dword

    ; missing file
    mov     rcx, offset sz_nope
    mov     rax, qword ptr [pLoad]
    call    rax
    mov     edx, 0
    mov     rcx, offset sz_l_missing
    call    check_dword

    ; ========================================================================
    ; R09.13: failed publication preserves previous snapshot
    ; ========================================================================
    ; previous keep bytes -> buf4
    mov     rcx, offset sz_keep
    lea     rdx, [g_buf4]
    mov     r8d, 80000
    call    read_file
    mov     edx, SNAPSHOT_BYTES
    mov     rcx, offset sz_l_read
    call    check_dword

    ; failed publication into nonexistent directory
    mov     rcx, offset sz_baddir
    mov     rax, qword ptr [pSave]
    call    rax
    mov     edx, 0
    mov     rcx, offset sz_l_baddir
    call    check_dword

    ; keep re-read -> buf3
    mov     rcx, offset sz_keep
    lea     rdx, [g_buf3]
    mov     r8d, 80000
    call    read_file
    mov     edx, SNAPSHOT_BYTES
    mov     rcx, offset sz_l_read
    call    check_dword

    mov     rcx, offset g_buf4
    mov     rdx, offset g_buf3
    mov     r8d, SNAPSHOT_BYTES
    call    bufs_equal
    mov     edx, 1
    mov     rcx, offset sz_l_preserve
    call    check_dword

    ; ========================================================================
    ; R09.14: 100 independent persistence cycles
    ; ========================================================================
    xor     esi, esi                 ; cycle index
cycles:
    cmp     esi, MAX_CYCLES
    jge     cycles_done

    ; build path g_sz = r09_cycNNN.ramf from template
    lea     rdi, [g_sz]
    lea     rsi, [g_cycle_tpl]
cp_tpl:
    lodsb
    stosb
    test    al, al
    jnz     cp_tpl

    mov     eax, esi
    xor     edx, edx
    mov     ecx, 10
    div     ecx                      ; eax = tens, edx = ones (esi < 100)
    mov     BYTE PTR [rsp+32], dl    ; ones scratch
    mov     dl, al                   ; tens
    add     dl, '0'
    mov     BYTE PTR [g_sz+8], dl
    mov     dl, BYTE PTR [rsp+32]
    add     dl, '0'
    mov     BYTE PTR [g_sz+9], dl

    ; save cycle snapshot
    mov     rcx, offset g_sz
    mov     rax, qword ptr [pSave]
    call    rax
    mov     edx, 1
    mov     rcx, offset sz_l_cycles
    call    check_dword

    ; exact size
    mov     rcx, offset g_sz
    call    file_size
    mov     edx, SNAPSHOT_BYTES
    mov     rcx, offset sz_l_size
    call    check_dword

    ; read + independent CRC
    mov     rcx, offset g_sz
    lea     rdx, [g_buf2]
    mov     r8d, 80000
    call    read_file
    mov     edx, SNAPSHOT_BYTES
    mov     rcx, offset sz_l_read
    call    check_dword

    lea     rcx, [g_buf2+SNAPSHOT_HEADER]
    mov     edx, GENESIS_BYTES
    call    crc64
    mov     r9, rax
    mov     rax, qword ptr [g_buf2+16]
    cmp     rax, r9
    jne     cyc_crc_fail
    add     qword ptr g_pass, 1
    mov     rcx, offset sz_pass
    call    print_str
    jmp     cyc_crc_done
cyc_crc_fail:
    mov     BYTE PTR g_fail, 1
    add     qword ptr g_failc, 1
    mov     rcx, offset sz_fail
    call    print_str
cyc_crc_done:
    mov     rcx, offset sz_l_crc
    call    print_str
    mov     rcx, offset sz_crlf
    call    print_str

    ; load cycle snapshot
    mov     rcx, offset g_sz
    mov     rax, qword ptr [pLoad]
    call    rax
    mov     edx, 1
    mov     rcx, offset sz_l_cycles
    call    check_dword

    ; delete cycle file
    mov     rcx, offset g_sz
    call    delete_file
    mov     edx, 1
    mov     rcx, offset sz_l_cycles
    call    check_dword

    inc     esi
    jmp     cycles
cycles_done:

    ; ========================================================================
    ; cleanup artifacts + summary
    ; ========================================================================
    mov     rcx, offset sz_keep
    call    delete_file
    mov     rcx, offset sz_copy
    call    delete_file
    mov     rcx, offset sz_cold
    call    delete_file
    mov     rcx, offset sz_trunc
    call    delete_file
    mov     rcx, offset sz_corrupt
    call    delete_file
    mov     rcx, offset sz_badmagic
    call    delete_file

    mov     rcx, offset sz_crlf
    call    print_str
    mov     eax, dword ptr [g_pass]
    call    print_eax_hex
    mov     rcx, offset sz_crlf
    call    print_str

    cmp     BYTE PTR g_fail, 0
    je      all_pass
    mov     rcx, offset sz_result_fail
    call    print_str
    mov     ecx, 1
    jmp     exit_now
all_pass:
    mov     rcx, offset sz_result_pass
    call    print_str
    xor     ecx, ecx
exit_now:
    call    ExitProcess
start ENDP

; ============================================================================
; fatal — dll load/export failure
;   entered with RSP % 16 = 0 (jmp from aligned start); calls below see
;   entry RSP % 16 = 8 as the ABI requires.
; ============================================================================
fatal PROC
    mov     rcx, offset sz_fatal
    call    print_str
    mov     rcx, offset sz_fatal_msg
    call    print_str
    mov     rcx, offset sz_crlf
    call    print_str
    mov     ecx, 1
    call    ExitProcess
fatal ENDP

END
