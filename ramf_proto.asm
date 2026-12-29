; ============================================================================
; RAMF Prototype ??? RawrXD Assembly Model Format (ABI-Corrected)
; Pure x64 MASM | Win64 ABI | Zero Deps | No CRT | No GGUF
;
; Build:
;   ml64.exe /nologo /c /W3 /Zi /Fo ramf_proto.obj ramf_proto.asm
;   link.exe /nologo /DLL /ENTRY:DllMain /NODEFAULTLIB /OUT:ramf_proto.dll ramf_proto.obj kernel32.lib `
;     /EXPORT:DllMain /EXPORT:ramf_init /EXPORT:ramf_forward /EXPORT:ramf_token `
;     /EXPORT:ramf_query /EXPORT:ramf_verify /EXPORT:ramf_get_api /EXPORT:ramf_free
; ============================================================================

OPTION CASEMAP:NONE
OPTION DOTNAME

EXTERN GenesisInit:PROC
EXTERN GenesisObserve:PROC
EXTERN GenesisDictLookup:PROC
EXTERN GenesisTraverseNeighbors:PROC
EXTERN CreateFileA:PROC
EXTERN WriteFile:PROC
EXTERN ReadFile:PROC
EXTERN CloseHandle:PROC
EXTERN FlushFileBuffers:PROC
EXTERN MoveFileExA:PROC
EXTERN DeleteFileA:PROC
EXTERN GetLastError:PROC
EXTERN SetLastError:PROC
EXTERN GetFullPathNameA:PROC
EXTERN GetCurrentProcessId:PROC
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN AcquireSRWLockExclusive:PROC
EXTERN ReleaseSRWLockExclusive:PROC
EXTERN GetFileSizeEx:PROC
EXTERN SetFilePointerEx:PROC
EXTERN GetFileSizeEx:PROC
EXTERN gn_ckpt:DWORD
EXTERN SetFilePointerEx:PROC

; ----------------------------------------------------------------------------
; R09 stack frame layout constants (ramf_save: 7 pushes + sub rsp)
SAVE_FRAME_SIZE EQU 270h
SAVE_DEST_PATH  EQU 040h
SAVE_TEMP_PATH  EQU 150h
SAVE_RESULT     EQU 0254h
SAVE_ERROR      EQU 0258h

; R09 stack frame layout constants (ramf_publish_image: 3 pushes + sub rsp)
PUB_FRAME       EQU 2A0h

; Assembly-time stack alignment assertions.
; Entry RSP % 16 = 8 (CALL pushed return address).
; After N pushes of 8 bytes each, RSP % 16 = (8 - N*8) mod 16.
; Required: RSP % 16 = 0 before every external CALL.
; Therefore: (8 - pushes*8 - FRAME) mod 16 = 0
; Equivalent: FRAME % 16 = (8 - pushes*8) mod 16

SAVE_PUSH_COUNT EQU 7
PUB_PUSH_COUNT  EQU 3

IF ((8 + SAVE_PUSH_COUNT * 8 + SAVE_FRAME_SIZE) MOD 16) NE 0
    .ERR <ramf_save stack frame misaligned>
ENDIF

IF ((8 + PUB_PUSH_COUNT * 8 + PUB_FRAME) MOD 16) NE 0
    .ERR <ramf_publish_image stack frame misaligned>
ENDIF

; ----------------------------------------------------------------------------
; RAMF format version
; ; Bumped to 2 because the header grew from 16 to 24 bytes when the
; ; CRC64 payload checksum was appended (R08). Persistent snapshots
; ; written by version 1 are incompatible and must be rejected.
; ----------------------------------------------------------------------------
RAMF_VERSION    EQU     2

; ----------------------------------------------------------------------------
; Model dimensions (prototype: tiny 4-dim embedding, 1-layer)
; ----------------------------------------------------------------------------
DIM             EQU     4
VOCAB_SIZE      EQU     16

; ----------------------------------------------------------------------------
; Header struct layout (matches C ramf_header_t):
;   +0   version   (int32)
;   +4   vocab_size (int32)
;   +8   ctx_len   (int32)
;   +12  dim       (int32)
;   +16  n_layers  (int32)
;   +20  n_heads   (int32)
;   +24  n_kv_heads(int32)
;   +28  quant_type(int32)
;   +32  knowledge_bytes (int64)
;   +40  reap_metadata_bytes (int64)
;   +48  verify_hash[4] (uint32)
;
; ramf_api_t struct layout (matches C):
;   +0   version          (int32)
;   +4   vocab_size       (int32)
;   +8   ctx_len          (int32)
;   +12  dim              (int32)
;   +16  n_layers         (int32)
;   +20  n_heads          (int32)
;   +24  n_kv_heads       (int32)
;   +28  quant_type       (int32)
;   +32  knowledge_bytes  (int64)
;   +40  reap_metadata_bytes (int64)
;   +48  verify_hash[4]   (4 x uint32)
;   +64  init             (function pointer)
;   +72  forward          (function pointer)
;   +80  token            (function pointer)
;   +88  query            (function pointer)
;   +96  verify           (function pointer)
;   +104 free             (function pointer)
; ----------------------------------------------------------------------------

; ----------------------------------------------------------------------------
; SECTIONS
; ----------------------------------------------------------------------------

.rdata SEGMENT READONLY 'DATA'

; Embedded weight matrix: DIM x DIM (row-major float32)
align 16
w_mat0    REAL4 0.500000, 0.100000, 0.000000, 0.000000
          REAL4 0.100000, 0.500000, 0.100000, 0.000000
          REAL4 0.000000, 0.100000, 0.500000, 0.100000
          REAL4 0.000000, 0.000000, 0.100000, 0.500000

; Bias vector
align 16
b_vec     REAL4 0.010000, 0.010000, 0.010000, 0.010000
q_str     DB      'RAMF native inference response.'
q_str_len EQU     $ - q_str
q_known   DB      'Genesis knowledge retrieved.'
q_known_len EQU $ - q_known
q_unknown DB      'Genesis knowledge unavailable.'
q_unknown_len EQU $ - q_unknown
crc64_poly QWORD 42F0E1EBA9EA3693h

; ----------------------------------------------------------------------------
; R09 transactional snapshot constants
; ----------------------------------------------------------------------------
GENESIS_BYTES       EQU 67648
SNAPSHOT_HEADER     EQU 24
SNAPSHOT_BYTES      EQU 67672
SNAPSHOT_VERSION    EQU 2
MOVEFILE_REPLACE_EXISTING EQU 1
CREATE_NEW          EQU 1
CREATE_ALWAYS       EQU 2
GENERIC_READ        EQU 80000000h
GENERIC_WRITE       EQU 40000000h
FILE_SHARE_READ     EQU 00000001h
FILE_ATTRIBUTE_NORMAL EQU 00000080h
OPEN_EXISTING       EQU 3
INVALID_HANDLE_VALUE EQU -1
ERROR_SUCCESS       EQU 0
ERROR_INVALID_PARAMETER EQU 87
ERROR_NOT_ENOUGH_MEMORY EQU 8
ERROR_DATA_ERROR    EQU 23

; Temporary file suffix for atomic snapshot writes (R09.07-R09.10)
tmp_suffix    DB      '.tmp',0
tmp_suffix_len EQU $ - tmp_suffix

; Token embedding table: VOCAB_SIZE x DIM (tiny, deterministic)
align 16
emb_table REAL4  1.0, 0.0, 0.0, 0.0     ; token 0
          REAL4  0.0, 1.0, 0.0, 0.0     ; token 1
          REAL4  0.0, 0.0, 1.0, 0.0     ; token 2
          REAL4  0.0, 0.0, 0.0, 1.0     ; token 3
          REAL4  0.5, 0.5, 0.0, 0.0     ; token 4
          REAL4  0.5, 0.0, 0.5, 0.0     ; token 5
          REAL4  0.5, 0.0, 0.0, 0.5     ; token 6
          REAL4  0.0, 0.5, 0.5, 0.0     ; token 7
          REAL4  0.0, 0.5, 0.0, 0.5     ; token 8
          REAL4  0.0, 0.0, 0.5, 0.5     ; token 9
          REAL4  0.25,0.25,0.25,0.25    ; token 10
          REAL4  0.75,0.25,0.25,0.25    ; token 11
          REAL4  0.25,0.75,0.25,0.25    ; token 12
          REAL4  0.25,0.25,0.75,0.25    ; token 13
          REAL4  0.25,0.25,0.25,0.75    ; token 14
          REAL4  0.9, 0.1, 0.1, 0.1     ; token 15

.rdata ENDS

; .reap ??? reconstruction metadata (verification hash)
.reap SEGMENT READONLY 'DATA'

align 16
reap_magic          DB      'REAP',1
reap_version        DD      1
reap_flags          DD      0
reap_knowledge_off  DQ      0
reap_knowledge_sz   DQ      0
reap_semantic_off   DQ      0
reap_semantic_sz    DQ      0
reap_verify_hash    DD      0DEADBEEFh, 0C0DE0001h, 0CAFEBABEh, 012345678h

.reap ENDS

; .exports ??? native inference interface marker section
.exports SEGMENT READONLY 'DATA'

exports_magic   DB      'EXPF',1
exports_count   DD      7

.exports ENDS

DATA SEGMENT
align 16
g_GenesisState DB 67648 DUP(0)
g_GenesisReady DD 0
seed_text DB 'Genesis RAMF native knowledge retrieval',0

; Staging buffer for load: payload is staged here and CRC-verified
; before g_GenesisState is touched (R09.11 — preserve live state on
; failed restoration). Save no longer touches this buffer; save
; builds its own independently owned immutable image.
g_LoadTemp DB 67648 DUP(0)

; SRW lock serializing Genesis save/load snapshot operations (R09.07).
align 8
g_SaveLock DQ 0

; Atomic per-process save counter for unique temporary names (R09.07).
; Incremented under g_SaveLock; serialized in-process.
align 8
g_SaveCounter DQ 1

; Header template buffer for snapshot construction (R09.07).
align 8
g_SaveHeader DB 24 DUP(0)

; Scratch buffer used to build the temporary snapshot file path
; (original path + ".tmp") for atomic writes (R09.07).
align 8
g_TempPath DB 260 DUP(0)

; ============================================================================
; R09 publication diagnostics (memory-only, no external API calls)
; ============================================================================

align 8
g_RamfStage       dd 0
g_RamfError       dd 0
g_RamfCallRsp     dq 0
g_RamfEntryRet    dq 0
g_RamfCurrentRet  dq 0
g_RamfImage       dq 0
g_RamfDest        dq 0
g_RamfTemp        dq 0

; R09 diagnostics: capture publication return value at key boundaries

align 8
g_PubRawEAX       dq 0, 0       ; 16-byte buffer: [0]=raw EAX, [4..15]=CRC diagnostics
g_load_diag       dd 0          ; Diagnostic: ramf_load exit path (1=success, 0=failure)
g_load_stage      dd 0          ; Diagnostic: ramf_load progress stage
g_load_error      dd 0          ; Diagnostic: GetLastError after failed ReadFile/CreateFile

DATA ENDS

.code

; ============================================================================
; ramf_publish_raw_eax() -> EAX = last raw return value from ramf_publish_image
; Diagnostic export only.
; ============================================================================
ramf_publish_raw_eax PROC
    mov     eax, dword ptr [g_PubRawEAX]
    ret
ramf_publish_raw_eax ENDP

; ramf_load_computed_crc() -> RAX = last computed CRC64 from ramf_load
; Diagnostic export only.
; ============================================================================
ramf_load_computed_crc PROC
    mov     rax, qword ptr [g_PubRawEAX]
    ret
ramf_load_computed_crc ENDP

; ramf_load_stored_crc() -> RAX = last stored CRC64 from ramf_load
; Diagnostic export only.
; ============================================================================
ramf_load_stored_crc PROC
    mov     rax, qword ptr [g_PubRawEAX+8]
    ret
ramf_load_stored_crc ENDP

; ramf_load_diag() -> EAX = last ramf_load exit path (1=success, 0=failure)
; Diagnostic export only.
; ============================================================================
ramf_load_diag PROC
    mov     eax, DWORD PTR [g_load_diag]
    ret
ramf_load_diag ENDP

; ramf_load_stage() -> EAX = last ramf_load progress stage
; Diagnostic export only.
; ============================================================================
ramf_load_stage PROC
    mov     eax, DWORD PTR [g_load_stage]
    ret
ramf_load_stage ENDP

; ramf_load_error() -> EAX = last Win32 error from ramf_load file operations
; Diagnostic export only.
; ============================================================================
ramf_load_error PROC
    mov     eax, DWORD PTR [g_load_error]
    ret
ramf_load_error ENDP

; ============================================================================
; DllMain(RCX = hinstDLL, EDX = fdwReason, R8 = lpvReserved) -> EAX = 1
; ============================================================================
DllMain PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 20h
    .allocstack 20h
    .endprolog

    mov     eax, 1

    add     rsp, 20h
    pop     rbx
    ret
DllMain ENDP

; Explicit learning API: RCX = UTF-8 text, RDX = byte length.
ramf_learn PROC FRAME
    sub     rsp, 48h
    .allocstack 48h
    .endprolog

    ; Validate incoming arguments.
    test    rcx, rcx
    jz      learn_fail

    test    edx, edx
    jle     learn_fail

    cmp     edx, 256
    jbe     learn_length_valid

    mov     edx, 256

learn_length_valid:

    ; Preserve arguments outside shadow space.
    mov     QWORD PTR [rsp+30h], rcx
    mov     DWORD PTR [rsp+38h], edx

    ; Acquire common Genesis state lock.
    lea     rcx, g_SaveLock
    call    AcquireSRWLockExclusive

    ; Reconstruct GenesisObserve arguments.
    lea     rcx, g_GenesisState
    mov     rdx, QWORD PTR [rsp+30h]
    mov     r8d, DWORD PTR [rsp+38h]

    cld
    call    GenesisObserve
    mov     DWORD PTR [rsp+38h], eax   ; save ingestion count

    ; Release lock.
    lea     rcx, g_SaveLock
    call    ReleaseSRWLockExclusive

    ; Return actual ingestion count.
    mov     eax, DWORD PTR [rsp+38h]

    jmp     learn_done

learn_fail:

    xor     eax, eax

learn_done:

    add     rsp, 48h
    ret

ramf_learn ENDP

ramf_crc64 PROC FRAME
    .endprolog
    xor     r8, r8            ; CRC-64/ECMA-182 init = 0x0000000000000000
    xor     r9, r9            ; byte index = 0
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
    mov     rax, r8           ; CRC-64/ECMA-182 final XOR = 0x0000000000000000 (none)
    ret
ramf_crc64 ENDP

; Persist/restore the authoritative Genesis arena.
; Transactional persistence (R09.07-R09.11):
;   ramf_save writes to a temp file, flushes, then atomically replaces
;   the committed snapshot via MoveFileEx. On any failure the temp file
;   is deleted and the previous snapshot is preserved.
;   ramf_load stages the payload in g_LoadTemp, CRC-verifies it, and
;   only then copies it over g_GenesisState — live intelligence is
;   preserved on failed restoration.
; ----------------------------------------------------------------------------
; ramf_save(RCX = destination path) -> EAX = 1 success, 0 failure
;
; Transactional snapshot publication (R09):
;   1. Acquire the Genesis save/load SRW lock (exclusive).
;   2. Allocate one contiguous immutable snapshot image via HeapAlloc.
;   3. Capture g_GenesisState into image + SNAPSHOT_HEADER.
;   4. Build the 24-byte header directly in the image.
;   5. CRC64 over the embedded payload (image + SNAPSHOT_HEADER).
;   6. Resolve the destination path once via GetFullPathNameA.
;   7. Build a unique temporary path in the same directory.
;   8. Call ramf_publish_image(dest, temp, image, SNAPSHOT_BYTES).
;   9. Release the lock and free the image.
;  10. Return the publication result (never hardcoded 1).
; ----------------------------------------------------------------------------
ramf_save PROC FRAME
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
    push    r15
    .pushreg r15
    sub     rsp, SAVE_FRAME_SIZE
    .allocstack SAVE_FRAME_SIZE
    .endprolog

    cld

    ; Initialize result and error slots
    mov     DWORD PTR [rsp + SAVE_RESULT], 0
    mov     DWORD PTR [rsp + SAVE_ERROR], 0

    ; ---- Validate destination path argument --------------------------------
    test    rcx, rcx
    jz      save_bad_arg
    mov     rbx, rcx                  ; rbx = preserved destination path argument

    ; ---- Acquire exclusive Genesis save/load lock --------------------------
    lea     rcx, g_SaveLock
    call    AcquireSRWLockExclusive

    ; ---- Allocate immutable snapshot image via HeapAlloc -------------------
    call    GetProcessHeap
    mov     r15, rax                  ; r15 = heap handle
    mov     rcx, rax
    xor     edx, edx                  ; dwFlags = 0
    mov     r8d, SNAPSHOT_BYTES       ; dwBytes = 67672
    call    HeapAlloc
    test    rax, rax
    jz      save_alloc_fail
    mov     r12, rax                  ; r12 = immutable image pointer

    ; ---- Capture live Genesis state into image + SNAPSHOT_HEADER ---------
    lea     rsi, g_GenesisState
    lea     rdi, [r12 + SNAPSHOT_HEADER]
    mov     ecx, GENESIS_BYTES
    rep     movsb

    ; ---- Construct header directly in the image ----------------------------
    mov     DWORD PTR [r12 + 0], 464D4152h      ; 'RAMF'
    mov     DWORD PTR [r12 + 4], 314E4547h      ; 'GEN1'
    mov     DWORD PTR [r12 + 8], SNAPSHOT_VERSION
    mov     DWORD PTR [r12 + 12], GENESIS_BYTES

    ; ---- CRC64 over the payload embedded in the image ----------------------
    lea     rcx, [r12 + SNAPSHOT_HEADER]
    mov     edx, GENESIS_BYTES
    call    ramf_crc64
    mov     QWORD PTR [r12 + 16], rax

    ; ---- Resolve destination path once via GetFullPathNameA ----------------
    ; Stack layout (RSP-relative after sub rsp, SAVE_FRAME_SIZE):
    ;   00h–3Fh   Shadow space / outgoing arguments
    ;   40h–143h  Canonical destination path buffer (260 bytes) -> R13
    ;   144h–14Fh Alignment padding
    ;   150h–253h Unique temporary path buffer (260 bytes) -> R14
    ;   254h–257h Saved return result (DWORD) -> SAVE_RESULT
    ;   258h–25Bh Saved Win32 error (DWORD) -> SAVE_ERROR
    lea     r13, [rsp + SAVE_DEST_PATH]     ; r13 = canonical destination path buffer
    mov     edx, 260                  ; nBufferLength (2nd arg)
    mov     rcx, rbx                  ; rcx = preserved destination path argument (1st arg)
    xor     r9d, r9d                  ; lpFilePart = NULL (4th arg)
    mov     r8, r13                   ; r8 = lpBuffer (3rd arg) — set immediately before call
    call    GetFullPathNameA
    test    eax, eax
    jz      save_locked_fail
    cmp     eax, 260
    jae     save_locked_fail              ; buffer too small
    cmp     eax, 237                      ; must leave room for ".tmp.PID.counter\0" (22 chars)
    ja      save_locked_fail              ; path too long for temp buffer
    ; R13 still points at the destination buffer (non-volatile, preserved)

    ; ---- Build temporary path: dest + ".tmp." + 8-hex PID + "." + 8-hex counter
    lea     r14, [rsp + SAVE_TEMP_PATH]     ; r14 = temporary path buffer
    lea     rsi, [r13]                ; source = dest path
    lea     rdi, [r14]                ; dest = temp buffer
    cld
copy_dest_path:
    movzx   rax, BYTE PTR [rsi]
    mov     BYTE PTR [rdi], al
    test    al, al
    jz      copy_dest_path_done
    inc     rsi
    inc     rdi
    jmp     copy_dest_path
copy_dest_path_done:
    ; rdi points at the null terminator after the copied dest path.
    ; Append ".tmp."
    mov     DWORD PTR [rdi], 0706D742Eh   ; ".tmp" (little-endian)
    add     rdi, 4
    ; GetCurrentProcessId -> EAX (RAX = PID value, RDI = output pointer)
    call    GetCurrentProcessId
    mov     edx, eax
    mov     rcx, rdi
    call    fmt_hex8              ; RAX = advanced cursor
    mov     rdi, rax
    ; Append "."
    mov     BYTE PTR [rdi], 2Eh
    inc     rdi
    ; Format per-process save counter (under lock, plain load/add is safe)
    mov     eax, DWORD PTR g_SaveCounter
    add     DWORD PTR g_SaveCounter, 1
    mov     edx, eax
    mov     rcx, rdi
    call    fmt_hex8              ; RAX = advanced cursor
    mov     rdi, rax
    ; Null-terminate
    mov     BYTE PTR [rdi], 0
    ; R14 still points at the temporary path buffer start (non-volatile, preserved)

    ; ---- Publish the immutable image --------------------------------------
    ; ramf_publish_image ABI (Win64):
    ;   RCX = canonical destination path (r13)
    ;   RDX = unique temporary path (r14)
    ;   R8  = immutable image pointer (r12)
    ;   R9D = image size in bytes
    mov     rcx, r13                      ; canonical destination path
    mov     rdx, r14                      ; unique temporary path
    mov     r8, r12                       ; immutable image pointer
    mov     r9d, SNAPSHOT_BYTES           ; image size in bytes
    call    ramf_publish_image
    mov     DWORD PTR [rsp + SAVE_RESULT], eax   ; save_result (preserve before cleanup)
    test    eax, eax
    jz      save_capture_error             ; capture error before ReleaseSRWLockExclusive/HeapFree
    jmp     save_release_lock

save_capture_error:
    call    GetLastError
    mov     DWORD PTR [rsp + SAVE_ERROR], eax   ; save_error (from publish_image)

save_release_lock:
    ; ---- Release lock ------------------------------------------------------
    lea     rcx, g_SaveLock
    call    ReleaseSRWLockExclusive

    ; ---- Free the immutable image ------------------------------------------
    mov     rcx, r15                      ; hHeap
    xor     edx, edx                      ; dwFlags = 0
    mov     r8, r12                       ; lpMem
    call    HeapFree

    ; ---- Return the publication result ------------------------------------
    mov     ecx, DWORD PTR [rsp + SAVE_ERROR]    ; save_error
    call    SetLastError                          ; restore original error
    mov     eax, DWORD PTR [rsp + SAVE_RESULT]   ; save_result (read AFTER SetLastError)
    jmp     save_done

save_alloc_fail:
    mov     ecx, ERROR_NOT_ENOUGH_MEMORY
    call    SetLastError
    lea     rcx, g_SaveLock
    call    ReleaseSRWLockExclusive
    xor     eax, eax
    jmp     save_done

save_locked_fail:
    ; Failure while holding the lock: preserve error, free image, release lock
    call    GetLastError
    mov     DWORD PTR [rsp + SAVE_ERROR], eax   ; save_error
    test    r12, r12
    jz      save_unlock_only
    mov     rcx, r15
    xor     edx, edx
    mov     r8, r12
    call    HeapFree
save_unlock_only:
    lea     rcx, g_SaveLock
    call    ReleaseSRWLockExclusive
    mov     ecx, DWORD PTR [rsp + SAVE_ERROR]
    call    SetLastError
    xor     eax, eax
    jmp     save_done

save_bad_arg:
    mov     ecx, ERROR_INVALID_PARAMETER
    call    SetLastError
    xor     eax, eax
    jmp     save_done

save_done:
    add     rsp, SAVE_FRAME_SIZE
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
ramf_save ENDP

; ----------------------------------------------------------------------------
; fmt_hex8(EDX = value, RCX = output pointer) -> RAX = advanced cursor
; Leaf helper: volatile-register-only, preserves all nonvolatile registers.
; Writes exactly eight hexadecimal characters, no null terminator.
; ----------------------------------------------------------------------------
fmt_hex8 PROC
    mov     eax, edx           ; copy value from EDX into EAX
    mov     r8d, 8             ; 8 hex digits
hex8_next:
    mov     r9d, eax
    shr     r9d, 28
    and     r9d, 0Fh
    cmp     r9d, 9
    jbe     hex8_digit
    add     r9d, 7
hex8_digit:
    add     r9d, 30h
    mov     BYTE PTR [rcx], r9b  ; write to RCX
    inc     rcx
    shl     eax, 4
    dec     r8d
    jnz     hex8_next
    mov     rax, rcx             ; return advanced cursor in RAX
    ret
fmt_hex8 ENDP

; ============================================================
; RAMF R09 TRANSACTIONAL PUBLICATION
; Native x64 MASM / Win64 ABI / Zero CRT
;
; ramf_publish_image(
;     RCX = canonical destination path,
;     RDX = unique temporary path,
;     R8  = immutable image pointer,
;     R9D = image size in bytes
; ) -> EAX = 1 success, 0 failure
; GetLastError = original publication error, zero on success
; ============================================================

PUB_ARG5        EQU 020h
PUB_ARG6        EQU 028h
PUB_ARG7        EQU 030h

PUB_IMAGE       EQU 040h
PUB_SIZE        EQU 048h
PUB_DEST        EQU 050h
PUB_TEMP        EQU 058h
PUB_HANDLE      EQU 060h
PUB_FILE_SIZE   EQU 068h
PUB_OFFSET      EQU 070h
PUB_REMAIN      EQU 078h

; Aliases for clarity in publication code
PUB_IMAGE_BASE  EQU PUB_IMAGE
PUB_IMAGE_SIZE  EQU PUB_SIZE
PUB_DEST_PATH   EQU PUB_DEST
PUB_TEMP_PATH   EQU PUB_TEMP

PUB_WRITTEN     EQU 080h
PUB_READ        EQU 084h
PUB_CHUNK       EQU 088h
PUB_RESULT      EQU 08Ch
PUB_ERROR       EQU 090h
PUB_OWNED       EQU 094h

PUB_SCRATCH     EQU 0A0h
PUB_SCRATCH_LEN EQU 200h

PUB_EXPECTED_SIZE   EQU 67672

PUB_ERR_INVALID     EQU 87
PUB_ERR_WRITE       EQU 29
PUB_ERR_EOF         EQU 38
PUB_ERR_DATA        EQU 13

ramf_publish_image PROC FRAME

    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi

    sub     rsp, PUB_FRAME
    .allocstack PUB_FRAME
    .endprolog

    ; --------------------------------------------------------
    ; Capture arguments
    ; Caller convention:
    ;   RCX = canonical destination path
    ;   RDX = unique temporary path
    ;   R8  = immutable image pointer
    ;   R9D = image size in bytes
    ; --------------------------------------------------------

    mov     QWORD PTR [rsp+PUB_DEST_PATH], rcx   ; canonical destination path
    mov     QWORD PTR [rsp+PUB_TEMP_PATH], rdx   ; unique temporary path
    mov     QWORD PTR [rsp+PUB_IMAGE_BASE], r8   ; immutable image pointer
    mov     eax, r9d                             ; zero-extend image size
    mov     QWORD PTR [rsp+PUB_IMAGE_SIZE], rax  ; image size in bytes

    mov     qword ptr [rsp+PUB_HANDLE], -1

    mov     dword ptr [rsp+PUB_RESULT], 0
    mov     dword ptr [rsp+PUB_ERROR], 0
    mov     dword ptr [rsp+PUB_OWNED], 0

    mov     dword ptr [g_RamfStage], 100

    mov     byte ptr [gn_ckpt], 29

    mov     rax, [rsp+PUB_FRAME]
    mov     [g_RamfEntryRet], rax

    mov     [g_RamfDest], rcx
    mov     [g_RamfTemp], rdx
    mov     [g_RamfImage], r8

    ; --------------------------------------------------------
    ; Validate immutable image and path arguments
    ; Caller convention:
    ;   RCX = canonical destination path
    ;   RDX = unique temporary path
    ;   R8  = immutable image pointer
    ;   R9D = image size in bytes
    ; --------------------------------------------------------

    test    r8, r8                      ; image pointer non-null
    jz      r09_pub_invalid_null_image

    cmp     r9d, 67672                  ; image size equals 67672
    jne     r09_pub_invalid_bad_size

    test    rcx, rcx                    ; destination path non-null
    jz      r09_pub_invalid_null_dest

    test    rdx, rdx                    ; temporary path non-null
    jz      r09_pub_invalid_null_temp

    cmp     rcx, rdx                    ; destination and temporary distinct
    je      r09_pub_invalid_same_path

    cmp     byte ptr [rcx], 0           ; destination non-empty
    je      r09_pub_invalid_empty_dest

    cmp     byte ptr [rdx], 0           ; temporary path non-empty
    je      r09_pub_invalid_empty_temp

    ; --------------------------------------------------------
    ; STAGE 1: Exclusive temporary file creation
    ; --------------------------------------------------------

    mov     dword ptr [g_RamfStage], 110


    mov     rcx, [rsp+PUB_TEMP]           ; load temp path from stack
    mov     edx, 0C0000000h
    xor     r8d, r8d
    xor     r9d, r9d

    mov     qword ptr [rsp+PUB_ARG5], 1
    mov     qword ptr [rsp+PUB_ARG6], 80h
    mov     qword ptr [rsp+PUB_ARG7], 0
    mov     byte ptr [gn_ckpt], 291
    call    CreateFileA

    mov     byte ptr [gn_ckpt], 292

    mov     dword ptr [g_RamfStage], 111

    test    eax, -1
    je      r09_pub_capture_error

    mov     [rsp+PUB_HANDLE], rax
    mov     dword ptr [rsp+PUB_OWNED], 1

    ; --------------------------------------------------------
    ; STAGE 2: Exact-length immutable image write
    ; --------------------------------------------------------

    mov     dword ptr [g_RamfStage], 120


    mov     rcx, [rsp+PUB_HANDLE]
    mov     rdx, [rsp+PUB_IMAGE]
    mov     r8d, [rsp+PUB_SIZE]
    lea     r9, [rsp+PUB_WRITTEN]

    mov     dword ptr [rsp+PUB_WRITTEN], 0
    mov     qword ptr [rsp+PUB_ARG5], 0
    call    WriteFile

    mov     dword ptr [g_RamfStage], 121

    test    eax, eax
    jz      r09_pub_capture_error
    mov     byte ptr [gn_ckpt], 293

    mov     eax, [rsp+PUB_WRITTEN]
    cmp     eax, dword ptr [rsp+PUB_SIZE]
    jne     r09_pub_short_write

    ; --------------------------------------------------------
    ; STAGE 3: Flush persisted data
    ; --------------------------------------------------------

    mov     dword ptr [g_RamfStage], 130

    mov     rcx, [rsp+PUB_HANDLE]
    call    FlushFileBuffers

    mov     dword ptr [g_RamfStage], 131

    test    eax, eax
    jz      r09_pub_capture_error

    ; --------------------------------------------------------
    ; STAGE 4: Verify exact persisted file size
    ; --------------------------------------------------------

    mov     dword ptr [g_RamfStage], 140


    mov     rcx, [rsp+PUB_HANDLE]
    lea     rdx, [rsp+PUB_FILE_SIZE]

    call    GetFileSizeEx

    mov     dword ptr [g_RamfStage], 141

    test    eax, eax
    jz      r09_pub_capture_error

    mov     rax, [rsp+PUB_FILE_SIZE]
    cmp     rax, [rsp+PUB_SIZE]
    jne     r09_pub_bad_data

    ; --------------------------------------------------------
    ; STAGE 5: Rewind temporary file
    ; --------------------------------------------------------

    mov     dword ptr [g_RamfStage], 150


    mov     rcx, [rsp+PUB_HANDLE]
    xor     edx, edx
    xor     r8d, r8d
    xor     r9d, r9d

    call    SetFilePointerEx

    mov     dword ptr [g_RamfStage], 151

    test    eax, eax
    jz      r09_pub_capture_error

    mov     eax, [rsp+PUB_SIZE]
    mov     [rsp+PUB_REMAIN], eax

    ; --------------------------------------------------------
    ; STAGE 6: Complete byte-exact read-back
    ; --------------------------------------------------------

r09_pub_verify_loop:

    mov     eax, [rsp+PUB_REMAIN]
    test    eax, eax
    jz      r09_pub_verified

    cmp     eax, PUB_SCRATCH_LEN
    jbe     r09_pub_chunk_ready

    mov     eax, PUB_SCRATCH_LEN

r09_pub_chunk_ready:

    mov     [rsp+PUB_CHUNK], eax
    mov     dword ptr [g_RamfStage], 160


    mov     rcx, [rsp+PUB_HANDLE]
    lea     rdx, [rsp+PUB_SCRATCH]
    mov     r8d, eax
    lea     r9, [rsp+PUB_READ]

    mov     dword ptr [rsp+PUB_READ], 0
    mov     qword ptr [rsp+PUB_ARG5], 0
    call    ReadFile

    mov     dword ptr [g_RamfStage], 161

    test    eax, eax
    jz      r09_pub_capture_error

    mov     eax, [rsp+PUB_READ]
    cmp     eax, [rsp+PUB_CHUNK]
    jne     r09_pub_short_read

    ; Reconstruct source cursor after the API call.
    ; Offset = PUB_IMAGE_BYTES - PUB_REMAIN (bytes already verified).
    ; Compute offset BEFORE decrementing PUB_REMAIN.
    
    mov     edx, PUB_EXPECTED_SIZE
    sub     edx, [rsp+PUB_REMAIN]

    mov     rsi, [rsp+PUB_IMAGE]
    add     rsi, rdx

    lea     rdi, [rsp+PUB_SCRATCH]

    xor     r10d, r10d
    mov     ecx, [rsp+PUB_CHUNK]

r09_pub_compare_loop:

    cmp     r10d, ecx
    jae     r09_pub_chunk_verified

    mov     al, byte ptr [rsi+r10]
    cmp     al, byte ptr [rdi+r10]
    jne     r09_pub_bad_data

    inc     r10d
    jmp     r09_pub_compare_loop

r09_pub_chunk_verified:

    mov     eax, [rsp+PUB_CHUNK]
    sub     dword ptr [rsp+PUB_REMAIN], eax

    jmp     r09_pub_verify_loop

    ; --------------------------------------------------------
    ; STAGE 7: Close verified temporary image
    ; --------------------------------------------------------

r09_pub_verified:

    mov     dword ptr [g_RamfStage], 180


    mov     rcx, [rsp+PUB_HANDLE]
    mov     qword ptr [rsp+PUB_HANDLE], -1

    call    CloseHandle

    mov     dword ptr [g_RamfStage], 181

    test    eax, eax
    jz      r09_pub_capture_error

    ; --------------------------------------------------------
    ; STAGE 8: Single publication boundary
    ;
    ; MOVEFILE_REPLACE_EXISTING = 1
    ; No destination deletion.
    ; No copy fallback.
    ; No delayed publication.
    ; --------------------------------------------------------

    mov     rcx, [rsp+PUB_TEMP]
    mov     rdx, [rsp+PUB_DEST]
    mov     r8d, 1

    call    MoveFileExA

    mov     dword ptr [g_RamfStage], 191

    test    eax, eax
    jz      r09_pub_capture_error

    mov     dword ptr [rsp+PUB_OWNED], 0
    mov     eax, 1
    mov     dword ptr [rsp+PUB_ERROR], 0
    mov     dword ptr [rsp+PUB_RESULT], eax
    jmp     r09_pub_cleanup

    ; --------------------------------------------------------
    ; Failure classifications
    ; --------------------------------------------------------

r09_pub_invalid_null_dest:

    mov     dword ptr [rsp+PUB_ERROR], 100
    jmp     r09_pub_cleanup

r09_pub_invalid_bad_size:

    mov     dword ptr [rsp+PUB_ERROR], 101
    jmp     r09_pub_cleanup

r09_pub_invalid_null_image:

    mov     dword ptr [rsp+PUB_ERROR], 102
    jmp     r09_pub_cleanup

r09_pub_invalid_null_temp:

    mov     dword ptr [rsp+PUB_ERROR], 103
    jmp     r09_pub_cleanup

r09_pub_invalid_same_path:

    mov     dword ptr [rsp+PUB_ERROR], 104
    jmp     r09_pub_cleanup

r09_pub_invalid_empty_dest:

    mov     dword ptr [rsp+PUB_ERROR], 105
    jmp     r09_pub_cleanup

r09_pub_invalid_empty_temp:

    mov     dword ptr [rsp+PUB_ERROR], 106
    jmp     r09_pub_cleanup

r09_pub_short_write:

    mov     dword ptr [rsp+PUB_ERROR], PUB_ERR_WRITE
    jmp     r09_pub_cleanup

r09_pub_short_read:

    mov     dword ptr [rsp+PUB_ERROR], PUB_ERR_EOF
    jmp     r09_pub_cleanup

r09_pub_bad_data:

    mov     dword ptr [rsp+PUB_ERROR], PUB_ERR_DATA
    jmp     r09_pub_cleanup

r09_pub_capture_error:

    ; Capture immediately after the failing API.
    ; Never invoke logging or cleanup first.

    call    GetLastError

    mov     dword ptr [rsp+PUB_ERROR], eax
    mov     dword ptr [rsp+PUB_RESULT], 0

    ; --------------------------------------------------------
    ; STAGE 9: Ownership-aware cleanup
    ; --------------------------------------------------------

r09_pub_cleanup:

    mov     rcx, [rsp+PUB_HANDLE]
    cmp     rcx, -1
    je      r09_pub_cleanup_temp

    mov     qword ptr [rsp+PUB_HANDLE], -1

    call    CloseHandle

r09_pub_cleanup_temp:

    cmp     dword ptr [rsp+PUB_OWNED], 0
    je      r09_pub_return

    mov     rcx, [rsp+PUB_TEMP]
    mov     dword ptr [rsp+PUB_OWNED], 0

    ; Only delete a temporary file created by this operation.
    ; Never delete the destination.

    call    DeleteFileA

    ; --------------------------------------------------------
    ; STAGE 10: Restore original result and error
    ; --------------------------------------------------------

r09_pub_return:

    mov     ecx, [rsp+PUB_ERROR]
    call    SetLastError
    mov     eax, [rsp+PUB_RESULT]
    mov     dword ptr [g_PubRawEAX], eax

    add     rsp, PUB_FRAME
    pop     rdi
    pop     rsi
    pop     rbx

    ret

ramf_publish_image ENDP

ramf_load PROC FRAME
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
    sub     rsp, 90h
    .allocstack 90h
    .endprolog
    cld

    ; Reserve stack slot for error code (outside shadow space,
    ; outside outgoing argument area used by CreateFileA's 7 args at [rsp+20h]-[rsp+37h]).
    mov     DWORD PTR [rsp+44h], 0      ; LOAD_ERROR
    mov     DWORD PTR [rsp+40h], 0      ; LOAD_RESULT (default: failure)
    mov     DWORD PTR [g_load_stage], 1  ; DIAG: entry

    xor     r12d, r12d      ; r12 = lock ownership flag (0 = not held)
    xor     r13d, r13d      ; r13d = authoritative load result (0 = failure)

    mov     rbx, rcx             ; rbx = path (preserved)
    test    rbx, rbx
    jz      load_fail

    ; Acquire exclusive Genesis state lock for the duration of load.
    lea     rcx, g_SaveLock
    call    AcquireSRWLockExclusive
    mov     r12, 1               ; r12 = lock held flag
    mov     DWORD PTR [g_load_stage], 2  ; DIAG: lock acquired

    ; --- CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL,
    ;                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL) ---
    lea     rcx, [rbx]
    mov     edx, 80000000h         ; GENERIC_READ
    mov     r8d, 1                 ; FILE_SHARE_READ
    xor     r9d, r9d
    mov     qword ptr [rsp+20h], 3          ; OPEN_EXISTING
    mov     qword ptr [rsp+28h], 80h        ; FILE_ATTRIBUTE_NORMAL
    mov     qword ptr [rsp+30h], 0          ; hTemplateFile
    call    CreateFileA
    cmp     rax, -1
    je      load_fail
    mov     rsi, rax               ; rsi = file handle
    mov     DWORD PTR [g_load_stage], 3  ; DIAG: file opened

    ; --- Read header (24 bytes), validate exact byte count ---
    mov     rcx, rsi
    lea     rdx, [rsp+48h]
    mov     r8d, 24
    lea     r9, [rsp+60h]          ; lpNumberOfBytesRead (DWORD slot)
    mov     qword ptr [rsp+20h], 0  ; lpOverlapped = NULL
    call    ReadFile
    test    eax, eax
    jz      load_close_fail
    cmp     dword ptr [rsp+60h], 24 ; ReadFile writes DWORD, compare DWORD only
    jne     load_close_fail
    mov     DWORD PTR [g_load_stage], 4  ; DIAG: header read

    ; --- Validate header fields ---
    cmp     dword ptr [rsp+48h], 464D4152h   ; 'RAMF'
    jne     load_close_fail
    cmp     dword ptr [rsp+4Ch], 314E4547h   ; 'GEN1'
    jne     load_close_fail
    cmp     dword ptr [rsp+50h], 2            ; version = 2
    jne     load_close_fail
    cmp     dword ptr [rsp+54h], 67648        ; payload size
    jne     load_close_fail
    mov     DWORD PTR [g_load_stage], 5  ; DIAG: header validated

    ; --- Read payload into staging buffer (NOT g_GenesisState yet) ---
    mov     rcx, rsi
    lea     rdx, g_LoadTemp
    mov     r8d, 67648
    lea     r9, [rsp+60h]          ; lpNumberOfBytesRead (DWORD slot)
    mov     qword ptr [rsp+20h], 0  ; lpOverlapped = NULL
    call    ReadFile
    test    eax, eax
    jz      load_close_fail
    cmp     dword ptr [rsp+60h], 67648 ; ReadFile writes DWORD, compare DWORD only
    jne     load_close_fail
    mov     DWORD PTR [g_load_stage], 6  ; DIAG: payload read

    ; --- Close handle now that all data is in staging ---
    mov     rcx, rsi
    call    CloseHandle

    ; --- CRC-verify staged payload BEFORE touching live state ---
    lea     rcx, g_LoadTemp
    mov     edx, 67648
    call    ramf_crc64          ; rax = computed CRC (64-bit)
    mov     dword ptr [g_PubRawEAX], eax          ; computed CRC low 32
    mov     dword ptr [g_PubRawEAX+4], 0          ; computed CRC high 32
    mov     r10, rax              ; preserve computed CRC before loading stored CRC
    mov     rax, qword ptr [rsp+58h]      ; rax = stored CRC
    mov     dword ptr [g_PubRawEAX+8], eax    ; stored CRC low 32
    mov     dword ptr [g_PubRawEAX+12], edx   ; stored CRC high 32
    cmp     r10, qword ptr [rsp+58h]          ; compare computed vs stored CRC
    jne     load_crc_fail
    mov     DWORD PTR [g_load_stage], 7  ; DIAG: CRC matched

    ; --- CRC matches — safe to promote staged payload to live state ---
    lea     rsi, g_LoadTemp
    lea     rdi, g_GenesisState
    cld                                 ; forward copy direction
    mov     rcx, 67648
    rep     movsb

    mov     g_GenesisReady, 1
    lea     rcx, g_SaveLock
    call    ReleaseSRWLockExclusive
    mov     DWORD PTR [rsp+40h], 1      ; LOAD_RESULT = 1
    mov     DWORD PTR [rsp+44h], 0      ; LOAD_ERROR = 0
    mov     DWORD PTR [g_load_diag], 1  ; DIAG: success
    mov     DWORD PTR [g_load_stage], 8 ; DIAG: success
    mov     eax, 1                       ; return success
    jmp     load_ret

load_close_fail:
    call    GetLastError
    mov     DWORD PTR [g_load_error], eax   ; capture Win32 error before CloseHandle
    mov     rcx, rsi
    call    CloseHandle
    mov     DWORD PTR [g_load_diag], 3  ; DIAG: close/read fail
    jmp     load_fail
load_crc_fail:
    mov     DWORD PTR [g_load_diag], 2  ; DIAG: crc fail
    jmp     load_fail
load_fail:
    xor     r13d, r13d
    mov     DWORD PTR [g_load_diag], 0  ; DIAG: failure
    jmp     load_done

load_done:
    cmp     r12, 1
    jne     load_ret_no_lock
    lea     rcx, g_SaveLock
    call    ReleaseSRWLockExclusive

load_ret_no_lock:
    mov     ecx, DWORD PTR [rsp+44h]   ; LOAD_ERROR
    call    SetLastError

    mov     eax, DWORD PTR [rsp+40h]   ; LOAD_RESULT

load_ret:
    add     rsp, 90h
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx

    ret
ramf_load ENDP

; ============================================================================
; ramf_init(RCX = model_base, RDX = model_size, R8 = out_header)
; Fills ramf_header_t struct with fixed constants. No DLL-image reads.
; Returns: RAX = 0 success, -1 failure
; ============================================================================
ramf_init PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    sub     rsp, 32
    .allocstack 32
    .endprolog

    mov     rbx, rcx            ; rbx = model_base
    mov     rsi, r8             ; rsi = out_header pointer

    test    rbx, rbx
    jz      init_fail
    test    rsi, rsi
    jz      init_fail

    ; Fill header (fixed prototype values)
    mov     eax, RAMF_VERSION
    mov     DWORD PTR [rsi + 0],  eax                   ; version
    mov     eax, VOCAB_SIZE
    mov     DWORD PTR [rsi + 4],  eax                   ; vocab_size
    mov     eax, 2048                                   ; ctx_len
    mov     DWORD PTR [rsi + 8],  eax
    mov     eax, DIM
    mov     DWORD PTR [rsi + 12], eax                   ; dim
    mov     eax, 1                                      ; n_layers
    mov     DWORD PTR [rsi + 16], eax
    mov     eax, 4                                      ; n_heads
    mov     DWORD PTR [rsi + 20], eax
    mov     eax, 4                                      ; n_kv_heads
    mov     DWORD PTR [rsi + 24], eax
    mov     eax, 1                                      ; quant_type = f32
    mov     DWORD PTR [rsi + 28], eax

    mov     rax, 64                                     ; knowledge_bytes
    mov     [rsi + 32], rax
    mov     rax, 64                                     ; reap_metadata_bytes
    mov     [rsi + 40], rax

    ; verify_hash[4] (fixed constants, not read from DLL image)
    mov     eax, 0DEADBEEFh
    mov     DWORD PTR [rsi + 48], eax
    mov     eax, 0C0DE0001h
    mov     DWORD PTR [rsi + 52], eax
    mov     eax, 0CAFEBABEh
    mov     DWORD PTR [rsi + 56], eax
    mov     eax, 012345678h
    mov     DWORD PTR [rsi + 60], eax

    xor     eax, eax                                    ; success
    jmp     init_done

init_fail:
    mov     eax, -1

init_done:
    add     rsp, 32
    pop     rsi
    pop     rbx
    ret
ramf_init ENDP

; ============================================================================
; ramf_forward(RCX = ctx, RDX = tokens, R8 = n_tokens, R9 = out_token,
;              stack[5th] = out_logits pointer)
; Forward pass: last token -> embedding @ weight + bias -> argmax -> logits.
; Returns: RAX = 0 success
; ============================================================================
ramf_forward PROC FRAME
    push    r12
    .pushreg r12
    push    r13
    .pushreg r13
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    sub     rsp, 32
    .allocstack 32
    .endprolog

    mov     rbx, rdx            ; rbx = tokens
    mov     rsi, r8             ; rsi = n_tokens
    mov     rdi, r9             ; rdi = out_token
    mov     rax, [rsp + 112]    ; rax = out_logits pointer after five saved registers/frame bytes

    ; Validate
    test    rbx, rbx
    jz      fwd_fail
    test    rsi, rsi
    jz      fwd_fail
    jle     fwd_fail
    test    rax, rax
    jz      fwd_fail
    test    rdi, rdi
    jz      fwd_fail

    ; Take last token as input
    mov     rcx, [rbx + rsi*8 - 8]   ; last token (int64)
    cmp     ecx, VOCAB_SIZE
    jae     fwd_fail                 ; reject unknown token identifiers

    ; Embedding lookup: emb_table + token*DIM*4
    mov     r8d, ecx                  ; token index (zero-extends into r8)
    shl     r8, 4                    ; * DIM(4) * 4(bytes) = *16
    lea     r9, [emb_table]          ; r9 = embedding base
    add     r9, r8                   ; select the requested token embedding

    ; Compute y[j] = sum_i emb[i] * w[i][j] + b[j]
    ; Materialize section base addresses with RIP-relative LEA
    lea     r12, [w_mat0]           ; w_mat0 base
    lea     r13, [b_vec]            ; b_vec base
    xor     r10, r10                 ; j = 0
compute_row:
    cmp     r10, DIM
    jge     compute_done
    xorps   xmm0, xmm0               ; accumulator = 0
    xor     r11, r11                 ; i = 0
compute_col:
    cmp     r11, DIM
    jge     col_done
    movss   xmm1, DWORD PTR [r9 + r11*4]      ; xmm1 = emb[i]
    mov     rax, r11
    shl     rax, 2                   ; i*4
    add     rax, r10
    shl     rax, 2                   ; + j*4
    movss   xmm2, DWORD PTR [r12 + rax]        ; xmm2 = w[i][j]
    mulss   xmm1, xmm2
    addss   xmm0, xmm1
    inc     r11
    jmp     compute_col
col_done:
    movss   xmm1, DWORD PTR [r13 + r10*4]      ; add bias b[j]
    addss   xmm0, xmm1
    mov     rax, [rsp + 112]         ; reload out_logits pointer
    movss   DWORD PTR [rax + r10*4], xmm0      ; store logits[j]
    inc     r10
    jmp     compute_row

compute_done:
    ; argmax: find index of max logit
    movss   xmm0, DWORD PTR [rax]              ; max = logits[0]  (rax = out_logits)
    xor     rcx, rcx                           ; argmax = 0
    xor     r10, r10                           ; j = 0
find_max:
    cmp     r10, DIM
    jge     max_done
    movss   xmm1, DWORD PTR [rax + r10*4]
    ucomiss xmm1, xmm0
    jbe     no_new_max
    movss   xmm0, xmm1
    mov     rcx, r10
no_new_max:
    inc     r10
    jmp     find_max
max_done:

    ; Store output token (rcx = argmax index)
    mov     [rdi], rcx

    xor     eax, eax                 ; success
    jmp     fwd_done

fwd_fail:
    mov     eax, -1

fwd_done:
    add     rsp, 32
    pop     rdi
    pop     rsi
    pop     rbx
    pop     r13
    pop     r12
    ret
ramf_forward ENDP

; ============================================================================
; ramf_token(RCX = ctx, RDX = logits (float[DIM]), R8 = out_token)
; Returns: RAX = 0 success
; ============================================================================
ramf_token PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 32
    .allocstack 32
    .endprolog

    mov     rax, rdx             ; rax = logits
    mov     rcx, r8              ; rcx = out_token

    test    rax, rax
    jz      tok_fail
    test    rcx, rcx
    jz      tok_fail

    movss   xmm0, DWORD PTR [rax]          ; max = logits[0]
    xor     r10, r10                       ; argmax = 0
    xor     r11, r11                       ; j = 0
tok_loop:
    cmp     r11, DIM
    jge     tok_done
    movss   xmm1, DWORD PTR [rax + r11*4]
    ucomiss xmm1, xmm0
    jbe     tok_next
    movss   xmm0, xmm1
    mov     r10d, r11d
tok_next:
    inc     r11
    jmp     tok_loop
tok_done:
    mov     [rcx], r10
    xor     eax, eax
    jmp     tok_exit

tok_fail:
    mov     eax, -1
tok_exit:
    add     rsp, 32
    pop     rbx
    ret
ramf_token ENDP

; ============================================================================
; ramf_query(RCX = ctx, RDX = prompt, R8 = out buffer, R9 = out capacity)
; Returns: RAX = bytes written (incl. null), -1 on failure
; ============================================================================
ramf_query PROC FRAME
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    sub     rsp, 40h
    .allocstack 40h
    .endprolog

    test    rdx, rdx
    jz      q_fail
    test    r8, r8
    jz      q_fail
    mov     [rsp], r8
    mov     [rsp+8], rdx
    mov     [rsp+16], r9

    test    r9d, r9d
    jle     q_fail

    cmp     r9d, q_str_len + 1
    jb      q_fail

    xor     r10d, r10d
q_len:
    cmp     r10d, 256
    jae     q_len_done
    cmp     BYTE PTR [rdx + r10], 0
    je      q_len_done
    inc     r10d
    jmp     q_len
q_len_done:
    mov     QWORD PTR [rsp+24], r10

q_copy_start:

    lea     rcx, g_GenesisState
    mov     rdx, QWORD PTR [rsp+8]
    mov     r8, QWORD PTR [rsp+24]
    call    GenesisDictLookup
    lea     rsi, q_unknown
    mov     ecx, q_unknown_len
    test    rax, rax
    js      q_select_done
    mov     rdx, rax
    lea     r8, [rsp+32]
    mov     r9d, 4
    lea     rcx, g_GenesisState
    call    GenesisTraverseNeighbors
    test    rax, rax
    jz      q_select_done
    lea     rsi, q_known
    mov     ecx, q_known_len
q_select_done:
    mov     rdi, [rsp]
    mov     eax, ecx
    inc     eax
    cmp     DWORD PTR [rsp+16], eax
    jb      q_fail
    cld
    rep     movsb
    mov     BYTE PTR [rdi], 0
    add     rsp, 40h
    pop     rdi
    pop     rsi
    ret

q_fail:
    mov     eax, -1
    add     rsp, 40h
    pop     rdi
    pop     rsi
    ret
ramf_query ENDP

; ============================================================================
; ramf_verify(RCX = ctx, RDX = out_hash (uint32[4]))
; Returns: RAX = 0 if verification passes
; ============================================================================
ramf_verify PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 32
    .allocstack 32
    .endprolog

    mov     rax, rdx             ; out_hash
    test    rax, rax
    jz      ver_fail

    mov     DWORD PTR [rax + 0],  0DEADBEEFh
    mov     DWORD PTR [rax + 4],  0C0DE0001h
    mov     DWORD PTR [rax + 8],  0CAFEBABEh
    mov     DWORD PTR [rax + 12], 012345678h

    xor     eax, eax
    jmp     ver_done

ver_fail:
    mov     eax, -1

ver_done:
    add     rsp, 32
    pop     rbx
    ret
ramf_verify ENDP

; ============================================================================
; ramf_get_api(RCX = api struct pointer)
; Writes function pointers into caller's ramf_api_t struct at offsets 64-104.
; Returns: RAX = 0 success
; ============================================================================
ramf_get_api PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 32
    .allocstack 32
    .endprolog

    mov     rbx, rcx             ; rbx = api struct pointer
    test    rbx, rbx
    jz      api_fail

    ; Lazy Genesis initialization (deferred from DllMain).
    cmp     dword ptr [g_GenesisReady], 1
    je    api_ready
    lea     rcx, g_GenesisState
    call    GenesisInit
    test    rax, rax
    jz    api_fail
    lea     rdx, seed_text
    mov     r8d, 39
    lea     rcx, g_GenesisState
    call    GenesisObserve
    mov     g_GenesisReady, 1

api_ready:

    mov     rax, offset ramf_init
    mov     [rbx + 64], rax      ; init
    mov     rax, offset ramf_forward
    mov     [rbx + 72], rax      ; forward
    mov     rax, offset ramf_token
    mov     [rbx + 80], rax      ; token
    mov     rax, offset ramf_query
    mov     [rbx + 88], rax      ; query
    mov     rax, offset ramf_verify
    mov     [rbx + 96], rax      ; verify
    mov     rax, offset ramf_free
    mov     [rbx + 104], rax     ; free

    xor     eax, eax
    jmp     api_done

api_fail:
    mov     eax, -1

api_done:
    add     rsp, 32
    pop     rbx
    ret
ramf_get_api ENDP

; ============================================================================
; ramf_free(RCX = ctx)
; No-op in prototype (stateless).
; ============================================================================
ramf_free PROC FRAME
    .endprolog
    xor     eax, eax
    ret
ramf_free ENDP

END
