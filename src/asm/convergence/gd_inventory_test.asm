; ============================================================================
; gd_inventory_test.asm — GD01-GD03 acceptance harness
; Tests inventory init, format classification, SHA-256 fingerprinting,
; duplicate detection, and shard grouping
; Windows x64 MASM, zero CRT, links against kernel32 only
; ============================================================================
OPTION CASEMAP:NONE

INCLUDE greed_inventory.inc

EXTERN gi_init:PROC
EXTERN gi_scan_root:PROC
EXTERN gi_register:PROC
EXTERN gi_classify_format:PROC
EXTERN gi_sha256_init:PROC
EXTERN gi_sha256_update:PROC
EXTERN gi_sha256_final:PROC
EXTERN gi_fingerprint_file:PROC
EXTERN gi_digest_equal:PROC
EXTERN gi_group_duplicates:PROC
EXTERN gi_group_shards:PROC
EXTERN gi_validate_shard_group:PROC

EXTERN ExitProcess:PROC
EXTERN CreateFileW:PROC
EXTERN WriteFile:PROC
EXTERN CloseHandle:PROC
EXTERN ReadFile:PROC

.data

ALIGN 8

; Test inventory
inventory GI_INVENTORY <>

; SHA-256 known-answer test vectors
; SHA-256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
empty_sha256 BYTE 0e3h,0b0h,0c4h,042h,098h,0fch,01ch,014h
             BYTE 09ah,0fbh,0f4h,0c8h,099h,06fh,0b9h,024h
             BYTE 027h,0aeh,041h,0e4h,064h,09bh,093h,04ch
             BYTE 0a4h,095h,099h,01bh,078h,052h,0b8h,055h

; SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
abc_sha256 BYTE 0bah,078h,016h,0bfh,08fh,01h,0cfh,0eah
             BYTE 041h,041h,040h,0deh,05dh,0aeh,022h,023h
             BYTE 0b0h,03h,061h,0a3h,096h,017h,07ah,09ch
             BYTE 0b4h,010h,0ffh,061h,0f2h,000h,015h,0adh   ; corrected 2026-12-26: NIST SHA-256("abc") ends f2 00 15 ad

; SHA-256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")
; = 248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1
abcd_sha256 BYTE 024h,08dh,06ah,061h,0d2h,06h,038h,0b8h
              BYTE 0e5h,0c0h,026h,093h,0ch,03eh,060h,039h
              BYTE 0a3h,03ch,0e4h,059h,064h,0ffh,021h,067h
              BYTE 0f6h,0ech,0edh,0d4h,019h,0dbh,06h,0c1h

; Test buffers
empty_input BYTE 0
abc_input   BYTE "abc"
abcd_input  BYTE "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"

; Computed digests
computed_digest BYTE 32 DUP(0)
computed_digest2 BYTE 32 DUP(0)

; SHA-256 context
sha_ctx GI_SHA256_CTX <>
sha_ctx2 GI_SHA256_CTX <>

; File handles and paths for real file tests
test_file_handle QWORD 0
test_file_path DW 't','e','s','t','_','f','i','l','e','.','b',0

; Counters
tests_passed QWORD 0
tests_failed QWORD 0

.code

; ============================================================================
; Helper: compare two 32-byte digests
; RCX = digest1, RDX = digest2
; RAX = 1 if equal
; ============================================================================
compare_digests PROC
    mov     rax, [rcx]
    xor     rax, [rdx]
    mov     r8, [rcx+8]
    xor     r8, [rdx+8]
    or      rax, r8
    mov     r8, [rcx+16]
    xor     r8, [rdx+16]
    or      rax, r8
    mov     r8, [rcx+24]
    xor     r8, [rdx+24]
    or      rax, r8
    test    rax, rax
    setz    al
    movzx   eax, al
    ret
compare_digests ENDP

; ============================================================================
; Test 1: Inventory initialization
; ============================================================================
test_inventory_init PROC

    lea     rcx, inventory
    call    gi_init

    cmp     eax, GI_OK
    jne     test_fail_1

    cmp     QWORD PTR [inventory].GI_INVENTORY.Version, 1
    jne     test_fail_1

    cmp     QWORD PTR [inventory].GI_INVENTORY.StructBytes, SIZEOF GI_INVENTORY
    jne     test_fail_1

    cmp     QWORD PTR [inventory].GI_INVENTORY.EntryCount, 0
    jne     test_fail_1

    ret

test_fail_1:

    xor     eax, eax
    ret

test_inventory_init ENDP

; ============================================================================
; Test 2: Format classification - GGUF
; ============================================================================
test_classify_gguf PROC

    ; Path: "model.gguf"
    lea     rcx, gguf_path
    call    gi_classify_format

    cmp     eax, GI_FORMAT_GGUF
    jne     test_fail_2

    ret

test_fail_2:

    xor     eax, eax
    ret

test_classify_gguf ENDP

; ============================================================================
; Test 3: Format classification - Safetensors
; ============================================================================
test_classify_safetensors PROC

    lea     rcx, safetensors_path
    call    gi_classify_format

    cmp     eax, GI_FORMAT_SAFETENSORS
    jne     test_fail_3

    ret

test_fail_3:

    xor     eax, eax
    ret

test_classify_safetensors ENDP

; ============================================================================
; Test 4: Format classification - BIN
; ============================================================================
test_classify_bin PROC

    lea     rcx, bin_path
    call    gi_classify_format

    cmp     eax, GI_FORMAT_BIN
    jne     test_fail_4

    ret

test_fail_4:

    xor     eax, eax
    ret

test_classify_bin ENDP

; ============================================================================
; Test 5: Format classification - Unknown
; ============================================================================
test_classify_unknown PROC

    lea     rcx, unknown_path
    call    gi_classify_format
    cmp     eax, GI_FORMAT_UNKNOWN   ; should be 0 for unknown
    jne     test_fail_5
    mov     eax, 1                   ; return non-zero on success
    ret

test_fail_5:

    xor     eax, eax                 ; return 0 on failure
    ret

test_classify_unknown ENDP

; ============================================================================
; Test 6: SHA-256 empty input
; ============================================================================
test_sha256_empty PROC

    lea     rcx, sha_ctx
    call    gi_sha256_init

    cmp     eax, GI_OK
    jne     test_fail_6

    ; Update with empty input (0 bytes)
    lea     rcx, sha_ctx
    xor     rdx, rdx
    xor     r8, r8
    call    gi_sha256_update

    ; Finalize
    lea     rcx, sha_ctx
    lea     rdx, computed_digest
    call    gi_sha256_final

    cmp     eax, GI_OK
    jne     test_fail_6

    ; Compare with known answer
    lea     rcx, computed_digest
    lea     rdx, empty_sha256
    call    compare_digests

    test    eax, eax
    jz      test_fail_6

    ret

test_fail_6:

    xor     eax, eax
    ret

test_sha256_empty ENDP

; ============================================================================
; Test 7: SHA-256 "abc" input
; ============================================================================
test_sha256_abc PROC

    lea     rcx, sha_ctx2
    call    gi_sha256_init

    cmp     eax, GI_OK
    jne     test_fail_7

    lea     rcx, sha_ctx2
    lea     rdx, abc_input
    mov     r8, 3
    call    gi_sha256_update

    lea     rcx, sha_ctx2
    lea     rdx, computed_digest2
    call    gi_sha256_final

    cmp     eax, GI_OK
    jne     test_fail_7

    lea     rcx, computed_digest2
    lea     rdx, abc_sha256
    call    compare_digests

    test    eax, eax
    jz      test_fail_7

    ret

test_fail_7:

    xor     eax, eax
    ret

test_sha256_abc ENDP

; ============================================================================
; Test 8: SHA-256 streaming chunks vs single update
; "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
; Split into 3 chunks and verify same digest
; ============================================================================
test_sha256_streaming PROC

    lea     rcx, sha_ctx
    call    gi_sha256_init

    cmp     eax, GI_OK
    jne     test_fail_8

    ; Chunk 1: first 20 bytes
    lea     rcx, sha_ctx
    lea     rdx, abcd_input
    mov     r8, 20
    call    gi_sha256_update

    ; Chunk 2: next 20 bytes
    lea     rcx, sha_ctx                ; repaired 2026-12-26: RCX is volatile and was clobbered by the previous update
    lea     rdx, [abcd_input+20]
    mov     r8, 20
    call    gi_sha256_update

    ; Chunk 3: remaining bytes
    lea     rcx, sha_ctx                ; repaired 2026-12-26: RCX is volatile and was clobbered by the previous update
    lea     rdx, [abcd_input+40]
    mov     r8, 50   ; total is 80 bytes, remaining 40... let me count
                    ; "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq" = 80 chars
                    ; Actually let me just use remaining
    mov     r8, 16                      ; repaired 2026-12-26: the NIST string is 56 bytes, so 16 remain after offset 40 (40 hashed 24 bytes past the string)
    call    gi_sha256_update

    lea     rcx, sha_ctx
    lea     rdx, computed_digest
    call    gi_sha256_final

    cmp     eax, GI_OK
    jne     test_fail_8

    lea     rcx, computed_digest
    lea     rdx, abcd_sha256
    call    compare_digests

    test    eax, eax
    jz      test_fail_8

    ret

test_fail_8:

    xor     eax, eax
    ret

test_sha256_streaming ENDP

; ============================================================================
; Test 9: SHA-256 different buffer sizes produce same digest
; ============================================================================
test_sha256_buffer_sizes PROC

    ; Single update of "abc"
    lea     rcx, sha_ctx
    call    gi_sha256_init

    lea     rcx, sha_ctx
    lea     rdx, abc_input
    mov     r8, 3
    call    gi_sha256_update

    lea     rcx, sha_ctx
    lea     rdx, computed_digest
    call    gi_sha256_final

    cmp     eax, GI_OK
    jne     test_fail_9

    ; Byte-by-byte update of "abc"
    lea     rcx, sha_ctx2
    call    gi_sha256_init

    lea     rcx, sha_ctx2
    lea     rdx, abc_input
    mov     r8, 1
    call    gi_sha256_update   ; 'a'

    lea     rdx, [abc_input+1]
    mov     r8, 1
    lea     rcx, sha_ctx2               ; repaired 2026-12-26: RCX is volatile and was clobbered by the previous update
    call    gi_sha256_update   ; 'b'

    lea     rdx, [abc_input+2]
    mov     r8, 1
    lea     rcx, sha_ctx2               ; repaired 2026-12-26: RCX is volatile and was clobbered by the previous update
    call    gi_sha256_update   ; 'c'

    lea     rcx, sha_ctx2
    lea     rdx, computed_digest2
    call    gi_sha256_final

    cmp     eax, GI_OK
    jne     test_fail_9

    ; Compare both digests
    lea     rcx, computed_digest
    lea     rdx, computed_digest2
    call    compare_digests

    test    eax, eax
    jz      test_fail_9

    ret

test_fail_9:

    xor     eax, eax
    ret

test_sha256_buffer_sizes ENDP

; ============================================================================
; Test 10: Digest equality - same digests
; ============================================================================
test_digest_equal PROC

    lea     rcx, abc_sha256
    lea     rdx, abc_sha256
    call    gi_digest_equal

    test    eax, eax
    jz      test_fail_10

    ret

test_fail_10:

    xor     eax, eax
    ret

test_digest_equal ENDP

; ============================================================================
; Test 11: Digest inequality - different digests
; ============================================================================
test_digest_not_equal PROC

    lea     rcx, abc_sha256
    lea     rdx, empty_sha256
    call    gi_digest_equal

    test    eax, eax
    jz      test_pass_11
    xor     eax, eax
    ret

test_pass_11:
    mov     eax, 1
    ret

test_fail_11:
    xor     eax, eax
    ret

test_digest_not_equal ENDP

; ============================================================================
; Test 12: Null digest rejection
; ============================================================================
test_digest_null PROC

    xor     rcx, rcx
    lea     rdx, abc_sha256
    call    gi_digest_equal

    test    eax, eax
    jz      null_reject1_ok    ; digest_equal must reject null rcx
    jmp     test_fail_12

null_reject1_ok:

    lea     rcx, abc_sha256
    xor     rdx, rdx
    call    gi_digest_equal

    test    eax, eax
    jz      null_reject2_ok    ; digest_equal must reject null rdx
    jmp     test_fail_12

null_reject2_ok:

    mov     eax, 1              ; both rejections correct → success
    ret

test_fail_12:
    xor     eax, eax
    ret

test_digest_null ENDP

; ============================================================================
; Test 13: Duplicate grouping
; ============================================================================
test_group_duplicates PROC

    lea     rcx, inventory
    call    gi_group_duplicates

    cmp     eax, GI_OK
    jne     test_fail_13

    ret

test_fail_13:

    xor     eax, eax
    ret

test_group_duplicates ENDP

; ============================================================================
; Test 14: Shard group validation
; ============================================================================
test_validate_shards PROC

    xor     rcx, rcx
    xor     rdx, rdx
    call    gi_validate_shard_group

    test    eax, eax
    jz      test_pass_14    ; null/invalid input → correctly rejected
    xor     eax, eax
    ret

test_pass_14:
    mov     eax, 1
    ret

test_fail_14:
    xor     eax, eax
    ret

test_validate_shards ENDP

; ============================================================================
; Test 15: Register file
; ============================================================================
test_register PROC

    lea     rcx, inventory
    lea     rdx, gguf_path
    mov     r8, 10                      ; char count of "model.gguf"
    xor     r9, r9                      ; unknown size
    call    gi_register

    cmp     eax, GI_OK
    jne     test_fail_15

    ret

test_fail_15:

    xor     eax, eax
    ret

test_register ENDP

; ============================================================================
; Main test entry
; ============================================================================

; ============================================================================
; Test 16/17 helper: fingerprint a real file and compare with the digest file
; produced independently by Get-FileHash.
; RCX = UTF-16 file path, RDX = UTF-16 expected-digest path
; RAX = 1 if the fingerprint equals the Get-FileHash digest
; ============================================================================
fp_check_file PROC
    push    rbx
    push    rsi
    push    rdi
    sub     rsp, 40h

    mov     rsi, rcx                    ; file path
    mov     rdi, rdx                    ; expected digest path

    ; CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, NORMAL, NULL)
    mov     rcx, rsi
    mov     edx, 80000000h
    mov     r8d, 1
    xor     r9d, r9d
    mov     QWORD PTR [rsp+20h], 3
    mov     QWORD PTR [rsp+28h], 80h
    mov     QWORD PTR [rsp+30h], 0
    call    CreateFileW
    cmp     rax, -1
    je      fp_check_fail
    mov     rbx, rax

    mov     rcx, rbx
    lea     rdx, fp_digest
    lea     r8, fp_read_buf
    mov     r9, 4096
    call    gi_fingerprint_file
    mov     rsi, rax                    ; save status

    mov     rcx, rbx
    call    CloseHandle

    cmp     rsi, GI_OK
    jne     fp_check_fail

    ; Read the independent Get-FileHash digest (32 raw bytes)
    mov     rcx, rdi
    mov     edx, 80000000h
    mov     r8d, 1
    xor     r9d, r9d
    mov     QWORD PTR [rsp+20h], 3
    mov     QWORD PTR [rsp+28h], 80h
    mov     QWORD PTR [rsp+30h], 0
    call    CreateFileW
    cmp     rax, -1
    je      fp_check_fail
    mov     rbx, rax

    mov     rcx, rbx
    lea     rdx, fp_expected
    mov     r8d, 32
    lea     r9, fp_bytes_read
    mov     QWORD PTR [rsp+20h], 0
    call    ReadFile
    mov     esi, eax
    mov     rcx, rbx
    call    CloseHandle
    test    esi, esi
    jz      fp_check_fail
    cmp     DWORD PTR fp_bytes_read, 32
    jne     fp_check_fail

    lea     rcx, fp_digest
    lea     rdx, fp_expected
    call    compare_digests
    jmp     fp_check_done

fp_check_fail:
    xor     eax, eax
fp_check_done:
    add     rsp, 40h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
fp_check_file ENDP

; Test 16: fingerprint a small real temp file, expected digest from Get-FileHash
test_fingerprint_small PROC
    sub     rsp, 28h
    lea     rcx, fp_small_path
    lea     rdx, fp_small_sha
    call    fp_check_file
    add     rsp, 28h
    ret
test_fingerprint_small ENDP

; Test 17: fingerprint a 0-length real file, expected digest from Get-FileHash
test_fingerprint_empty PROC
    sub     rsp, 28h
    lea     rcx, fp_empty_path
    lea     rdx, fp_empty_sha
    call    fp_check_file
    add     rsp, 28h
    ret
test_fingerprint_empty ENDP

PUBLIC gd_inventory_entry

.code

gd_inventory_entry PROC

    sub     rsp, 28h

    ; Test 1: Inventory init
    call    test_inventory_init
    test    eax, eax
    jz      fail_1
    inc     tests_passed
    jmp     next_2

fail_1:
    inc     tests_failed
    mov     ecx, 1
    jmp     finish

next_2:
    ; Test 2: Classify GGUF
    call    test_classify_gguf
    test    eax, eax
    jz      fail_2
    inc     tests_passed
    jmp     next_3

fail_2:
    inc     tests_failed
    mov     ecx, 2
    jmp     finish

next_3:
    ; Test 3: Classify Safetensors
    call    test_classify_safetensors
    test    eax, eax
    jz      fail_3
    inc     tests_passed
    jmp     next_4

fail_3:
    inc     tests_failed
    mov     ecx, 3
    jmp     finish

next_4:
    ; Test 4: Classify BIN
    call    test_classify_bin
    test    eax, eax
    jz      fail_4
    inc     tests_passed
    jmp     next_5

fail_4:
    inc     tests_failed
    mov     ecx, 4
    jmp     finish

next_5:
    ; Test 5: Classify Unknown
    call    test_classify_unknown
    test    eax, eax
    jz      fail_5
    inc     tests_passed
    jmp     next_6

fail_5:
    inc     tests_failed
    mov     ecx, 5
    jmp     finish

next_6:
    ; Test 6: SHA-256 empty
    call    test_sha256_empty
    test    eax, eax
    jz      fail_6
    inc     tests_passed
    jmp     next_7

fail_6:
    inc     tests_failed
    mov     ecx, 6
    jmp     finish

next_7:
    ; Test 7: SHA-256 abc
    call    test_sha256_abc
    test    eax, eax
    jz      fail_7
    inc     tests_passed
    jmp     next_8

fail_7:
    inc     tests_failed
    mov     ecx, 7
    jmp     finish

next_8:
    ; Test 8: SHA-256 streaming chunks
    call    test_sha256_streaming
    test    eax, eax
    jz      fail_8
    inc     tests_passed
    jmp     next_9

fail_8:
    inc     tests_failed
    mov     ecx, 8
    jmp     finish

next_9:
    ; Test 9: SHA-256 buffer sizes
    call    test_sha256_buffer_sizes
    test    eax, eax
    jz      fail_9
    inc     tests_passed
    jmp     next_10

fail_9:
    inc     tests_failed
    mov     ecx, 9
    jmp     finish
next_10:
    ; Test 10: Digest equality
    call    test_digest_equal
    test    eax, eax
    jz      fail_10
    inc     tests_passed
    jmp     next_11

fail_10:
    inc     tests_failed
    mov     ecx, 10
    jmp     finish

next_11:
    ; Test 11: Digest not equal
    call    test_digest_not_equal
    test    eax, eax
    jz      fail_11
    inc     tests_passed
    jmp     next_12

fail_11:
    inc     tests_failed
    mov     ecx, 11
    jmp     finish

next_12:
    ; Test 12: Null digest rejection
    call    test_digest_null
    test    eax, eax
    jz      fail_12
    inc     tests_passed
    jmp     next_13

fail_12:
    inc     tests_failed
    mov     ecx, 12
    jmp     finish

next_13:
    ; Test 13: Duplicate grouping
    call    test_group_duplicates
    test    eax, eax
    jz      fail_13
    inc     tests_passed
    jmp     next_14

fail_13:
    inc     tests_failed
    mov     ecx, 13
    jmp     finish

next_14:
    ; Test 14: Shard validation
    call    test_validate_shards
    test    eax, eax
    jz      fail_14
    inc     tests_passed
    jmp     next_15

fail_14:
    inc     tests_failed
    mov     ecx, 14
    jmp     finish

next_15:
    ; Test 15: Register file
    call    test_register
    test    eax, eax
    jz      fail_15
    inc     tests_passed
    jmp     next_16

fail_15:
    inc     tests_failed
    mov     ecx, 15

next_16:
    ; Test 16: gi_fingerprint_file on a small real file vs Get-FileHash
    call    test_fingerprint_small
    test    eax, eax
    jz      fail_16
    inc     tests_passed
    jmp     next_17

fail_16:
    inc     tests_failed
    mov     ecx, 16
    jmp     finish

next_17:
    ; Test 17: gi_fingerprint_file on a 0-length real file vs Get-FileHash
    call    test_fingerprint_empty
    test    eax, eax
    jz      fail_17
    inc     tests_passed
    jmp     all_passed

fail_17:
    inc     tests_failed
    mov     ecx, 17
    jmp     finish

finish:

    ; All tests done
    cmp     tests_failed, 0
    je      all_passed

    jmp     exit_now

all_passed:

    xor     ecx, ecx

exit_now:

    call    ExitProcess

gd_inventory_entry ENDP

; ============================================================================
; Test path strings (UTF-16)
; ============================================================================

.data?

.data

ALIGN 2

gguf_path      DW 'm','o','d','e','l','.','g','g','u','f',0
safetensors_path DW 'm','o','d','e','l','.','s','a','f','e','t','e','n','s','o','r','s',0
bin_path       DW 'm','o','d','e','l','.','b','i','n',0
unknown_path   DW 'm','o','d','e','l','.','t','x','t',0

; Real fingerprint fixtures. Expected digests are raw 32-byte files written by Get-FileHash.
fp_small_path DW 'E',':','\','r','a','w','r','x','d','-','n','u','-','a','u','d','i','t','\','f','p','_','c','a','s','e','\','s','m','a','l','l','.','b','i','n',0
fp_small_sha  DW 'E',':','\','r','a','w','r','x','d','-','n','u','-','a','u','d','i','t','\','f','p','_','c','a','s','e','\','s','m','a','l','l','.','s','h','a',0
fp_empty_path DW 'E',':','\','r','a','w','r','x','d','-','n','u','-','a','u','d','i','t','\','f','p','_','c','a','s','e','\','e','m','p','t','y','.','b','i','n',0
fp_empty_sha  DW 'E',':','\','r','a','w','r','x','d','-','n','u','-','a','u','d','i','t','\','f','p','_','c','a','s','e','\','e','m','p','t','y','.','s','h','a',0
fp_read_buf   BYTE 4096 DUP(0)
fp_digest     BYTE 32 DUP(0)
fp_expected   BYTE 32 DUP(0)
fp_bytes_read DWORD 0

END



