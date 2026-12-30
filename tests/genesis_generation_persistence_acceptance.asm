OPTION CASEMAP:NONE
INCLUDE genesis_g19.inc

EXTERN Genesis_Create:PROC
EXTERN Genesis_Destroy:PROC
EXTERN Genesis_Save:PROC
EXTERN Genesis_Load:PROC
EXTERN Genesis_Generation:PROC
EXTERN Genesis_AdvanceGeneration:PROC
EXTERN ExitProcess:PROC
EXTERN CreateFileW:PROC
EXTERN SetFilePointer:PROC
EXTERN WriteFile:PROC
EXTERN CloseHandle:PROC

GENERIC_WRITE       EQU 40000000h
OPEN_EXISTING       EQU 3
FILE_ATTRIBUTE_NORMAL EQU 80h
FILE_BEGIN          EQU 0
INVALID_HANDLE_VALUE EQU -1

.const
state_path DW 'g','c','0','2','_','g','e','n','e','r','a','t','i','o','n','.','r','a','m','f',0

.data
ALIGN 8
ctx_a GENESIS_CTX <>
ctx_b GENESIS_CTX <>
ctx_guard_a DQ 1122334455667788h
ctx_guard_b DQ 8877665544332211h

.code

fail PROC
    and rsp, -16
    sub rsp, 20h
    mov ecx, eax
    call ExitProcess
fail ENDP

PUBLIC mainCRTStartup
mainCRTStartup PROC
    sub rsp, 58h

    lea rcx, ctx_a
    call Genesis_Create
    test eax, eax
    jnz bad_create_a

    lea rcx, ctx_a
    call Genesis_Generation
    cmp rax, 0
    jne bad_initial

    lea rcx, ctx_a
    call Genesis_AdvanceGeneration
    cmp eax, 1
    jne bad_advance
    lea rcx, ctx_a
    call Genesis_Generation
    cmp rax, 1
    jne bad_advance

    lea rcx, ctx_a
    lea rdx, state_path
    call Genesis_Save
    test eax, eax
    jnz bad_save

    lea rcx, ctx_b
    call Genesis_Create
    test eax, eax
    jnz bad_create_b
    lea rcx, ctx_b
    lea rdx, state_path
    call Genesis_Load
    test eax, eax
    jnz bad_load
    lea rcx, ctx_b
    call Genesis_Generation
    cmp rax, 1
    jne bad_roundtrip

    ; Corrupt the persisted generation byte.  The loader must reject the
    ; resulting checksum mismatch and leave the live generation unchanged.
    mov rcx, OFFSET state_path
    mov edx, GENERIC_WRITE
    xor r8d, r8d
    xor r9d, r9d
    mov DWORD PTR [rsp+20h], OPEN_EXISTING
    mov DWORD PTR [rsp+28h], FILE_ATTRIBUTE_NORMAL
    mov QWORD PTR [rsp+30h], 0
    call CreateFileW
    cmp rax, INVALID_HANDLE_VALUE
    je bad_corrupt_open
    mov rbx, rax
    mov rcx, rbx
    mov edx, 38h
    xor r8d, r8d
    mov r9d, FILE_BEGIN
    call SetFilePointer
    cmp eax, 38h
    jne bad_corrupt_seek
    mov BYTE PTR [rsp+38h], 0
    mov rcx, rbx
    lea rdx, [rsp+38h]
    mov r8d, 1
    lea r9, [rsp+40h]
    mov QWORD PTR [rsp+20h], 0
    call WriteFile
    test eax, eax
    jz bad_corrupt_write
    mov rcx, rbx
    call CloseHandle

    lea rcx, ctx_b
    lea rdx, state_path
    call Genesis_Load
    test eax, eax
    jz bad_corrupt_accepted
    lea rcx, ctx_b
    call Genesis_Generation
    cmp rax, 1
    jne bad_failed_load_mutated

    ; Overflow is rejected without mutating the generation.
    mov rax, -1
    mov QWORD PTR [ctx_b].GENESIS_CTX.authoritative_generation, rax
    lea rcx, ctx_b
    call Genesis_AdvanceGeneration
    test eax, eax
    jnz bad_overflow
    lea rcx, ctx_b
    call Genesis_Generation
    cmp rax, -1
    jne bad_overflow_state

    ; A zero-generation snapshot must never be accepted.  The loader's
    ; candidate validation is exercised against the real persisted file.
    mov QWORD PTR [ctx_b].GENESIS_CTX.authoritative_generation, 1
    lea rcx, ctx_b
    lea rdx, state_path
    call Genesis_Load
    test eax, eax
    jz bad_zero_not_rejected
    lea rcx, ctx_b
    call Genesis_Generation
    cmp rax, 1
    jne bad_failed_load_mutated

    lea rcx, ctx_b
    call Genesis_Destroy
    lea rcx, ctx_a
    call Genesis_Destroy
    xor ecx, ecx
    call ExitProcess
    add rsp, 58h
    ret

bad_create_a: mov eax, 101
    jmp fail
bad_initial: mov eax, 102
    jmp fail
bad_advance: mov eax, 103
    jmp fail
bad_save: mov eax, 104
    jmp fail
bad_create_b: mov eax, 105
    jmp fail
bad_load: mov eax, 106
    jmp fail
bad_roundtrip: mov eax, 107
    jmp fail
bad_corrupt_open: mov eax, 108
    jmp fail
bad_corrupt_seek: mov eax, 109
    jmp fail
bad_corrupt_write: mov eax, 110
    jmp fail
bad_corrupt_accepted: mov eax, 111
    jmp fail
bad_overflow: mov eax, 112
    jmp fail
bad_overflow_state: mov eax, 113
    jmp fail
bad_zero_not_rejected: mov eax, 114
    jmp fail
bad_failed_load_mutated: mov eax, 115
    jmp fail
mainCRTStartup ENDP
END
