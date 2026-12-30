option casemap:none
include genesis_skill.inc
; genesis_skill_ramf.asm - versioned, checksummed skill snapshots.
; Header (32 bytes): "GSKILLS1", DWORD version, DWORD count,
; DWORD payload bytes, DWORD reserved, QWORD FNV-1a of header[0..24) + payload.
EXTERN CreateFileW:PROC, ReadFile:PROC, WriteFile:PROC, CloseHandle:PROC
EXTERN FlushFileBuffers:PROC, MoveFileExW:PROC, DeleteFileW:PROC
EXTERN GetCurrentProcessId:PROC, VirtualAlloc:PROC, VirtualFree:PROC
EXTERN SkillHash:PROC, SkillRegister:PROC, SkillLookup:PROC
PUBLIC SkillRamfSave, SkillRamfLoad

REG_BYTES EQU 8+SKILL_MAX*SKILL_SIZE
FILE_MAX EQU 32+SKILL_MAX*SKILL_SIZE
; Scratch: file image, staging registry, temporary path.
S_REG EQU FILE_MAX+64
S_PATH EQU S_REG+REG_BYTES
S_TOTAL EQU S_PATH+4096*2
MAGIC EQU 31534C4C494B5347h

.code
; RCX = image. RAX = checksum.
ramf_sum PROC
    mov r10, rcx
    mov rax, 0CBF29CE484222325h
    mov r9, 100000001B3h
    mov edx, 24
    call ramf_mix
    lea rcx, [r10+32]
    mov edx, [r10+16]
    call ramf_mix
    ret
ramf_sum ENDP
ramf_mix PROC
rm_loop:
    test edx, edx
    jz rm_done
    movzx r8d, byte ptr [rcx]
    xor rax, r8
    imul rax, r9
    inc rcx
    dec edx
    jmp rm_loop
rm_done:
    ret
ramf_mix ENDP

ramf_alloc PROC
    sub rsp, 28h
    xor ecx, ecx
    mov edx, S_TOTAL
    mov r8d, 3000h
    mov r9d, 4
    call VirtualAlloc
    add rsp, 28h
    ret
ramf_alloc ENDP
ramf_free PROC
    sub rsp, 28h
    xor edx, edx
    mov r8d, 8000h
    call VirtualFree
    add rsp, 28h
    ret
ramf_free ENDP

; SkillRamfSave: RCX = registry, RDX = wide path. RAX = 1 saved, 0 failed.
SkillRamfSave PROC
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15
    sub rsp, 40h
    mov r12, rcx
    mov r13, rdx
    xor r15d, r15d
    test r12, r12
    jz ss_out
    test r13, r13
    jz ss_out
    cmp dword ptr [r12], SKILL_MAX
    ja ss_out
    call ramf_alloc
    test rax, rax
    jz ss_out
    mov rbx, rax
    mov rax, MAGIC
    mov [rbx], rax
    mov dword ptr [rbx+8], 1
    mov eax, [r12]
    mov [rbx+12], eax
    shl eax, 7
    mov [rbx+16], eax
    mov ecx, eax
    lea rsi, [r12+8]
    lea rdi, [rbx+32]
    rep movsb
    mov rcx, rbx
    call ramf_sum
    mov [rbx+24], rax
    ; Temporary file beside the target, unique per process.
    lea rdi, [rbx+S_PATH]
    xor ecx, ecx
ss_copy:
    movzx eax, word ptr [r13+rcx*2]
    test eax, eax
    jz ss_suffix
    mov [rdi+rcx*2], ax
    inc ecx
    cmp ecx, 4000
    jb ss_copy
    jmp ss_free
ss_suffix:
    lea rdi, [rdi+rcx*2]
    call GetCurrentProcessId
    mov r8d, eax
    mov word ptr [rdi], '.'
    add rdi, 2
    mov ecx, 8
ss_hex:
    rol r8d, 4
    mov eax, r8d
    and eax, 0Fh
    add eax, 'a'
    mov [rdi], ax
    add rdi, 2
    dec ecx
    jnz ss_hex
    mov dword ptr [rdi], 0074002Eh
    mov dword ptr [rdi+4], 0070006Dh
    mov word ptr [rdi+8], 0
    lea rcx, [rbx+S_PATH]
    mov edx, 40000000h
    xor r8d, r8d
    xor r9d, r9d
    mov qword ptr [rsp+20h], 2
    mov qword ptr [rsp+28h], 80h
    mov qword ptr [rsp+30h], 0
    call CreateFileW
    cmp rax, -1
    je ss_free
    mov r14, rax
    mov rcx, r14
    mov rdx, rbx
    mov r8d, [rbx+16]
    add r8d, 32
    lea r9, [rsp+38h]
    mov qword ptr [rsp+20h], 0
    call WriteFile
    mov esi, eax
    mov rcx, r14
    call FlushFileBuffers
    and esi, eax
    mov rcx, r14
    call CloseHandle
    and esi, eax
    jz ss_drop
    mov eax, [rbx+16]
    add eax, 32
    cmp eax, [rsp+38h]
    jne ss_drop
    lea rcx, [rbx+S_PATH]
    mov rdx, r13
    mov r8d, 9                      ; REPLACE_EXISTING | WRITE_THROUGH
    call MoveFileExW
    test eax, eax
    jz ss_drop
    mov r15d, 1
    jmp ss_free
ss_drop:
    lea rcx, [rbx+S_PATH]
    call DeleteFileW
ss_free:
    mov rcx, rbx
    call ramf_free
ss_out:
    mov eax, r15d
    add rsp, 40h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
SkillRamfSave ENDP

; SkillRamfLoad: RCX = registry, RDX = wide path.
; RAX = 1 loaded, 0 unreadable, 2 corrupt. Live state changes only on success.
SkillRamfLoad PROC
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15
    sub rsp, 40h
    mov r12, rcx
    mov r13, rdx
    xor r15d, r15d
    test r12, r12
    jz ld_out
    test r13, r13
    jz ld_out
    call ramf_alloc
    test rax, rax
    jz ld_out
    mov rbx, rax
    mov rcx, r13
    mov edx, 80000000h
    mov r8d, 1
    xor r9d, r9d
    mov qword ptr [rsp+20h], 3
    mov qword ptr [rsp+28h], 80h
    mov qword ptr [rsp+30h], 0
    call CreateFileW
    cmp rax, -1
    je ld_free
    mov r14, rax
    mov rcx, r14
    mov rdx, rbx
    mov r8d, FILE_MAX+1
    lea r9, [rsp+38h]
    mov qword ptr [rsp+20h], 0
    call ReadFile
    mov esi, eax
    mov rcx, r14
    call CloseHandle
    test esi, esi
    jz ld_free
    mov r15d, 2
    mov esi, [rsp+38h]
    cmp esi, 32
    jb ld_free
    mov rax, MAGIC
    cmp [rbx], rax
    jne ld_free
    cmp dword ptr [rbx+8], 1
    jne ld_free
    cmp dword ptr [rbx+20], 0
    jne ld_free
    mov eax, [rbx+12]
    cmp eax, SKILL_MAX
    ja ld_free
    shl eax, 7
    cmp eax, [rbx+16]
    jne ld_free
    add eax, 32
    cmp eax, esi
    jne ld_free
    mov rcx, rbx
    call ramf_sum
    cmp rax, [rbx+24]
    jne ld_free
    ; Rebuild every entry through the registry validator, then require the
    ; stored bytes to match the canonical form exactly.
    xor r13d, r13d
ld_entry:
    cmp r13d, [rbx+12]
    jae ld_commit
    mov r14d, r13d
    shl r14d, 7
    lea r14, [rbx+r14+32]
    cmp byte ptr [r14+31], 0
    jne ld_free
    lea rcx, [rbx+S_REG]
    mov rdx, r14
    call SkillLookup
    test rax, rax
    jnz ld_free
    lea rcx, [rbx+S_REG]
    mov rdx, r14
    lea r8, [r14+SK_PROG]
    movzx r9d, word ptr [r14+SK_ARGC]
    call SkillRegister
    cmp eax, 1
    jne ld_free
    mov eax, r13d
    shl eax, 7
    lea rdi, [rbx+rax+S_REG+8]
    mov rsi, r14
    mov ecx, SKILL_SIZE/8
    repe cmpsq
    jne ld_free
    inc r13d
    jmp ld_entry
ld_commit:
    lea rsi, [rbx+S_REG]
    mov rdi, r12
    mov ecx, REG_BYTES/8
    rep movsq
    mov r15d, 1
ld_free:
    mov rcx, rbx
    call ramf_free
ld_out:
    mov eax, r15d
    add rsp, 40h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
SkillRamfLoad ENDP
END
