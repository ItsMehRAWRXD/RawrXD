; Test executable for creative property acquisition and lookup

OPTION CASEMAP:NONE

; Constants from genesis_g19.inc (local copies for test)
CREATIVE_PROP_COLOR EQU 1
CREATIVE_VALUE_RGBA32 EQU 1
GEN_ERR_CAPACITY EQU 7

EXTERN Genesis_CreativePropertyAcquire:PROC
EXTERN Genesis_CreativePropertyLookup:PROC
EXTERN Genesis_CreativePropertyResolveColor:PROC
EXTERN Genesis_CreativePropertyReset:PROC
EXTERN ExitProcess:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC

STD_OUTPUT_HANDLE EQU -11

.DATA
szPass DB "[PASS] ",0
szFail DB "[FAIL] ",0
szTest1 DB "Test1 Acquire pink: ",0
szTest2 DB "Test2 Lookup found: ",0
szTest3 DB "Test3 Resolve color: ",0
szTest4 DB "Test4 Fill arena 15: ",0
szTest5 DB "Test5 Capacity overflow: ",0
szTest6 DB "Test6 Lookup missing: ",0
szTest7 DB "Test7 Resolve missing: ",0
newline DB 13, 10

.CODE

; Print a null-terminated string to stdout. RCX=string ptr. Preserves RBX, RSI, RDI.
PrintStr PROC FRAME
    push rbx
    .PUSHREG rbx
    push rsi
    .PUSHREG rsi
    sub rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG
    mov rbx, rcx
    xor r8d, r8d
ps_len:
    cmp byte ptr [rbx + r8], 0
    je ps_write
    inc r8d
    jmp ps_len
ps_write:
    mov ecx, STD_OUTPUT_HANDLE
    call GetStdHandle
    cmp rax, -1
    je ps_done
    mov rcx, rax
    mov rdx, rbx
    mov r8d, r8d
    lea r9, [rsp + 20h]
    mov QWORD PTR [rsp + 20h], 0
    call WriteFile
ps_done:
    add rsp, 28h
    pop rsi
    pop rbx
    ret
PrintStr ENDP

; Print EAX as 8 hex digits + newline. Preserves all nonvolatile regs.
PrintHex32 PROC FRAME
    push rbx
    .PUSHREG rbx
    push rdi
    .PUSHREG rdi
    sub rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG
    mov rbx, rax
    lea rdi, [rsp + 32]
    mov ecx, 8
ph_loop:
    dec rcx
    mov rax, rbx
    and rax, 0Fh
    cmp al, 9
    jbe ph_digit
    add al, 7
ph_digit:
    add al, 30h
    mov [rdi + rcx], al
    shr rbx, 4
    test rcx, rcx
    jnz ph_loop
    mov ecx, STD_OUTPUT_HANDLE
    call GetStdHandle
    cmp rax, -1
    je ph_done
    mov rcx, rax
    lea rdx, [rsp + 32]
    mov r8d, 8
    lea r9, [rsp + 20h]
    mov QWORD PTR [rsp + 20h], 0
    call WriteFile
    ; newline
    mov ecx, STD_OUTPUT_HANDLE
    call GetStdHandle
    cmp rax, -1
    je ph_done
    mov rcx, rax
    lea rdx, [newline]
    mov r8d, 2
    lea r9, [rsp + 20h]
    mov QWORD PTR [rsp + 20h], 0
    call WriteFile
ph_done:
    add rsp, 28h
    pop rdi
    pop rbx
    ret
PrintHex32 ENDP

; Print status (EAX=1 pass, 0 fail) then test name (RCX). Then newline.
PrintTest PROC FRAME
    push rbx
    .PUSHREG rbx
    push rsi
    .PUSHREG rsi
    sub rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG
    mov rbx, rcx          ; rbx = test name (preserved across PrintStr calls)
    test eax, eax
    jz pt_fail
    lea rcx, szPass       ; status string -> RCX for PrintStr
    call PrintStr
    jmp pt_write_name
pt_fail:
    lea rcx, szFail       ; status string -> RCX for PrintStr
    call PrintStr
pt_write_name:
    mov rcx, rbx          ; restore test name -> RCX for PrintStr
    call PrintStr
    mov ecx, STD_OUTPUT_HANDLE
    call GetStdHandle
    cmp rax, -1
    je pt_done
    mov rcx, rax
    lea rdx, [newline]
    mov r8d, 2
    lea r9, [rsp + 20h]
    mov QWORD PTR [rsp + 20h], 0
    call WriteFile
pt_done:
    add rsp, 28h
    pop rsi
    pop rbx
    ret
PrintTest ENDP

mainCRTStartup PROC FRAME
    sub rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    ; Reset the property arena for a clean test state
    call Genesis_CreativePropertyReset

    ; Test 1: Acquire color property for entity 0
    mov ecx, 0
    mov edx, CREATIVE_PROP_COLOR
    mov r8d, CREATIVE_VALUE_RGBA32
    mov r9d, 00AD78EFh
    call Genesis_CreativePropertyAcquire
    test eax, eax
    jnz t1_fail
    mov eax, 1
    jmp t1_done
t1_fail:
    xor eax, eax
t1_done:
    lea rcx, szTest1
    call PrintTest

    ; Test 2: Lookup the acquired property
    mov ecx, 0
    mov edx, CREATIVE_PROP_COLOR
    call Genesis_CreativePropertyLookup
    test rax, rax
    jz t2_fail
    mov eax, 1
    jmp t2_done
t2_fail:
    xor eax, eax
t2_done:
    lea rcx, szTest2
    call PrintTest

    ; Test 3: Resolve color for entity 0 (CF=0 present, RAX=0x00AD78EF)
    mov ecx, 0
    call Genesis_CreativePropertyResolveColor
    jc t3_fail
    cmp eax, 00AD78EFh
    je t3_ok
t3_fail:
    xor eax, eax
    jmp t3_done
t3_ok:
    mov eax, 1
t3_done:
    lea rcx, szTest3
    call PrintTest

    ; Test 4: Acquire 15 more properties (arena total 16)
    mov ecx, 15
t4_loop:
    mov edx, CREATIVE_PROP_COLOR
    mov r8d, CREATIVE_VALUE_RGBA32
    mov r9d, 00FF0000h
    call Genesis_CreativePropertyAcquire
    test eax, eax
    jnz t4_fail
    dec ecx
    jnz t4_loop
    mov eax, 1
    jmp t4_done
t4_fail:
    xor eax, eax
t4_done:
    lea rcx, szTest4
    call PrintTest

    ; Test 5: 17th acquisition should fail with GEN_ERR_CAPACITY
    mov ecx, 99
    mov edx, CREATIVE_PROP_COLOR
    mov r8d, CREATIVE_VALUE_RGBA32
    mov r9d, 00FF0000h
    call Genesis_CreativePropertyAcquire
    cmp eax, GEN_ERR_CAPACITY
    je t5_ok
    xor eax, eax
    jmp t5_done
t5_ok:
    mov eax, 1
t5_done:
    lea rcx, szTest5
    call PrintTest

    ; Test 6: Lookup non-existent entity (should return zero)
    mov ecx, 999
    mov edx, CREATIVE_PROP_COLOR
    call Genesis_CreativePropertyLookup
    test rax, rax
    jz t6_ok
    xor eax, eax
    jmp t6_done
t6_ok:
    mov eax, 1
t6_done:
    lea rcx, szTest6
    call PrintTest

    ; Test 7: Resolve color for non-existent entity (CF=1 absent)
    mov ecx, 999
    call Genesis_CreativePropertyResolveColor
    jnc t7_fail
    mov eax, 1
    jmp t7_done
t7_fail:
    xor eax, eax
t7_done:
    lea rcx, szTest7
    call PrintTest

    ; Print overall result
    mov ecx, 0
    call ExitProcess

mainCRTStartup ENDP

END
