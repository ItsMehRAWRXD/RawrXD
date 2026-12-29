EXTERN gl_init:PROC
EXTERN gl_validate:PROC
EXTERN gl_teach:PROC
EXTERN gl_parse:PROC
EXTERN ExitProcess:PROC

GL_BYTES       EQU 6160
GL_TEACHBYTES  EQU 84
GL_PARSEBYTES  EQU 84
GL_TN          EQU 0
GL_TI          EQU 4
GL_TP          EQU 8
GL_TA          EQU 12
GL_TB          EQU 16
GL_TTOK        EQU 20
GL_PN          EQU 0
GL_PA1         EQU 4
GL_PE1         EQU 8
GL_PA2         EQU 12
GL_PE2         EQU 16
GL_PTOK        EQU 20
GL_ASSERT      EQU 2

.code

gl_selftest PROC FRAME

    push rbx
    .pushreg rbx

    sub rsp, 0F0h
    .allocstack 0F0h
    .endprolog

    mov rbx, rcx

    test rbx, rbx
    jz gls_bad

    ; Stage 1: Initialize empty model.

    mov edx, GL_BYTES

    mov rcx, rbx

    call gl_init

    cmp eax, 1
    jne gls_fail1

    ; Stage 2: Validate empty model.

    mov rcx, rbx
    mov edx, GL_BYTES

    call gl_validate

    cmp eax, 1
    jne gls_fail2

    ; Stage 3: Build and teach a training record.
    ; Record: "iris sees moss"
    ;   token_count = 3
    ;   intent      = GL_ASSERT (2)
    ;   predicate   = 3  ("sees")
    ;   subject     = 1  ("iris")
    ;   object      = 2  ("moss")
    ;   tokens      = [1, 3, 2]

    lea rdx, [rsp + 20h]          ; teaching descriptor on stack

    mov DWORD PTR [rdx + GL_TN],  3
    mov DWORD PTR [rdx + GL_TI],  GL_ASSERT
    mov DWORD PTR [rdx + GL_TP],  3
    mov DWORD PTR [rdx + GL_TA],  1
    mov DWORD PTR [rdx + GL_TB],  2
    mov DWORD PTR [rdx + GL_TTOK + 0], 1
    mov DWORD PTR [rdx + GL_TTOK + 4], 3
    mov DWORD PTR [rdx + GL_TTOK + 8], 2

    mov rcx, rbx
    mov r8d, GL_TEACHBYTES

    call gl_teach

    cmp eax, 1
    jne gls_fail3

    ; Stage 4: Validate model after teaching.

    mov rcx, rbx
    mov edx, GL_BYTES

    call gl_validate

    cmp eax, 1
    jne gls_fail4

    ; Stage 5: Parse a matching utterance.
    ; Request: "iris sees moss"
    ;   token_count = 3
    ;   aliases     = 0, 0
    ;   entities    = 0, 0
    ;   tokens      = [1, 3, 2]

    lea rdx, [rsp + 80h]          ; parse request on stack

    mov DWORD PTR [rdx + GL_PN],  3
    mov DWORD PTR [rdx + GL_PA1], 0
    mov DWORD PTR [rdx + GL_PE1], 0
    mov DWORD PTR [rdx + GL_PA2], 0
    mov DWORD PTR [rdx + GL_PE2], 0
    mov DWORD PTR [rdx + GL_PTOK + 0], 1
    mov DWORD PTR [rdx + GL_PTOK + 4], 3
    mov DWORD PTR [rdx + GL_PTOK + 8], 2

    lea r8, [rsp + 0E0h]          ; parse result on stack

    mov rcx, rbx
    mov r9d, GL_PARSEBYTES

    call gl_parse

    cmp eax, 1
    jne gls_fail5

    ; Verify parse result: intent=ASSERT(2), pred=3, subject=1, object=2

    cmp DWORD PTR [rsp + 0E0h + 0], 2
    jne gls_fail5

    cmp DWORD PTR [rsp + 0E0h + 4], 3
    jne gls_fail5

    cmp DWORD PTR [rsp + 0E0h + 8], 1
    jne gls_fail5

    cmp DWORD PTR [rsp + 0E0h + 12], 2
    jne gls_fail5

    ; Stage 6: Teach a second distinct pattern.
    ; Record: "moss sees iris"
    ;   token_count = 3
    ;   intent      = GL_ASSERT (2)
    ;   predicate   = 3  ("sees")
    ;   subject     = 2  ("moss")
    ;   object      = 1  ("iris")
    ;   tokens      = [2, 3, 1]

    lea rdx, [rsp + 20h]

    mov DWORD PTR [rdx + GL_TN],  3
    mov DWORD PTR [rdx + GL_TI],  GL_ASSERT
    mov DWORD PTR [rdx + GL_TP],  3
    mov DWORD PTR [rdx + GL_TA],  2
    mov DWORD PTR [rdx + GL_TB],  1
    mov DWORD PTR [rdx + GL_TTOK + 0], 2
    mov DWORD PTR [rdx + GL_TTOK + 4], 3
    mov DWORD PTR [rdx + GL_TTOK + 8], 1

    mov rcx, rbx
    mov r8d, GL_TEACHBYTES

    call gl_teach

    cmp eax, 1
    jne gls_fail6

    ; Stage 7: Parse "moss sees iris" against both patterns.

    lea rdx, [rsp + 80h]

    mov DWORD PTR [rdx + GL_PN],  3
    mov DWORD PTR [rdx + GL_PA1], 0
    mov DWORD PTR [rdx + GL_PE1], 0
    mov DWORD PTR [rdx + GL_PA2], 0
    mov DWORD PTR [rdx + GL_PE2], 0
    mov DWORD PTR [rdx + GL_PTOK + 0], 2
    mov DWORD PTR [rdx + GL_PTOK + 4], 3
    mov DWORD PTR [rdx + GL_PTOK + 8], 1

    lea r8, [rsp + 0E0h]

    mov rcx, rbx
    mov r9d, GL_PARSEBYTES

    call gl_parse

    cmp eax, 1
    jne gls_fail7

    cmp DWORD PTR [rsp + 0E0h + 8], 2
    jne gls_fail7

    cmp DWORD PTR [rsp + 0E0h + 12], 1
    jne gls_fail7

    ; Stage 8: Parse with invalid predicate should fail.
    ; Use predicate 0 which is not GL_ASSERT or GL_QUERY.

    lea rdx, [rsp + 80h]

    mov DWORD PTR [rdx + GL_PN],  3
    mov DWORD PTR [rdx + GL_PA1], 0
    mov DWORD PTR [rdx + GL_PE1], 0
    mov DWORD PTR [rdx + GL_PA2], 0
    mov DWORD PTR [rdx + GL_PE2], 0
    mov DWORD PTR [rdx + GL_PTOK + 0], 1
    mov DWORD PTR [rdx + GL_PTOK + 4], 0
    mov DWORD PTR [rdx + GL_PTOK + 8], 2

    lea r8, [rsp + 0E0h]

    mov rcx, rbx
    mov r9d, GL_PARSEBYTES

    call gl_parse

    test eax, eax
    jz gls_fail8

    xor eax, eax
    jmp gls_done

gls_fail1:
    mov eax, 1
    jmp gls_done

gls_fail2:
    mov eax, 2
    jmp gls_done

gls_fail3:
    mov eax, 3
    jmp gls_done

gls_fail4:
    mov eax, 4
    jmp gls_done

gls_fail5:
    mov eax, 5
    jmp gls_done

gls_fail6:
    mov eax, 6
    jmp gls_done

gls_fail7:
    mov eax, 7
    jmp gls_done

gls_fail8:
    mov eax, 8
    jmp gls_done

gls_bad:

    mov eax, -1

gls_done:

    add rsp, 0F0h
    pop rbx
    ret

gl_selftest ENDP

END
