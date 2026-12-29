; B22 bounded zero-CRT proposal parser. Standalone until harness certification.
INCLUDE genesis_g19.inc
EXTERN ExitProcess:PROC
.CONST
fmtKey DB 'FORMAT'
fmtVal DB 'GENESIS_PROPOSAL_V1'
checkKey DB 'CHECK_ID'
typeKey DB 'VALUE_TYPE'
uintVal DB 'UINT64'
endKey DB 'END'
.CODE

ParseU64Strict PROC FRAME
    .ENDPROLOG
    xor rax,rax
    test edx,edx
    jz bad
@@: movzx r10d,BYTE PTR [rcx]
    sub r10d,'0'
    cmp r10d,9
    ja bad
    mov r11,rax
    imul rax,10
    jc ovf
    add rax,r10
    jc ovf
    inc rcx
    dec edx
    jnz @B
    mov [r8],rax
    xor eax,eax
    ret
bad: mov eax,PROP_ERR_BAD_VALUE
    ret
ovf: mov eax,PROP_ERR_OVERFLOW
    ret
ParseU64Strict ENDP

; RCX=buffer, EDX=length, R8=proposal*, returns PROP_*.
PUBLIC GenesisParseProposal
GenesisParseProposal PROC FRAME
    push rbx
    .PUSHREG rbx
    push rsi
    .PUSHREG rsi
    push rdi
    .PUSHREG rdi
    push r12
    .PUSHREG r12
    push r13
    .PUSHREG r13
    push r14
    .PUSHREG r14
    push r15
    .PUSHREG r15
    sub rsp,38h
    .ALLOCSTACK 38h
    .ENDPROLOG
    test rcx,rcx
    jz fail_bounds
    test r8,r8
    jz fail_bounds
    test edx,edx
    jz fail_bounds
    cmp edx,PROP_MAX_BYTES
    ja fail_bounds
    mov rsi,rcx
    lea rdi,[rcx+rdx]
    mov rbx,r8
    xor eax,eax
    mov ecx,SIZEOF GENESIS_PROPOSAL
    mov rdx,rbx
    rep stosb
    mov DWORD PTR [rbx].GENESIS_PROPOSAL.check_id,INVALID_ID
    mov DWORD PTR [rsp+20h],0

next_line:
    cmp rsi,rdi
    jae fail_no_end
    mov r10,rsi
find_eq:
    cmp r10,rdi
    jae fail_syntax
    cmp BYTE PTR [r10],'='
    je got_eq
    cmp BYTE PTR [r10],0Ah
    je fail_syntax
    inc r10
    jmp find_eq
got_eq:
    mov r11,r10
    sub r11,rsi
    inc r10
    mov r12,r10
find_end:
    cmp r10,rdi
    jae line_end
    cmp BYTE PTR [r10],0Ah
    je line_end
    inc r10
    jmp find_end
line_end:
    mov r13,r10
    sub r13,r12
    mov r14,rsi
    cmp r11,6
    jne not_format
    lea r8,fmtKey
    mov r9d,6
    call key_equal
    test eax,eax
    jz not_format
    test DWORD PTR [rsp+20h],1
    jnz fail_dup
    or DWORD PTR [rsp+20h],1
    lea rcx,fmtVal
    mov rdx,r12
    mov r8,r13
    mov r9d,19
    call val_equal
    test eax,eax
    jz fail_syntax
    cmp DWORD PTR [rsp+20h],1
    jne fail_syntax
    jmp advance
not_format:
    test DWORD PTR [rsp+20h],1
    jz fail_syntax
    mov rcx,rsi
    mov rdx,r11
    lea r8,checkKey
    mov r9d,8
    call key_equal
    test eax,eax
    jz not_check
    test DWORD PTR [rsp+20h],2
    jnz fail_dup
    or DWORD PTR [rsp+20h],2
    mov rcx,r12
    mov edx,r13d
    lea r8,[rsp+28h]
    call ParseU64Strict
    test eax,eax
    jnz parser_done
    mov rax,[rsp+28h]
    test rax,rax
    jz fail_bad
    cmp rax,CHK_MAX
    ja fail_bad
    mov DWORD PTR [rbx].GENESIS_PROPOSAL.check_id,eax
    jmp advance
not_check:
    mov rcx,rsi
    mov rdx,r11
    lea r8,typeKey
    mov r9d,9
    call key_equal
    test eax,eax
    jz not_type
    test DWORD PTR [rsp+20h],4
    jnz fail_dup
    or DWORD PTR [rsp+20h],4
    lea rcx,uintVal
    mov rdx,r12
    mov r8,r13
    mov r9d,6
    call val_equal
    test eax,eax
    jz fail_bad
    mov DWORD PTR [rbx].GENESIS_PROPOSAL.value_type,PROP_VALTYPE_UINT64
    jmp advance
not_type:
    mov rcx,rsi
    mov rdx,r11
    lea r8,endKey
    mov r9d,3
    call key_equal
    test eax,eax
    jz fail_unknown
    test DWORD PTR [rsp+20h],8
    jnz fail_dup
    or DWORD PTR [rsp+20h],8
    cmp r13d,1
    jne fail_bad
    cmp BYTE PTR [r12],'1'
    jne fail_bad
    test DWORD PTR [rsp+20h],7
    jnz fail_missing
    jmp parser_ok
advance:
    mov rsi,r10
    cmp rsi,rdi
    jae next_line
    inc rsi
    jmp next_line
parser_ok: xor eax,eax
    jmp parser_done
fail_bounds: mov eax,PROP_ERR_BOUNDS
    jmp parser_done
fail_syntax: mov eax,PROP_ERR_SYNTAX
    jmp parser_done
fail_unknown: mov eax,PROP_ERR_UNKNOWN_KEY
    jmp parser_done
fail_dup: mov eax,PROP_ERR_DUP_KEY
    jmp parser_done
fail_bad: mov eax,PROP_ERR_BAD_VALUE
    jmp parser_done
fail_missing: mov eax,PROP_ERR_MISSING_REQ
    jmp parser_done
fail_no_end: mov eax,PROP_ERR_NO_END
parser_done:
    add rsp,38h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
GenesisParseProposal ENDP

key_equal PROC FRAME
    .ENDPROLOG
    cmp rdx,r9
    jne no
@@: test rdx,rdx
    jz yes
    mov al,[rcx]
    cmp al,[r8]
    jne no
    inc rcx
    inc r8
    dec rdx
    jmp @B
yes: mov eax,1
    ret
no: xor eax,eax
    ret
key_equal ENDP

val_equal PROC FRAME
    .ENDPROLOG
    cmp r8,r9
    jne val_no
    test r8,r8
    jz val_yes
val_loop:
    mov al,[rcx]
    cmp al,[rdx]
    jne val_no
    inc rcx
    inc rdx
    dec r8
    jnz val_loop
val_yes:
    mov eax,1
    ret
val_no:
    xor eax,eax
    ret
val_equal ENDP
END
