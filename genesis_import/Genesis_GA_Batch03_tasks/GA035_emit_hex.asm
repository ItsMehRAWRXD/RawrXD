OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA035_emit_hex
; RCX output buffer, RDX capacity, R8 unsigned value; writes 16 uppercase hex bytes, RAX length or 0
Genesis_GA035_emit_hex PROC
xor eax,eax
cmp rdx,16
jb done
mov r9d,16
next_digit: rol r8,4
mov r10b,r8b
and r10b,15
add r10b,48
cmp r10b,57
jbe store_digit
add r10b,7
store_digit: mov [rcx+rax],r10b
inc rax
dec r9d
jnz next_digit
done:
ret
Genesis_GA035_emit_hex ENDP
END
