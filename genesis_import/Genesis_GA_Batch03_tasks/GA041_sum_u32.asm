OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA041_sum_u32
; RCX DWORD array, RDX count; RAX sum or UINT64_MAX on overflow
Genesis_GA041_sum_u32 PROC
xor eax,eax
xor r8d,r8d
scan: cmp r8,rdx
jae done
mov r9d,[rcx+r8*4]
add rax,r9
jc overflowed
inc r8
jmp scan
overflowed: mov rax,-1
done:
ret
Genesis_GA041_sum_u32 ENDP
END
