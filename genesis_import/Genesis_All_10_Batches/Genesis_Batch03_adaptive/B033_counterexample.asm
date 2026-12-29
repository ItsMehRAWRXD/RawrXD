; RCX/RDX=QWORD arrays, R8=count. Returns first differing index or UINT64_MAX.
option casemap:none
.code
PUBLIC G3_Counterexample
G3_Counterexample PROC
 xor eax,eax
scan:
 cmp rax,r8
 jae absent
 mov r9,[rcx+rax*8]
 cmp r9,[rdx+rax*8]
 jne done
 inc rax
 jmp scan
absent:
 mov rax,-1
done:
 ret
G3_Counterexample ENDP
END
