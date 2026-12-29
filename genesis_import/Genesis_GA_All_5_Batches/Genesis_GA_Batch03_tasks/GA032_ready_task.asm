OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA032_ready_task
; RCX array of QWORD prerequisite masks, RDX count, R8 completed mask; RAX first ready index or -1
Genesis_GA032_ready_task PROC
xor eax,eax
not r8
scan: cmp rax,rdx
jae absent
test QWORD PTR [rcx+rax*8],r8
jz done
inc rax
jmp scan
absent: mov rax,-1
done:
ret
Genesis_GA032_ready_task ENDP
END
