OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA031_task_missing
; RCX required mask, RDX completed mask; RAX missing mask
Genesis_GA031_task_missing PROC
mov rax, rdx
not rax
and rax, rcx
ret
Genesis_GA031_task_missing ENDP
END
