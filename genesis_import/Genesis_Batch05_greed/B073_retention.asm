; RCX expected qword answers, RDX observed qword answers, R8 count; RAX exact match count
option casemap:none
.code
PUBLIC GreedRetention
GreedRetention PROC
 xor eax,eax
 xor r9d,r9d
loop1: cmp r9,r8
 jae done
 mov r10,[rcx+r9*8]
 cmp r10,[rdx+r9*8]
 jne next1
 inc rax
next1: inc r9
 jmp loop1
done: ret
GreedRetention ENDP
END
