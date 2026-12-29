; RCX=QWORD score array, RDX=count. Returns earliest maximum index or UINT64_MAX if empty.
option casemap:none
.code
PUBLIC G3_SelectCandidate
G3_SelectCandidate PROC
 mov rax,-1
 test rdx,rdx
 jz done
 xor eax,eax
 mov r8,[rcx]
 mov r9,1
scan:
 cmp r9,rdx
 jae done
 mov r10,[rcx+r9*8]
 cmp r10,r8
 jbe skip
 mov r8,r10
 mov rax,r9
skip:
 inc r9
 jmp scan
done:
 ret
G3_SelectCandidate ENDP
END
