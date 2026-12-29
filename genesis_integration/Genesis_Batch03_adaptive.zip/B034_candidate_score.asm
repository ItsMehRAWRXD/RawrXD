; RCX/RDX=QWORD arrays, R8=count. Returns number of exact matches.
option casemap:none
.code
PUBLIC G3_CandidateScore
G3_CandidateScore PROC
 xor eax,eax
 xor r9d,r9d
scan:
 cmp r9,r8
 jae done
 mov r10,[rcx+r9*8]
 cmp r10,[rdx+r9*8]
 jne skip
 inc rax
skip:
 inc r9
 jmp scan
done:
 ret
G3_CandidateScore ENDP
END
