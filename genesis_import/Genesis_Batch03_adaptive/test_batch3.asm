option casemap:none
EXTERN G3_EvidenceUpdate:PROC
EXTERN G3_Counterexample:PROC
EXTERN G3_SelectCandidate:PROC
EXTERN G3_RelationJoin:PROC
EXTERN G3_ComposeUnary:PROC
EXTERN ExitProcess:PROC
.data
counts dq 0,0
a dq 4,8,9
b dq 4,7,9
pairs dd 1,2,2,3
.code
inc_one PROC
 lea rax,[rcx+1]
 ret
inc_one ENDP
double_it PROC
 lea rax,[rcx+rcx]
 ret
double_it ENDP
main PROC FRAME
 sub rsp,28h
 .allocstack 28h
 .endprolog
 lea rcx,counts
 mov edx,1
 call G3_EvidenceUpdate
 cmp eax,1
 jne fail
 cmp qword ptr [counts],1
 jne fail
 lea rcx,a
 lea rdx,b
 mov r8d,3
 call G3_Counterexample
 cmp rax,1
 jne fail
 lea rcx,a
 mov edx,3
 call G3_SelectCandidate
 cmp rax,2
 jne fail
 lea rcx,pairs
 mov edx,2
 mov r8d,1
 mov r9d,3
 call G3_RelationJoin
 cmp eax,1
 jne fail
 lea rcx,inc_one
 lea rdx,double_it
 mov r8d,4
 call G3_ComposeUnary
 cmp rax,10
 jne fail
 xor ecx,ecx
 jmp quit
fail:
 mov ecx,1
quit:
 call ExitProcess
 int 3
main ENDP
END
