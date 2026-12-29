; RCX=QWORD score array, RDX=count, R8=index, R9=penalty. Returns 1 on saturating subtraction, 0 invalid.
option casemap:none
.code
PUBLIC G3_Revise
G3_Revise PROC
 xor eax,eax
 cmp r8,rdx
 jae done
 mov r10,[rcx+r8*8]
 sub r10,r9
 jnc store
 xor r10d,r10d
store:
 mov [rcx+r8*8],r10
 mov eax,1
done:
 ret
G3_Revise ENDP
END
