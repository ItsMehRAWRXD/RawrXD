; RCX=best score, RDX=runner-up score, R8=minimum score, R9=minimum margin. Returns 1 accept, 0 abstain.
option casemap:none
.code
PUBLIC G3_Abstain
G3_Abstain PROC
 xor eax,eax
 cmp rcx,r8
 jb done
 cmp rcx,rdx
 jbe done
 sub rcx,rdx
 cmp rcx,r9
 jb done
 mov eax,1
done:
 ret
G3_Abstain ENDP
END
