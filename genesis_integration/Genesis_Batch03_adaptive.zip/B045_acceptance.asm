; RCX=DWORD gate results, RDX=count. Returns 1 iff nonempty and all exactly 1.
option casemap:none
.code
PUBLIC G3_Acceptance
G3_Acceptance PROC
 xor eax,eax
 test rdx,rdx
 jz done
 xor r8d,r8d
scan:
 cmp r8,rdx
 jae yes
 cmp dword ptr [rcx+r8*4],1
 jne done
 inc r8
 jmp scan
yes:
 mov eax,1
done:
 ret
G3_Acceptance ENDP
END
