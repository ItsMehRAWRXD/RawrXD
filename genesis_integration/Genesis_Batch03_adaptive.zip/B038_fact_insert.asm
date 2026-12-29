; RCX=DWORD array, RDX=pointer to QWORD count, R8=capacity, R9D=fact. Returns 1 inserted, 2 duplicate, 0 invalid/full.
option casemap:none
.code
PUBLIC G3_FactInsert
G3_FactInsert PROC
 xor eax,eax
 test rdx,rdx
 jz done
 mov r10,[rdx]
 cmp r10,r8
 ja done
 xor r11d,r11d
scan:
 cmp r11,r10
 jae append
 cmp [rcx+r11*4],r9d
 je duplicate
 inc r11
 jmp scan
append:
 cmp r10,r8
 jae done
 mov [rcx+r10*4],r9d
 inc qword ptr [rdx]
 mov eax,1
 jmp done
duplicate:
 mov eax,2
done:
 ret
G3_FactInsert ENDP
END
