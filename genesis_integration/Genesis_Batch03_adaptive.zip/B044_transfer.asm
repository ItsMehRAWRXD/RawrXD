; RCX=DWORD source facts, RDX=count, R8=DWORD target facts, R9=count. Returns count of source entries present in target (duplicates count).
option casemap:none
.code
PUBLIC G3_TransferCount
G3_TransferCount PROC
 xor eax,eax
 xor r10d,r10d
outer:
 cmp r10,rdx
 jae done
 xor r11d,r11d
inner:
 cmp r11,r9
 jae nextouter
 movq xmm0,rax
 mov eax,[rcx+r10*4]
 cmp eax,[r8+r11*4]
 movq rax,xmm0
 je found
 inc r11
 jmp inner
found:
 inc rax
nextouter:
 inc r10
 jmp outer
done:
 ret
G3_TransferCount ENDP
END
