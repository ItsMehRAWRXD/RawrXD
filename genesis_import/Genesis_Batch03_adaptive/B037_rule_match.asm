; RCX=DWORD array of required facts, RDX=count, R8=DWORD fact array, R9=count. Returns 1 iff all required facts present.
option casemap:none
.code
PUBLIC G3_RuleMatch
G3_RuleMatch PROC
 xor r10d,r10d
outer:
 cmp r10,rdx
 jae yes
 xor r11d,r11d
 mov eax,[rcx+r10*4]
inner:
 cmp r11,r9
 jae no
 cmp eax,[r8+r11*4]
 je found
 inc r11
 jmp inner
found:
 inc r10
 jmp outer
yes:
 mov eax,1
 jmp done
no:
 xor eax,eax
done:
 ret
G3_RuleMatch ENDP
END
