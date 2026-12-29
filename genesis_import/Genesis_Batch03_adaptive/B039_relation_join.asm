; RCX=packed DWORD pairs (source,destination), RDX=count, R8D=source, R9D=target. Returns 1 if two-hop path exists.
option casemap:none
.code
PUBLIC G3_RelationJoin
G3_RelationJoin PROC
 xor r10d,r10d
outer:
 cmp r10,rdx
 jae no
 cmp [rcx+r10*8],r8d
 jne nextouter
 mov eax,[rcx+r10*8+4]
 xor r11d,r11d
inner:
 cmp r11,rdx
 jae nextouter
 cmp [rcx+r11*8],eax
 jne nextinner
 cmp [rcx+r11*8+4],r9d
 je yes
nextinner:
 inc r11
 jmp inner
nextouter:
 inc r10
 jmp outer
yes:
 mov eax,1
 jmp done
no:
 xor eax,eax
done:
 ret
G3_RelationJoin ENDP
END
