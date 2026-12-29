; RCX=pointer to two QWORD counters (positive,negative); EDX=0 negative,1 positive. Returns 1 or 0 on invalid/overflow.
option casemap:none
.code
PUBLIC G3_EvidenceUpdate
G3_EvidenceUpdate PROC
 xor eax,eax
 test rcx,rcx
 jz done
 cmp edx,1
 ja done
 xor edx,1
 cmp qword ptr [rcx+rdx*8],-1
 je done
 inc qword ptr [rcx+rdx*8]
 mov eax,1
done:
 ret
G3_EvidenceUpdate ENDP
END
