OPTION CASEMAP:NONE
OPTION SCOPED
.code
; Windows x64 ABI. Caller owns valid buffers. EAX status unless noted.
PUBLIC GF_Budget, GF_Add, GF_Mul, GF_Div, GF_Find, GF_Hamming, GF_Intersect, GF_Hash, GF_Copy, GF_Equal, GF_Confidence, GF_Lower, GF_PixelLuma, GF_TransferBit, GF_Abstain
GF_Budget PROC
 test rcx,rcx
 jz bad
 cmp [rcx],rdx
 jb bad
 sub [rcx],rdx
 xor eax,eax
 ret
bad: mov eax,1
 ret
GF_Budget ENDP
GF_Add PROC
 mov rax,rcx
 add rax,rdx
 mov rdx,rax
 setc al
 movzx eax,al
 ret
GF_Add ENDP
GF_Mul PROC
 mov rax,rcx
 mul rdx
 test rdx,rdx
 mov rdx,rax
 setnz al
 movzx eax,al
 ret
GF_Mul ENDP
GF_Div PROC
 test rdx,rdx
 jz bad
 mov r8,rdx
 mov rax,rcx
 xor edx,edx
 div r8
 mov rdx,rax
 xor eax,eax
 ret
bad: mov eax,1
 ret
GF_Div ENDP
; RCX qword array, EDX count, R8 key. EAX index or -1.
GF_Find PROC
 xor eax,eax
again: cmp eax,edx
 jae absent
 cmp [rcx+rax*8],r8
 je done
 inc eax
 jmp again
absent: mov eax,-1
done: ret
GF_Find ENDP
GF_Hamming PROC
 xor rcx,rdx
 xor eax,eax
again: test rcx,rcx
 jz done
 lea rdx,[rcx-1]
 and rcx,rdx
 inc eax
 jmp again
done: ret
GF_Hamming ENDP
GF_Intersect PROC
 mov rax,rcx
 and rax,rdx
 ret
GF_Intersect ENDP
; RCX bytes, RDX length. FNV-1a, not cryptographic.
GF_Hash PROC
 mov rax,0CBF29CE484222325h
 mov r9,100000001B3h
again: test rdx,rdx
 jz done
 movzx r8d,byte ptr [rcx]
 xor rax,r8
 imul rax,r9
 inc rcx
 dec rdx
 jmp again
done: ret
GF_Hash ENDP
; RCX destination, RDX source, R8 length, R9 capacity. Nonoverlapping.
GF_Copy PROC
 cmp r8,r9
 ja bad
 xor eax,eax
again: test r8,r8
 jz done
 mov r10b,[rdx]
 mov [rcx],r10b
 inc rcx
 inc rdx
 dec r8
 jmp again
bad: mov eax,1
done: ret
GF_Copy ENDP
GF_Equal PROC
 xor eax,eax
again: test r8,r8
 jz done
 mov r9b,[rcx]
 cmp r9b,[rdx]
 jne bad
 inc rcx
 inc rdx
 dec r8
 jmp again
bad: mov eax,1
done: ret
GF_Equal ENDP
; ECX positive, EDX negative. EAX smoothed basis points.
GF_Confidence PROC
 mov ecx,ecx
 mov edx,edx
 lea r8,[rcx+rdx+2]
 lea rax,[rcx+1]
 imul rax,10000
 xor edx,edx
 div r8
 ret
GF_Confidence ENDP
; ECX ASCII byte. EAX lowercase byte.
GF_Lower PROC
 mov eax,ecx
 cmp eax,65
 jb done
 cmp eax,90
 ja done
 add eax,32
done: ret
GF_Lower ENDP
; ECX red, EDX green, R8D blue, each 0..255.
GF_PixelLuma PROC
 imul eax,ecx,77
 imul edx,150
 imul r8d,29
 add eax,edx
 add eax,r8d
 shr eax,8
 ret
GF_PixelLuma ENDP
; RCX mask, EDX source bit, R8D target bit. RAX mapped bit or zero.
GF_TransferBit PROC
 xor eax,eax
 cmp edx,63
 ja done
 cmp r8d,63
 ja done
 bt rcx,rdx
 jnc done
 bts rax,r8
done: ret
GF_TransferBit ENDP
; ECX confidence, EDX threshold, R8D evidence count. EAX 1 abstain.
GF_Abstain PROC
 mov eax,1
 test r8d,r8d
 jz done
 cmp ecx,10000
 ja done
 cmp ecx,edx
 jb done
 xor eax,eax
done: ret
GF_Abstain ENDP
END
