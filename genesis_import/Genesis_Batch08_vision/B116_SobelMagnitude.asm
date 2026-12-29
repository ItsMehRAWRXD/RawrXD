; RCX 3x3 contiguous grayscale bytes -> EAX |Gx|+|Gy|
.code
PUBLIC B116_SobelMagnitude
B116_SobelMagnitude PROC
movzx eax,byte ptr [rcx+2]
movzx edx,byte ptr [rcx+5]
lea eax,[rax+rdx*2]
movzx edx,byte ptr [rcx+8]
add eax,edx
movzx edx,byte ptr [rcx]
sub eax,edx
movzx edx,byte ptr [rcx+3]
add edx,edx
sub eax,edx
movzx edx,byte ptr [rcx+6]
sub eax,edx
mov edx,eax
neg edx
test eax,eax
cmovs eax,edx
movzx r8d,byte ptr [rcx+6]
movzx edx,byte ptr [rcx+7]
lea r8d,[r8+rdx*2]
movzx edx,byte ptr [rcx+8]
add r8d,edx
movzx edx,byte ptr [rcx]
sub r8d,edx
movzx edx,byte ptr [rcx+1]
add edx,edx
sub r8d,edx
movzx edx,byte ptr [rcx+2]
sub r8d,edx
mov edx,r8d
neg edx
test r8d,r8d
cmovs r8d,edx
add eax,r8d
ret
B116_SobelMagnitude ENDP
END
