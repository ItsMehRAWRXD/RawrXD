OPTION CASEMAP:NONE
; RCX,RDX byte arrays, R8 count; RAX=sum absolute differences (count <= UINT32_MAX).
.code
PUBLIC Genesis_GA047_feature_distance
Genesis_GA047_feature_distance PROC
xor eax,eax
xor r9d,r9d
loop1: cmp r9,r8
jae done
movzx r10d,byte ptr [rcx+r9]
movzx r11d,byte ptr [rdx+r9]
sub r10d,r11d
jns positive
neg r10d
positive: add rax,r10
inc r9
jmp loop1
done: ret
Genesis_GA047_feature_distance ENDP
END
