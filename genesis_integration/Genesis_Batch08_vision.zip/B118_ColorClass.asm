; ECX packed BGRA -> EAX 0 gray (range <=16), 1 red, 2 green, 3 blue; ties red then green
.code
PUBLIC B118_ColorClass
B118_ColorClass PROC
movzx r8d,cl
mov edx,ecx
shr edx,8
and edx,255
shr ecx,16
and ecx,255
mov r9d,ecx
mov r10d,ecx
cmp edx,r9d
cmova r9d,edx
cmp r8d,r9d
cmova r9d,r8d
cmp edx,r10d
cmovb r10d,edx
cmp r8d,r10d
cmovb r10d,r8d
sub r9d,r10d
xor eax,eax
cmp r9d,16
jbe done
mov eax,1
cmp ecx,edx
jb greenblue
cmp ecx,r8d
jae done
greenblue:
mov eax,2
cmp edx,r8d
jae done
mov eax,3
done:
ret
B118_ColorClass ENDP
END
