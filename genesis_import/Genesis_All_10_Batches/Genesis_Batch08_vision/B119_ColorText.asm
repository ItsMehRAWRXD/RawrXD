; ECX class 0..3, RDX output, R8 capacity -> EAX bytes excluding NUL, -1 invalid or insufficient
.code
PUBLIC B119_ColorText
B119_ColorText PROC
cmp ecx,3
ja bad
cmp ecx,0
je gray
cmp ecx,1
je red
cmp ecx,2
je green
cmp r8,5
jb bad
mov dword ptr [rdx],65756C62h
mov byte ptr [rdx+4],0
mov eax,4
ret
gray:
cmp r8,5
jb bad
mov dword ptr [rdx],79617267h
mov byte ptr [rdx+4],0
mov eax,4
ret
red:
cmp r8,4
jb bad
mov dword ptr [rdx],00646572h
mov eax,3
ret
green:
cmp r8,6
jb bad
mov dword ptr [rdx],65657267h
mov word ptr [rdx+4],006Eh
mov eax,5
ret
bad:
mov eax,-1
ret
B119_ColorText ENDP
END
