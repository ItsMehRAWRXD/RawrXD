OPTION CASEMAP:NONE
.code
PUBLIC G7_RiffHeader
G7_RiffHeader PROC
xor eax,eax
test rcx,rcx
jz done
cmp rdx,12
jb done
cmp r8d,4
jb done
mov DWORD PTR [rcx],46464952h
mov [rcx+4],r8d
mov [rcx+8],r9d
mov eax,1
done: ret
G7_RiffHeader ENDP
END
