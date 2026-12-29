OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA064_acquisition
Genesis_GA064_acquisition PROC
 xor eax,eax
 test edx,edx
 jz done
 cmp edx,r8d
 jb done
 cmp ecx,edx
 ja done
 cmp r9d,1000
 ja done
 mov eax,ecx
 imul rax,rax,1000
 mov r10d,edx
 mov r11d,r9d
 imul r10,r11
 cmp rax,r10
 setae al
 movzx eax,al
 done: ret
Genesis_GA064_acquisition ENDP
END
