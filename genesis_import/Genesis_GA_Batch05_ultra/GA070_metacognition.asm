OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA070_metacognition
Genesis_GA070_metacognition PROC
 mov eax,-1
 test edx,edx
 jz done
 cmp ecx,edx
 ja done
 mov r8d,edx
 mov eax,ecx
 imul rax,rax,1000
 xor edx,edx
 div r8
 done: ret
Genesis_GA070_metacognition ENDP
END
