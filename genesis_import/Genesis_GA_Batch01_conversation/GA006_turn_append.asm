OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA006_turn_append
Genesis_GA006_turn_append PROC
xor eax,eax
mov r10,[rdx]
cmp r10,r8
jae done
mov [rcx+r10*8],r9
inc r10
mov [rdx],r10
mov eax,1
done: ret
Genesis_GA006_turn_append ENDP
END
