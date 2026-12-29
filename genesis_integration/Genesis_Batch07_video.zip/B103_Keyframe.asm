OPTION CASEMAP:NONE
.code
PUBLIC G7_Keyframe
G7_Keyframe PROC
mov rax,-1
xor r9d,r9d
again: cmp r9,rdx
jae done
cmp [rcx+r9*8],r8
ja done
mov rax,r9
inc r9
jmp again
done: ret
G7_Keyframe ENDP
END
