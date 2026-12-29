OPTION CASEMAP:NONE
; RCX,RDX byte frames, R8 count; RAX changed bytes.
.code
PUBLIC Genesis_GA055_video_change
Genesis_GA055_video_change PROC
xor eax,eax
xor r9d,r9d
loop1: cmp r9,r8
jae done
mov r10b,[rcx+r9]
cmp r10b,[rdx+r9]
je next1
inc rax
next1: inc r9
jmp loop1
done: ret
Genesis_GA055_video_change ENDP
END
