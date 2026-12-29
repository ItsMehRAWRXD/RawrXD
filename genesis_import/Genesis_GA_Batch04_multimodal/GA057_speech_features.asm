OPTION CASEMAP:NONE
; RCX PCM16 samples, RDX count; RAX sign transitions (zero treated nonnegative).
.code
PUBLIC Genesis_GA057_speech_features
Genesis_GA057_speech_features PROC
xor eax,eax
cmp rdx,2
jb done
mov r8,1
loop1: mov r9w,[rcx+r8*2-2]
xor r9w,[rcx+r8*2]
test r9w,8000h
jz next1
inc rax
next1: inc r8
cmp r8,rdx
jb loop1
done: ret
Genesis_GA057_speech_features ENDP
END
