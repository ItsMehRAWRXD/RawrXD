OPTION CASEMAP:NONE
; RCX PCM16 output, RDX count, R8D half-period samples (>0), R9D amplitude 0..32767; RAX count or 0 for invalid.
.code
PUBLIC Genesis_GA058_tone_synthesis
Genesis_GA058_tone_synthesis PROC
xor eax,eax
test r8d,r8d
jz done
cmp r9d,32767
ja done
xor r10d,r10d
loop1: cmp rax,rdx
jae done
mov [rcx+rax*2],r9w
inc rax
inc r10d
cmp r10d,r8d
jb loop1
xor r10d,r10d
neg r9d
jmp loop1
done: ret
Genesis_GA058_tone_synthesis ENDP
END
