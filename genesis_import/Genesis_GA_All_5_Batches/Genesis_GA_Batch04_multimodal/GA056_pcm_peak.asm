OPTION CASEMAP:NONE
; RCX PCM16 samples, RDX count; EAX absolute peak 0..32768.
.code
PUBLIC Genesis_GA056_pcm_peak
Genesis_GA056_pcm_peak PROC
xor eax,eax
xor r8d,r8d
loop1: cmp r8,rdx
jae done
movsx r9d,word ptr [rcx+r8*2]
test r9d,r9d
jns positive
neg r9d
positive: cmp eax,r9d
cmovb eax,r9d
inc r8
jmp loop1
done: ret
Genesis_GA056_pcm_peak ENDP
END
