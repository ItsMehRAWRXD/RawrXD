; RCX context -> RAX generation
; Windows x64 ABI; caller owns valid buffers and synchronization.
option casemap:none
.code
PUBLIC GwsGeneration
GwsGeneration PROC
mov rax,[rcx+0B8h]
ret
GwsGeneration ENDP
END
