OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA007_reference_latest
Genesis_GA007_reference_latest PROC
xor eax,eax
L1: test rdx,rdx
jz done
dec rdx
mov rax,[rcx+rdx*8]
test rax,rax
jz L1
done: ret
Genesis_GA007_reference_latest ENDP
END
