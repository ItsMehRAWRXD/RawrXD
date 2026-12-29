OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B6_ClearPixels
Genesis_B6_ClearPixels PROC
 mov rax,rdx
 test rdx,rdx
 jz done
 again: mov DWORD PTR [rcx],r8d
 add rcx,4
 dec rdx
 jnz again
 done: ret
Genesis_B6_ClearPixels ENDP
END
