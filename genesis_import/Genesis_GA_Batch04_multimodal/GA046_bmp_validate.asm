OPTION CASEMAP:NONE
; RCX buffer, RDX bytes; EAX=1 for bounded 54-byte BMP header with BM signature and valid pixel offset.
.code
PUBLIC Genesis_GA046_bmp_validate
Genesis_GA046_bmp_validate PROC
xor eax,eax
cmp rdx,54
jb done
cmp word ptr [rcx],4D42h
jne done
mov r8d,[rcx+10]
cmp r8,54
jb done
cmp r8,rdx
ja done
mov eax,1
done: ret
Genesis_GA046_bmp_validate ENDP
END
