; Descriptor validation: RCX=pointer to 16 readable bytes (DWORD size, DWORD version, QWORD callback), EDX=expected version; EAX=boolean.
OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B133_descriptor
Genesis_B133_descriptor PROC
xor eax,eax
test rcx,rcx
jz done
cmp DWORD PTR [rcx],16
jne done
cmp [rcx+4],edx
jne done
cmp QWORD PTR [rcx+8],0
je done
inc eax
done: ret
Genesis_B133_descriptor ENDP
END
