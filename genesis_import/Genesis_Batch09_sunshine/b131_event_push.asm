; Event append: RCX=QWORD buffer, RDX=pointer to QWORD count, R8=capacity, R9=value; EAX=success. Single writer.
OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B131_event_push
Genesis_B131_event_push PROC
xor eax,eax
mov r10,[rdx]
cmp r10,r8
jae done
mov [rcx+r10*8],r9
inc r10
mov [rdx],r10
inc eax
done: ret
Genesis_B131_event_push ENDP
END
