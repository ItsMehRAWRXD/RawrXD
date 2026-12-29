; 2D AABB overlap: RCX,RDX each point to four signed DWORDs minX,minY,maxX,maxY; EAX=boolean.
OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B123_aabb
Genesis_B123_aabb PROC
xor eax,eax
mov r8d,[rcx]
cmp r8d,[rdx+8]
jg done
mov r8d,[rdx]
cmp r8d,[rcx+8]
jg done
mov r8d,[rcx+4]
cmp r8d,[rdx+12]
jg done
mov r8d,[rdx+4]
cmp r8d,[rcx+12]
jg done
inc eax
done: ret
Genesis_B123_aabb ENDP
END
