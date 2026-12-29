OPTION CASEMAP:NONE
; ECX x1, EDX x2 signed; EAX=-1,0,1.
.code
PUBLIC Genesis_GA049_spatial_relation
Genesis_GA049_spatial_relation PROC
xor eax,eax
xor r8d,r8d
cmp ecx,edx
setg al
setl r8b
sub eax,r8d
ret
Genesis_GA049_spatial_relation ENDP
END
