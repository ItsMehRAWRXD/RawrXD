OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA074_benchmark
Genesis_GA074_benchmark PROC
 xor eax,eax
 xor r9d,r9d
 scan: cmp r9d,r8d
 jae done
 mov r10d,[rcx+r9*4]
 cmp r10d,[rdx+r9*4]
 je nextitem
 inc eax
 nextitem: inc r9d
 jmp scan
 done: ret
Genesis_GA074_benchmark ENDP
END
