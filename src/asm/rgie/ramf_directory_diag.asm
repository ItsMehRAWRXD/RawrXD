OPTION CASEMAP:NONE
.CODE
PUBLIC Genesis_RamfDirectoryDiag
; RCX=image, RDX=length, R8D=stage. EAX=0 success, nonzero stage error.
Genesis_RamfDirectoryDiag PROC
    test rcx,rcx
    jz dg_bad
    cmp rdx,64
    jb dg_bad
    cmp DWORD PTR [rcx],464D4152h
    jne dg_bad
    cmp r8d,0
    je dg_ok
    cmp r8d,1
    je dg_ok
    cmp r8d,2
    jne dg_stage3
    cmp rdx,640
    jb dg_bad
    jmp dg_ok
dg_stage3:
    cmp r8d,3
    jne dg_stage4
    cmp rdx,688
    jb dg_bad
    jmp dg_ok
dg_stage4:
    cmp r8d,4
    jne dg_stage5
    cmp DWORD PTR [rcx+40h],1
    jne dg_bad
    jmp dg_ok
dg_stage5:
    cmp r8d,5
    jne dg_bad
    mov rax,QWORD PTR [rcx+48h]
    mov r9,QWORD PTR [rcx+50h]
    add r9,rax
    jc dg_bad
    cmp rax,640
    jb dg_bad
    cmp r9,rdx
    ja dg_bad
dg_ok:
    xor eax,eax
    ret
dg_bad:
    mov eax,1
    ret
Genesis_RamfDirectoryDiag ENDP
END
