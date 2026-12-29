option casemap:none
EXTERN GB_RestoreBytes:PROC
.code
PUBLIC GB_Snapshot
GB_Snapshot PROC
    cmp r8,r9
    ja bad
    jmp GB_RestoreBytes
bad:
    mov eax,7
    ret
GB_Snapshot ENDP

END
