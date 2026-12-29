option casemap:none
EXTERN DeleteFileW:PROC
.code
PUBLIC GB_DiscardOwnedTemp
GB_DiscardOwnedTemp PROC
    jmp DeleteFileW
GB_DiscardOwnedTemp ENDP

END
