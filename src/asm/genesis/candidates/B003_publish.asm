option casemap:none
EXTERN MoveFileExW:PROC
.code
PUBLIC GB_PublishPrepared
GB_PublishPrepared PROC
    mov r8d,9
    jmp MoveFileExW
GB_PublishPrepared ENDP

END
