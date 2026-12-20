OPTION CASEMAP:NONE
INCLUDE genesis_g19.inc
EXTERN Genesis_RamfV4Load:PROC
.code
PUBLIC GB_RestoreV4
GB_RestoreV4 PROC
    jmp Genesis_RamfV4Load
GB_RestoreV4 ENDP
END
