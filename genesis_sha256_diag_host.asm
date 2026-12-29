EXTERN sha256HarnessCRTStartup:PROC
.CODE
PUBLIC mainCRTStartup
mainCRTStartup PROC
    jmp sha256HarnessCRTStartup
mainCRTStartup ENDP
END
