EXTERN epistemicPersistHarnessCRTStartup:PROC
.CODE
PUBLIC mainCRTStartup
mainCRTStartup PROC
    jmp epistemicPersistHarnessCRTStartup
mainCRTStartup ENDP
END
