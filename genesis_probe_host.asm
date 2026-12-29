EXTERN probeCRTStartup:PROC
.CODE
PUBLIC integratedProbeHost
integratedProbeHost PROC FRAME
    .ENDPROLOG
    jmp probeCRTStartup
integratedProbeHost ENDP
END
