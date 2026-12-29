.CODE
PUBLIC mainCRTStartup
mainCRTStartup PROC
    sub rsp,28h
    xor rax,rax
    mov BYTE PTR [rax],1
    ret
mainCRTStartup ENDP
END
