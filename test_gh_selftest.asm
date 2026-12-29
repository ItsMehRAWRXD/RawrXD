option casemap:none
EXTERN gh_selftest:PROC
EXTERN ExitProcess:PROC
PUBLIC gh_probe_selftest
.data
ALIGN 16
probe_catalog db 1552 dup(0)
probe_workspace db 98304 dup(0)
probe_report db 32 dup(0)
.code
gh_probe_selftest PROC FRAME
    sub rsp,28h
    .allocstack 28h
    .endprolog
    lea rcx,probe_catalog
    lea rdx,probe_workspace
    lea r8,probe_report
    call gh_selftest
    mov ecx,eax
    call ExitProcess
    add rsp,28h
    ret
gh_probe_selftest ENDP
END
