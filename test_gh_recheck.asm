option casemap:none
EXTERN gh_recheck:PROC
EXTERN ExitProcess:PROC
PUBLIC gh_probe
.const
ALIGN 8
probe_hypothesis LABEL DWORD
    dd 11,10,10,12,1,1
probe_facts LABEL DWORD
    dd 10,1,2, 10,2,3, 11,1,3
.data
ALIGN 16
probe_guard_before dq 1122334455667788h
probe_report dd 8 dup(0)
probe_guard_after dq 0877665544332211h
ALIGN 16
probe_workspace db 98304 dup(0)
probe_work_guard dq 1122334455667788h
probe_return dd 0
.code
gh_probe PROC FRAME
    sub rsp,38h
    .allocstack 38h
    .endprolog
    lea rcx,probe_hypothesis
    lea rdx,probe_facts
    mov r8d,3
    lea r9,probe_report
    lea rax,probe_workspace
    mov [rsp+20h],rax
    call gh_recheck
    mov probe_return,eax
    mov r10,1122334455667788h
    cmp probe_guard_before,r10
    jne fail10
    mov r10,0877665544332211h
    cmp probe_guard_after,r10
    jne fail11
    mov r10,1122334455667788h
    cmp probe_work_guard,r10
    jne fail12
    mov eax,probe_return
    cmp eax,1
    jne fail22
    cmp probe_report,1
    jne fail31
    cmp probe_report+4,1
    jne fail32
    cmp probe_report+8,0
    jne fail33
    cmp probe_report+12,0
    jne fail34
    cmp probe_report+16,0
    jne fail35
    cmp probe_report+20,666
    jne fail36
    cmp probe_report+24,1
    jne fail37
    cmp probe_report+28,0
    jne fail38
    xor ecx,ecx
    jmp done
fail10: mov ecx,10; jmp done
fail11: mov ecx,11; jmp done
fail12: mov ecx,12; jmp done
fail22: mov ecx,22; jmp done
fail31: mov ecx,31; jmp done
fail32: mov ecx,32; jmp done
fail33: mov ecx,33; jmp done
fail34: mov ecx,34; jmp done
fail35: mov ecx,35; jmp done
fail36: mov ecx,36; jmp done
fail37: mov ecx,37; jmp done
fail38: mov ecx,38
done:
    call ExitProcess
    add rsp,38h
    ret
gh_probe ENDP
END
