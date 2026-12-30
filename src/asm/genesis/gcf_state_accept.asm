OPTION CASEMAP:NONE
EXTERN GCF_StateSize:PROC
EXTERN GCF_StateInit:PROC
EXTERN GCF_StateDestroy:PROC
EXTERN GCF_AcceptanceRunAll:PROC
EXTERN GCF_RamfAcquireState:PROC
EXTERN GCF_RamfSave:PROC
EXTERN GCF_RamfLoad:PROC
EXTERN GenesisInit:PROC
EXTERN GCF_StreamOpen:PROC
EXTERN GCF_StreamClose:PROC
EXTERN GCF_RegisterSource:PROC
EXTERN DS001_InstallVeh:PROC
EXTERN DS001_RemoveVeh:PROC
EXTERN gcf_last_win32_error:DWORD
EXTERN gcf_debug_io_stage:DWORD
EXTERN gcf_debug_io_error:DWORD
EXTERN ExitProcess:PROC
PUBLIC mainCRTStartup

.const
LC_SIZE EQU 1
LC_INIT EQU 2
LC_ARENAS EQU 3
LC_COUNTS EQU 4
LC_BUDGET EQU 5
LC_DESTROY EQU 8
LC_CYCLES EQU 9

.data
ALIGN 8
state BYTE 136 DUP(0)
core BYTE 67648 DUP(0)
save_path WORD 'g','c','f','_','s','t','a','t','e','.','b','i','n',0
state_direct BYTE 136 DUP(0)
direct_data BYTE 'd','i','r','e','c','t',0
diag_direct_return DWORD 0
diag_direct_count DWORD 0
diag_stream_return DWORD 0
diag_stream_count DWORD 0
positive_path WORD 'a','c','c','e','p','t','a','n','c','e','\','g','c','f','_','p','o','s','i','t','i','v','e','_','f','i','x','t','u','r','e','.','t','x','t',0

.code
mainCRTStartup PROC
    sub rsp,28h
    call DS001_InstallVeh
    test rax,rax
    jz fail_veh
    call GCF_StateSize
    cmp eax,136
    jne fail_size
    lea rcx,state
    call GCF_StateInit
    test eax,eax
    jnz fail_init
    lea rbx,state
    cmp qword ptr [rbx+10h],0
    je fail_arenas
    cmp qword ptr [rbx+18h],0
    je fail_arenas
    cmp qword ptr [rbx+20h],0
    je fail_arenas
    cmp qword ptr [rbx+28h],0
    je fail_arenas
    cmp qword ptr [rbx+30h],0
    je fail_arenas
    cmp qword ptr [rbx+38h],0
    je fail_arenas
    cmp qword ptr [rbx+68h],0
    je fail_arenas
    cmp dword ptr [rbx+40h],0
    jne fail_counts
    cmp dword ptr [rbx+44h],0
    jne fail_counts
    cmp dword ptr [rbx+48h],0
    jne fail_counts
    cmp dword ptr [rbx+4Ch],0
    jne fail_counts
    cmp dword ptr [rbx+50h],0
    jne fail_counts
    mov rax,[rbx+38h]
    cmp dword ptr [rax],50
    jne fail_budget
    lea rcx,state_direct
    call GCF_StateInit
    test eax,eax
    jnz fail_init
    lea rcx,state_direct
    lea rdx,direct_data
    mov r8d,6
    call GCF_RegisterSource
    mov diag_direct_return,eax
    mov rbx,OFFSET state_direct
    mov eax,dword ptr [rbx+40h]
    mov diag_direct_count,eax
    cmp eax,1
    jne fail_positive_count
    lea rcx,state_direct
    call GCF_StateDestroy
    lea rcx,state
    lea rdx,positive_path
    call GCF_StreamOpen
    mov diag_stream_return,eax
    mov rbx,OFFSET state
    mov eax,dword ptr [rbx+40h]
    mov diag_stream_count,eax
    cmp diag_stream_return,0
    jne fail_positive_open
    cmp dword ptr [rbx+40h],1
    jne fail_positive_count
    lea rcx,state
    xor edx,edx
    call GCF_StreamClose
    test eax,eax
    jnz fail_positive_close
    lea rcx,state
    call GCF_StateDestroy
    cmp eax,0
    jne fail_destroy
    mov r12d,1000
cycle:
    lea rcx,state
    call GCF_StateInit
    test eax,eax
    jnz fail_cycle
    lea rcx,state
    call GCF_StateDestroy
    test eax,eax
    jnz fail_cycle
    dec r12d
    jnz cycle
    lea rcx,core
    call GenesisInit
    lea rcx,state
    call GCF_StateInit
    test eax,eax
    jnz fail_init
    lea rcx,state
    lea rdx,core
    call GCF_RamfAcquireState
    test eax,eax
    jnz fail_init
    lea rcx,state
    call GCF_AcceptanceRunAll
    cmp eax,20
    jne fail_gates
    lea rcx,state
    lea rdx,save_path
    call GCF_RamfSave
    test eax,eax
    jnz fail_ramf
    lea rcx,state_direct
    call GCF_StateInit
    test eax,eax
    jnz fail_init
    lea rcx,state_direct
    lea rdx,save_path
    call GCF_RamfLoad
    test eax,eax
    jnz fail_ramf
    mov eax,DWORD PTR [state+44h]
    cmp eax,DWORD PTR [state_direct+44h]
    jne fail_ramf
    lea rcx,state
    call GCF_StateDestroy
    lea rcx,state_direct
    call GCF_StateDestroy
    call DS001_RemoveVeh
    xor ecx,ecx
    add rsp,28h
    jmp ExitProcess
fail_size: mov ecx,LC_SIZE
    jmp finish
fail_veh: mov ecx,20
    jmp finish
fail_init: mov ecx,LC_INIT
    jmp finish
fail_arenas: mov ecx,LC_ARENAS
    jmp finish
fail_counts: mov ecx,LC_COUNTS
    jmp finish
fail_budget: mov ecx,LC_BUDGET
    jmp finish
fail_destroy: mov ecx,LC_DESTROY
    jmp finish
fail_gates: mov ecx,30
    jmp finish
fail_ramf: mov ecx,31
    jmp finish
fail_positive_open: mov ecx,gcf_debug_io_stage
    imul ecx,100
    add ecx,gcf_debug_io_error
    add ecx,1000
    jmp finish
fail_positive_count: mov ecx,15
    jmp finish
fail_positive_close: mov ecx,16
    jmp finish
fail_cycle: mov ecx,LC_CYCLES
finish:
    add rsp,28h
    jmp ExitProcess
mainCRTStartup ENDP
END
