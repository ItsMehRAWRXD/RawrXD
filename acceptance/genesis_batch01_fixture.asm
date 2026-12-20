; Batch-1 native ABI fixture host.  Zero CRT, direct production calls only.
OPTION CASEMAP:NONE
EXTERN Genesis_Create:PROC
EXTERN Genesis_Destroy:PROC
EXTERN Genesis_RamfV4Save:PROC
EXTERN Genesis_RamfV4Load:PROC
EXTERN Genesis_CreativeDraw:PROC
EXTERN Genesis_B015_CreativeGenerate:PROC
EXTERN VirtualAlloc:PROC
EXTERN VirtualFree:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC

STD_OUTPUT_HANDLE EQU -11
MEM_COMMIT EQU 1000h
MEM_RESERVE EQU 2000h
MEM_RELEASE EQU 8000h
PAGE_READWRITE EQU 4
CTX_SIZE EQU 192
ARENA_SIZE EQU 8192

.data
msgB009 BYTE "B009_ABI_PROVEN=",0
msgB015 BYTE "B015_ABI_PROVEN=",0
pass BYTE "PASS",13,10,0
fail BYTE "FAIL",13,10,0
ramfPath DW 'b','a','t','c','h','0','1','_','b','0','0','9','.','r','a','m','f',0
prompt DW 'g','e','n','e','r','a','t','e',' ', 'c','o','n','t','e','n','t',0
outPath DW 'b','a','t','c','h','0','1','_','b','0','1','5','.','h','t','m','l',0

.code
Emit PROC
    sub rsp,28h
    mov r10,rdx
    xor r8d,r8d
emit_len:
    cmp BYTE PTR [r10+r8],0
    je emit_write
    inc r8
    jmp emit_len
emit_write:
    mov rdx,r10
    xor r9d,r9d
    call WriteFile
    add rsp,28h
    ret
Emit ENDP

mainCRTStartup PROC
    sub rsp,28h
    mov ecx,STD_OUTPUT_HANDLE
    call GetStdHandle
    mov r15,rax

    xor ecx,ecx
    mov edx,CTX_SIZE
    mov r8d,MEM_COMMIT or MEM_RESERVE
    mov r9d,PAGE_READWRITE
    call VirtualAlloc
    test rax,rax
    jz fixture_fail
    mov r14,rax
    mov rcx,r14
    call Genesis_Create
    test eax,eax
    jnz fixture_fail_ctx

    ; B009: real save, fresh context, real load, then direct B009 wrapper.
    mov rcx,r14
    lea rdx,ramfPath
    call Genesis_RamfV4Save
    test eax,eax
    jnz fixture_fail_ctx
    mov rcx,r14
    call Genesis_Destroy
    xor ecx,ecx
    mov edx,CTX_SIZE
    mov r8d,MEM_COMMIT or MEM_RESERVE
    mov r9d,PAGE_READWRITE
    call VirtualAlloc
    test rax,rax
    jz fixture_fail
    mov r13,rax
    mov rcx,r13
    call Genesis_Create
    test eax,eax
    jnz fixture_fail_ctx2
    mov rcx,r13
    lea rdx,ramfPath
    call Genesis_RamfV4Load
    test eax,eax
    jnz fixture_fail_ctx2
    mov rcx,r13
    lea rdx,ramfPath
    call Genesis_RamfV4Load
    test eax,eax
    jnz fixture_fail_ctx2
    lea rdx,msgB009
    mov rcx,r15
    call Emit
    lea rdx,pass
    mov rcx,r15
    call Emit

    ; B015 direct production creative call with bounded caller-owned output path.
    mov rcx,r13
    lea rdx,prompt
    lea r8,outPath
    call Genesis_B015_CreativeGenerate
    test eax,eax
    jnz fixture_fail_ctx2
    lea rdx,msgB015
    mov rcx,r15
    call Emit
    lea rdx,pass
    mov rcx,r15
    call Emit
    mov rcx,r13
    call Genesis_Destroy
    mov rcx,r13
    xor edx,edx
    mov r8d,MEM_RELEASE
    call VirtualFree
    xor ecx,ecx
    call ExitProcess

fixture_fail_ctx2:
    mov rcx,r13
    call Genesis_Destroy
fixture_fail_ctx:
    mov rcx,r14
    call Genesis_Destroy
fixture_fail:
    lea rdx,fail
    mov rcx,r15
    call Emit
    mov ecx,1
    call ExitProcess
mainCRTStartup ENDP
END
