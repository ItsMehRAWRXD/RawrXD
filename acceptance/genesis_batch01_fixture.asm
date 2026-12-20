OPTION CASEMAP:NONE
INCLUDE genesis_g19.inc

EXTERN Genesis_Create:PROC
EXTERN Genesis_Destroy:PROC
EXTERN Genesis_LearnText:PROC
EXTERN Genesis_RamfV4Save:PROC
EXTERN Genesis_RamfV4Load:PROC
EXTERN GB_RestoreV4:PROC
EXTERN Genesis_B015_CreativeGenerate:PROC
EXTERN Genesis_CreativeInit:PROC
EXTERN GetStdHandle:PROC
EXTERN ExitProcess:PROC

.const
learn_text DW 'A',' ','v','e','l','t','r','i','n',' ','i','s',' ','a',' ','w','i','n','d',0
ramf_path  DW 'g','e','n','e','s','i','s','_','b','a','t','c','h','0','1','.','r','a','m','f',0
prompt     DW 'D','r','a','w',' ','a',' ','p','i','n','k',' ','f','l','a','m','i','n','g','o',' ','r','i','d','i','n','g',' ','a',' ','b','i','c','y','c','l','e','.',0
output     DW 'g','e','n','e','s','i','s','_','b','a','t','c','h','0','1','.','h','t','m','l',0
.data
ctx GENESIS_CTX <>
ctx2 GENESIS_CTX <>

.code
mainCRTStartup PROC
    sub rsp, 28h
    lea rcx, ctx
    call Genesis_Create
    test eax,eax
    jnz fail_create
    lea rcx,ctx
    lea rdx,learn_text
    call Genesis_LearnText
    test eax,eax
    jnz fail_learn
    lea rcx,ctx
    lea rdx,ramf_path
    call Genesis_RamfV4Save
    test eax,eax
    jnz fail_save
    lea rcx,ctx
    call Genesis_Destroy

    lea rcx,ctx2
    call Genesis_Create
    test eax,eax
    jnz fail_create2
    lea rcx,ctx2
    lea rdx,ramf_path
    call GB_RestoreV4
    test eax,eax
    jnz fail_load
    mov ecx,-11
    call GetStdHandle
    mov r10,rax
    lea rcx,ctx2
    mov rdx,r10
    mov r8d,800
    mov r9d,600
    call Genesis_CreativeInit
    test eax,eax
    jnz fail_load
    lea rcx,ctx2
    lea rdx,prompt
    lea r8,output
    call Genesis_B015_CreativeGenerate
    test eax,eax
    jnz fail_b015
    lea rcx,ctx2
    call Genesis_Destroy
    xor ecx,ecx
    call ExitProcess

fail_create: mov ecx,901; jmp finish
fail_learn: mov ecx,902; jmp finish
fail_save: mov ecx,903; jmp finish
fail_create2: mov ecx,904; jmp finish
fail_load: mov ecx,905; jmp finish
fail_b015: mov ecx,eax
finish: call ExitProcess
mainCRTStartup ENDP
END
