OPTION CASEMAP:NONE
INCLUDE genesis_g19.inc

EXTERN Genesis_Create:PROC
EXTERN Genesis_Destroy:PROC
EXTERN Genesis_LearnText:PROC
EXTERN Genesis_RamfV4Save:PROC
EXTERN Genesis_RamfV4Load:PROC
EXTERN GB_RestoreV4:PROC
EXTERN Genesis_B015_CreativeGenerate:PROC
EXTERN Genesis_CreativeLastStage:DWORD
EXTERN SetUnhandledExceptionFilter:PROC
EXTERN AddVectoredExceptionHandler:PROC
EXTERN Genesis_CreativeInit:PROC
EXTERN Genesis_CreativeNormalizePrompt:PROC
EXTERN Genesis_CreativeParseObjects:PROC
EXTERN Genesis_CreativeParseRelationships:PROC
EXTERN Genesis_CreativeBuildGeometry:PROC
EXTERN Genesis_SpatialSolve:PROC
EXTERN Genesis_SvgSerialize:PROC
EXTERN Genesis_AnimationEmit:PROC
EXTERN Genesis_HtmlAssemble:PROC
EXTERN Genesis_VerifyAnatomy:PROC
EXTERN WStrLenW:PROC
EXTERN GetStdHandle:PROC
EXTERN GetModuleHandleA:PROC
EXTERN GetProcAddress:PROC
EXTERN CreateFileA:PROC
EXTERN WriteFile:PROC
EXTERN CloseHandle:PROC

.const
learn_text DW 'A',' ','v','e','l','t','r','i','n',' ','i','s',' ','a',' ','w','i','n','d',0
ramf_path  DW 'g','e','n','e','s','i','s','_','b','a','t','c','h','0','1','.','r','a','m','f',0
prompt     DW 'D','r','a','w',' ','a',' ','s','u','n','s','e','t',0
output     DW 'g','e','n','e','s','i','s','_','b','a','t','c','h','0','1','.','h','t','m','l',0
Kernel32Name DB 'kernel32.dll',0
ExitProcessName DB 'ExitProcess',0
TerminationRecordPath DB 'b015_exit_record.bin',0
.data
FixtureTerminationCode DWORD 0
FixtureTerminationCaller QWORD 0
FixtureTerminationRecord DQ 0,0
ctx GENESIS_CTX <>
ctx2 GENESIS_CTX <>

.code
ExitProcess PROC
    mov DWORD PTR [FixtureTerminationCode],ecx
    mov rax,QWORD PTR [rsp]
    mov QWORD PTR [FixtureTerminationCaller],rax
    mov DWORD PTR [FixtureTerminationRecord],ecx
    mov QWORD PTR [FixtureTerminationRecord+8],rax
    sub rsp,58h
    lea rcx,TerminationRecordPath
    mov edx,40000000h
    xor r8d,r8d
    xor r9d,r9d
    mov QWORD PTR [rsp+20h],2
    mov QWORD PTR [rsp+28h],80h
    xor eax,eax
    mov QWORD PTR [rsp+30h],rax
    call CreateFileA
    mov r10,rax
    mov rcx,r10
    lea rdx,FixtureTerminationRecord
    mov r8d,16
    lea r9,[rsp+38h]
    mov QWORD PTR [rsp+20h],0
    call WriteFile
    mov rcx,r10
    call CloseHandle
    add rsp,58h
    sub rsp,28h
    lea rcx,Kernel32Name
    call GetModuleHandleA
    mov rcx,rax
    lea rdx,ExitProcessName
    call GetProcAddress
    mov ecx,DWORD PTR [FixtureTerminationCode]
    cmp ecx,921
    jne short fixture_exit_forward
    mov ecx,2921
fixture_exit_forward:
    add rsp,28h
    jmp rax
ExitProcess ENDP

FixtureUnhandledException PROC
    mov eax,DWORD PTR [Genesis_CreativeLastStage]
    add eax,2000
    mov ecx,eax
    call ExitProcess
    ret
FixtureUnhandledException ENDP

FixtureVectoredException PROC
    mov eax,DWORD PTR [Genesis_CreativeLastStage]
    add eax,3000
    mov ecx,eax
    call ExitProcess
    xor eax,eax
    ret
FixtureVectoredException ENDP

mainCRTStartup PROC
    sub rsp, 28h
    lea rcx,FixtureUnhandledException
    call SetUnhandledExceptionFilter
    mov ecx,1
    lea rdx,FixtureVectoredException
    call AddVectoredExceptionHandler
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
    jnz fail_creative_init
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
fail_creative_init: mov ecx,906; jmp finish
fail_b015: mov ecx,1999; jmp finish
fail_stage_910: mov ecx,910; jmp finish
fail_stage_911: mov ecx,911; jmp finish
fail_stage_912: mov ecx,912; jmp finish
fail_stage_913: mov ecx,913; jmp finish
fail_stage_914: mov ecx,914; jmp finish
fail_stage_915: mov ecx,915; jmp finish
fail_stage_916: mov ecx,916; jmp finish
fail_stage_917: mov ecx,917; jmp finish
fail_stage_918: mov ecx,918; jmp finish
fail_stage_920: mov ecx,920; jmp finish
fail_stage_921: mov ecx,921; jmp finish
finish: call ExitProcess
mainCRTStartup ENDP
END
