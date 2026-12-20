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
EXTERN ExitProcess:PROC

.const
learn_text DW 'A',' ','v','e','l','t','r','i','n',' ','i','s',' ','a',' ','w','i','n','d',0
ramf_path  DW 'g','e','n','e','s','i','s','_','b','a','t','c','h','0','1','.','r','a','m','f',0
prompt     DW 'D','r','a','w',' ','a',' ','s','u','n','s','e','t',0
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
    lea rcx,prompt
    call WStrLenW
    mov r12d,eax
    lea rcx,ctx2
    lea rdx,prompt
    mov r8d,r12d
    lea r9,[rsp+20h]
    call Genesis_CreativeNormalizePrompt
    test eax,eax
    jnz fail_stage_910
    lea rcx,ctx2
    call Genesis_CreativeParseObjects
    test eax,eax
    jnz fail_stage_911
    lea rcx,ctx2
    call Genesis_CreativeParseRelationships
    test eax,eax
    jnz fail_stage_912
    lea rcx,ctx2
    call Genesis_CreativeBuildGeometry
    test eax,eax
    jnz fail_stage_913
    lea rcx,ctx2
    call Genesis_SpatialSolve
    test eax,eax
    jnz fail_stage_914
    lea rcx,ctx2
    call Genesis_SvgSerialize
    test eax,eax
    jnz fail_stage_915
    lea rcx,ctx2
    call Genesis_AnimationEmit
    test eax,eax
    jnz fail_stage_916
    lea rcx,ctx2
    call Genesis_HtmlAssemble
    test eax,eax
    jnz fail_stage_917
    cmp DWORD PTR [ctx2+0C8h],0
    je fail_stage_920
    mov rax,QWORD PTR [ctx2+0C0h]
    cmp DWORD PTR [rax+2Ch],0
    je fail_stage_921
    lea rcx,ctx2
    call Genesis_VerifyAnatomy
    test eax,eax
    jnz fail_stage_918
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
fail_b015: mov ecx,eax; jmp finish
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
