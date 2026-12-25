OPTION CASEMAP:NONE

INCLUDE genesis_g19.inc

EXTERN Genesis_Create:PROC
EXTERN Genesis_CreativeGenerate:PROC
EXTERN Genesis_Destroy:PROC
EXTERN ExitProcess:PROC
EXTERN GetStdHandle:PROC

.data
ctx GENESIS_CTX <>

promptW    DW 'f','l','a','m','i','n','g','o',0
savePathW  DW 'g','e','n','e','s','i','s','_','b','a','t','c','h','0','1','.','h','t','m','l',0

.code
mainCRTStartup PROC
    sub     rsp, 28h         ; entry RSP mod 16 = 8 -> now mod 16 = 0
    lea     rcx, ctx
    mov     rdx, rcx         ; save ctx pointer (rcx volatile across GetStdHandle)
    mov     rcx, -11         ; STD_OUTPUT_HANDLE
    call    GetStdHandle
    mov     [rdx + 0A8h], rax  ; ctx.hStdOut = handle
    mov     rcx, rdx         ; restore ctx pointer for Genesis_Create
    call    Genesis_Create   ; RSP mod 16 = 0 at CALL
    test    eax, eax
    jz      create_ok
    mov     ecx, eax
    call    ExitProcess      ; RSP mod 16 = 0 at CALL (noreturn)
create_ok:
    lea     rcx, ctx
    lea     rdx, promptW
    lea     r8, savePathW
    call    Genesis_CreativeGenerate  ; RSP mod 16 = 0 at CALL
    test    eax, eax
    jz      generate_ok
    mov     ecx, eax
    call    ExitProcess      ; RSP mod 16 = 0 at CALL (noreturn)
generate_ok:
    lea     rcx, ctx
    call    Genesis_Destroy  ; RSP mod 16 = 0 at CALL
    xor     ecx, ecx
    call    ExitProcess      ; RSP mod 16 = 0 at CALL (noreturn)
mainCRTStartup ENDP
END