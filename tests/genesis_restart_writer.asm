OPTION CASEMAP:NONE
INCLUDE genesis_g19.inc
EXTERN Genesis_Create:PROC
EXTERN Genesis_LearnText:PROC
EXTERN Genesis_CompactCsr:PROC
EXTERN Genesis_Save:PROC
EXTERN Genesis_Destroy:PROC
EXTERN ExitProcess:PROC
.const
fixture DW 'g','c','0','1','_','l','e','a','r','n','.','t','x','t',0
state DW 'g','c','0','2','_','r','e','s','t','a','r','t','.','r','a','m','f',0
.data
gctx GENESIS_CTX <>
.code
PUBLIC mainCRTStartup
mainCRTStartup PROC
 sub rsp,28h
 lea rcx,gctx
 call Genesis_Create
 test eax,eax
 jnz bad1
 lea rcx,gctx
 lea rdx,fixture
 call Genesis_LearnText
 test eax,eax
 jnz bad2
 lea rcx,gctx
 call Genesis_CompactCsr
 test eax,eax
 jnz bad3
 lea rcx,gctx
 lea rdx,state
 call Genesis_Save
 test eax,eax
 jnz bad4
 lea rcx,gctx
 call Genesis_Destroy
 xor ecx,ecx
 call ExitProcess
bad1: mov ecx,501
 jmp done
bad2: mov ecx,502
 jmp done
bad3: mov ecx,503
 jmp done
bad4: mov ecx,504
done: call ExitProcess
 add rsp,28h
 ret
mainCRTStartup ENDP
END
