OPTION CASEMAP:NONE
INCLUDE genesis_g19.inc
EXTERN Genesis_Create:PROC
EXTERN Genesis_Destroy:PROC
EXTERN Genesis_LearnText:PROC
EXTERN Genesis_RamfV4Save:PROC
EXTERN GB_RestoreV4:PROC
EXTERN ExitProcess:PROC
.const
text DW 'v','e','l','t','r','i','n',' ','w','i','n','d',0
path DW 'b','0','0','9','.','r','a','m','f',0
.data
ctx GENESIS_CTX <>
ctx2 GENESIS_CTX <>
.code
mainCRTStartup PROC
 sub rsp,28h
 lea rcx,ctx
 call Genesis_Create
 test eax,eax
 jnz f1
 lea rcx,ctx
 lea rdx,text
 call Genesis_LearnText
 test eax,eax
 jnz f2
 lea rcx,ctx
 lea rdx,path
 call Genesis_RamfV4Save
 test eax,eax
 jnz f3
 lea rcx,ctx
 call Genesis_Destroy
 lea rcx,ctx2
 call Genesis_Create
 test eax,eax
 jnz f4
 lea rcx,ctx2
 lea rdx,path
 call GB_RestoreV4
 test eax,eax
 jnz f5
 lea rcx,ctx2
 call Genesis_Destroy
 xor ecx,ecx
 call ExitProcess
f1: mov ecx,911
 jmp done
f2: mov ecx,912
 jmp done
f3: mov ecx,913
 jmp done
f4: mov ecx,914
 jmp done
f5: mov ecx,915
done: call ExitProcess
mainCRTStartup ENDP
END
