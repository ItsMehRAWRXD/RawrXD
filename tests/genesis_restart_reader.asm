OPTION CASEMAP:NONE
INCLUDE genesis_g19.inc
EXTERN Genesis_Create:PROC
EXTERN Genesis_Load:PROC
EXTERN Genesis_Destroy:PROC
EXTERN Genesis_UnifiedSync:PROC
EXTERN Genesis_UnifiedProjectionInit:PROC
EXTERN Genesis_UnifiedProjectionBindEdgeProvenance:PROC
EXTERN ExitProcess:PROC
.const
state DW 'g','c','0','2','_','r','e','s','t','a','r','t','.','r','a','m','f',0
.data
gctx GENESIS_CTX <>
ALIGN 8
owner dq 9 dup(0)
desc db 104 dup(0)
arena db 67648 dup(0)
mapf dd 1024 dup(0FFFFFFFFh)
mapr dd 1024 dup(0FFFFFFFFh)
prov db 65536 dup(0)
ep dd 2048 dup(0)
.code
PUBLIC mainCRTStartup
mainCRTStartup PROC
 sub rsp,58h
 lea rcx,gctx
 call Genesis_Create
 test eax,eax
 jnz bad1
 lea rcx,gctx
 lea rdx,state
 call Genesis_Load
 test eax,eax
 jnz bad2
 lea rax,gctx
 mov owner,rax
 mov DWORD PTR [owner+18h],1
 lea rcx,desc
 lea rdx,arena
 mov r8d,67648
 lea r9,mapf
 lea rax,mapr
 mov [rsp+20h],rax
 lea rax,prov
 mov [rsp+28h],rax
 mov QWORD PTR [rsp+30h],65536
 call Genesis_UnifiedProjectionInit
 test eax,eax
 jz bad3
 lea rcx,desc
 lea rdx,ep
 mov r8d,2048
 call Genesis_UnifiedProjectionBindEdgeProvenance
 test eax,eax
 jz bad4
 lea rcx,owner
 lea rdx,desc
 call Genesis_UnifiedSync
 cmp eax,1
 jne bad5
 cmp QWORD PTR [arena],0
 je bad6
 cmp QWORD PTR [arena+8],0
 je bad7
 mov rax,QWORD PTR [gctx+GENESIS_CTX.authoritative_generation]
 cmp rax,QWORD PTR [desc+30h]
 jne bad8
 lea rcx,gctx
 call Genesis_Destroy
 xor ecx,ecx
 call ExitProcess
bad1: mov ecx,511
 jmp done
bad2: mov ecx,512
 jmp done
bad3: mov ecx,513
 jmp done
bad4: mov ecx,514
 jmp done
bad5: mov ecx,515
 jmp done
bad6: mov ecx,516
 jmp done
bad7: mov ecx,517
 jmp done
bad8: mov ecx,518
done: call ExitProcess
 add rsp,58h
 ret
mainCRTStartup ENDP
END
