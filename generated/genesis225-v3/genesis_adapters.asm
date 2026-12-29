; V3 generated adapter contracts. No universal argument reinterpretation.
OPTION CASEMAP:NONE
.CODE
PUBLIC GenesisInvokeLeafScalar,GenesisInvokeLeafBuffer,GenesisInvokeContext
GenesisInvokeLeafScalar PROC FRAME
    ; RCX=function, RDX=a1, R8=a2, R9=a3. Caller owns contract validation.
    test rcx,rcx
    jz adapter_bad
    sub rsp,20h
    .allocstack 20h
    .endprolog
    call rcx
    add rsp,20h
    ret
GenesisInvokeLeafScalar ENDP
GenesisInvokeLeafBuffer PROC FRAME
    ; RCX=function, RDX=buffer, R8=length, R9=capacity. No writes are assumed safe.
    jmp GenesisInvokeLeafScalar
GenesisInvokeLeafBuffer ENDP
GenesisInvokeContext PROC FRAME
    ; RCX=function, RDX=context, R8=a2, R9=a3. Context ownership stays with caller.
    jmp GenesisInvokeLeafScalar
GenesisInvokeContext ENDP
adapter_bad:
    mov eax,1
    ret
END
