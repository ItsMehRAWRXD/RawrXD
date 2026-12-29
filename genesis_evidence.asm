; B24 evidence reconciliation primitives. Standalone until harness certification.
INCLUDE genesis_g19.inc

.CODE

; RCX=hypothesis, RDX=check record. Returns CHECK_* and never silently
; upgrades confidence; contradictory PASS/FAIL results become CONFLICTED.
PUBLIC GenesisReconcileCheck
GenesisReconcileCheck PROC FRAME
    .ENDPROLOG
    test rcx,rcx
    jz reconcile_error
    test rdx,rdx
    jz reconcile_error
    cmp DWORD PTR [rcx].GENESIS_HYPOTHESIS.epistemic_state,EPI_CONFLICTED
    je reconcile_hold
    mov eax,DWORD PTR [rdx].GENESIS_CHECK_REC.hypothesis_id
    cmp eax,DWORD PTR [rcx].GENESIS_HYPOTHESIS.hypothesis_id
    jne reconcile_error
    mov eax,DWORD PTR [rdx].GENESIS_CHECK_REC.result
    cmp eax,CHECK_PASS
    je reconcile_pass
    cmp eax,CHECK_FAIL
    je reconcile_fail
    ret
reconcile_pass:
    cmp DWORD PTR [rcx].GENESIS_HYPOTHESIS.epistemic_state,EPI_REFUTED
    je reconcile_conflict
    mov DWORD PTR [rcx].GENESIS_HYPOTHESIS.epistemic_state,EPI_VERIFIED
    mov eax,CHECK_PASS
    ret
reconcile_fail:
    cmp DWORD PTR [rcx].GENESIS_HYPOTHESIS.epistemic_state,EPI_VERIFIED
    je reconcile_conflict
    mov DWORD PTR [rcx].GENESIS_HYPOTHESIS.epistemic_state,EPI_REFUTED
    mov eax,CHECK_FAIL
    ret
reconcile_conflict:
    mov DWORD PTR [rcx].GENESIS_HYPOTHESIS.epistemic_state,EPI_CONFLICTED
    or DWORD PTR [rcx].GENESIS_HYPOTHESIS.reasoning_flags,REASON_CONFLICT
    mov eax,CHECK_INCONCLUSIVE
    ret
reconcile_hold:
    mov eax,CHECK_INCONCLUSIVE
    ret
reconcile_error:
    mov eax,CHECK_ERROR
    ret
GenesisReconcileCheck ENDP

; RCX=evidence record, RDX=artifact SHA-256 (32 bytes), R8D=provenance,
; R9D=source id, [RSP+28h]=source offset, [RSP+30h]=source length,
; [RSP+38h]=evidence type, [RSP+40h]=evidence flags.
PUBLIC GenesisEvidenceLink
GenesisEvidenceLink PROC FRAME
    push rbx
    .PUSHREG rbx
    push rsi
    .PUSHREG rsi
    push r12
    .PUSHREG r12
    sub rsp,30h
    .ALLOCSTACK 30h
    .ENDPROLOG
    test rcx,rcx
    jz evidence_error
    test rdx,rdx
    jz evidence_error
    mov r12,rcx
    mov rbx,rcx
    mov rsi,rdx
    mov ecx,4
copy_hash:
    mov rax,QWORD PTR [rsi]
    mov QWORD PTR [rbx],rax
    add rsi,8
    add rbx,8
    dec ecx
    jnz copy_hash
    mov DWORD PTR [r12].GENESIS_EVIDENCE_REC.provenance_id,r8d
    mov DWORD PTR [r12].GENESIS_EVIDENCE_REC.source_id,r9d
    mov rax,QWORD PTR [rsp+70h]
    mov QWORD PTR [r12].GENESIS_EVIDENCE_REC.source_offset,rax
    mov rax,QWORD PTR [rsp+78h]
    mov QWORD PTR [r12].GENESIS_EVIDENCE_REC.source_length,rax
    mov eax,DWORD PTR [rsp+80h]
    mov DWORD PTR [r12].GENESIS_EVIDENCE_REC.evidence_type,eax
    mov eax,DWORD PTR [rsp+88h]
    mov DWORD PTR [r12].GENESIS_EVIDENCE_REC.evidence_flags,eax
    xor eax,eax
    jmp evidence_done
evidence_error:
    mov eax,GEN_ERR_ARGS
evidence_done:
    add rsp,30h
    pop r12
    pop rsi
    pop rbx
    ret
GenesisEvidenceLink ENDP
END
