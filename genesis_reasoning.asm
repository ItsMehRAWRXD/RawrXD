; B23 native hypothesis lifecycle. Standalone until evidence harness certification.
INCLUDE genesis_g19.inc

.CODE

; RCX=hypothesis, EDX=subject, R8D=predicate, R9D=object,
; [RSP+28h]=check_id, [RSP+30h]=provenance_id.
PUBLIC GenesisHypothesisSeed
GenesisHypothesisSeed PROC FRAME
    .ENDPROLOG
    test rcx,rcx
    jz seed_fail
    mov DWORD PTR [rcx].GENESIS_HYPOTHESIS.hypothesis_id,INVALID_ID
    mov DWORD PTR [rcx].GENESIS_HYPOTHESIS.subject_id,edx
    mov DWORD PTR [rcx].GENESIS_HYPOTHESIS.predicate_id,r8d
    mov DWORD PTR [rcx].GENESIS_HYPOTHESIS.object_id,r9d
    mov DWORD PTR [rcx].GENESIS_HYPOTHESIS.epistemic_state,EPI_HYPOTHESIS
    mov DWORD PTR [rcx].GENESIS_HYPOTHESIS.evidence_flags,EVID_NONE
    mov DWORD PTR [rcx].GENESIS_HYPOTHESIS.confidence_q16,CONF_ZERO
    mov DWORD PTR [rcx].GENESIS_HYPOTHESIS.proposer_type,PROPOSER_NATIVE
    mov DWORD PTR [rcx].GENESIS_HYPOTHESIS.proposer_id,INVALID_ID
    mov eax,DWORD PTR [rsp+28h]
    mov DWORD PTR [rcx].GENESIS_HYPOTHESIS.check_id,eax
    mov eax,DWORD PTR [rsp+30h]
    mov DWORD PTR [rcx].GENESIS_HYPOTHESIS.provenance_id,eax
    mov DWORD PTR [rcx].GENESIS_HYPOTHESIS.contradiction_id,INVALID_ID
    mov QWORD PTR [rcx].GENESIS_HYPOTHESIS.generation,0
    mov DWORD PTR [rcx].GENESIS_HYPOTHESIS.estimated_cost,0
    mov DWORD PTR [rcx].GENESIS_HYPOTHESIS.reasoning_flags,REASON_REPRODUCIBLE
    xor eax,eax
    ret
seed_fail:
    mov eax,GEN_ERR_ARGS
    ret
GenesisHypothesisSeed ENDP

; RCX=hypothesis, RDX=check record. Only PASS/FAIL alter epistemic state.
PUBLIC GenesisApplyCheckResult
GenesisApplyCheckResult PROC FRAME
    .ENDPROLOG
    test rcx,rcx
    jz apply_fail
    test rdx,rdx
    jz apply_fail
    mov eax,DWORD PTR [rdx].GENESIS_CHECK_REC.result
    cmp eax,CHECK_PASS
    je apply_pass
    cmp eax,CHECK_FAIL
    je apply_refuted
    mov eax,CHECK_INCONCLUSIVE
    ret
apply_pass:
    mov DWORD PTR [rcx].GENESIS_HYPOTHESIS.epistemic_state,EPI_VERIFIED
    mov eax,DWORD PTR [rdx].GENESIS_CHECK_REC.check_id
    mov DWORD PTR [rcx].GENESIS_HYPOTHESIS.check_id,eax
    mov eax,DWORD PTR [rdx].GENESIS_CHECK_REC.provenance_id
    mov DWORD PTR [rcx].GENESIS_HYPOTHESIS.provenance_id,eax
    mov eax,CHECK_PASS
    ret
apply_refuted:
    mov DWORD PTR [rcx].GENESIS_HYPOTHESIS.epistemic_state,EPI_REFUTED
    mov eax,DWORD PTR [rdx].GENESIS_CHECK_REC.check_id
    mov DWORD PTR [rcx].GENESIS_HYPOTHESIS.check_id,eax
    mov eax,DWORD PTR [rdx].GENESIS_CHECK_REC.provenance_id
    mov DWORD PTR [rcx].GENESIS_HYPOTHESIS.provenance_id,eax
    mov eax,CHECK_FAIL
    ret
apply_fail:
    mov eax,CHECK_ERROR
    ret
GenesisApplyCheckResult ENDP

; RCX=array, EDX=count, R8=revision. Refuted/verified/supported become stale.
PUBLIC GenesisMarkRevisionStale
GenesisMarkRevisionStale PROC FRAME
    .ENDPROLOG
    test rcx,rcx
    jz stale_done
    test edx,edx
    jz stale_done
stale_loop:
    mov eax,DWORD PTR [rcx].GENESIS_HYPOTHESIS.epistemic_state
    cmp eax,EPI_SUPPORTED
    je stale_mark
    cmp eax,EPI_VERIFIED
    je stale_mark
    cmp eax,EPI_REFUTED
    jne stale_next
stale_mark:
    mov DWORD PTR [rcx].GENESIS_HYPOTHESIS.epistemic_state,EPI_STALE
    or DWORD PTR [rcx].GENESIS_HYPOTHESIS.reasoning_flags,REASON_STALE OR REASON_REVISION
stale_next:
    add rcx,SIZEOF GENESIS_HYPOTHESIS
    dec edx
    jnz stale_loop
stale_done:
    xor eax,eax
    ret
GenesisMarkRevisionStale ENDP
END
