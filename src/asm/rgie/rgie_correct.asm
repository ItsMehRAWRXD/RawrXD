option casemap:none
.code
; ECX = current_state_mask, EDX = contradiction_mask, R8D = fallback_safe_mask
; Clears contradicted bits and applies safe invariant mask.
public rgie_self_correct_mask
rgie_self_correct_mask proc
not edx
and ecx, edx
or ecx, r8d
mov eax, ecx
ret
rgie_self_correct_mask endp
end











