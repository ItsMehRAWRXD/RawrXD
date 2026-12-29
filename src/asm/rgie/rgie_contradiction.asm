option casemap:none
.code
; ECX = asserted_facts_mask, EDX = negated_facts_mask
; Returns EAX = bitwise contradiction mask (non-zero if any bit is both asserted & negated).
public rgie_detect_contradiction
rgie_detect_contradiction proc
mov eax, ecx
and eax, edx
ret
rgie_detect_contradiction endp
end











