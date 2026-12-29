option casemap:none
.code
; ECX = pre_synaptic_act, EDX = post_synaptic_act, R8D = current_weight
; Computes bounded Hebbian weight update: clamp(w + ((pre * post) >> 8), -32768, 32767)
public rgie_hebbian_associate
rgie_hebbian_associate proc
mov eax, ecx
imul eax, edx
sar eax, 8
add eax, r8d
cmp eax, 32767
jle @@check_min
mov eax, 32767
ret
@@check_min:
cmp eax, -32768
jge @@done
mov eax, -32768
@@done:
ret
rgie_hebbian_associate endp
end











