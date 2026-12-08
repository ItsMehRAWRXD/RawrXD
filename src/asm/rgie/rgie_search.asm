option casemap:none
externdef GenesisSize:proc
externdef RgieCore_Init:proc
externdef GenesisIntern:proc
externdef GenesisLearn:proc
externdef GenesisEspScore:proc
externdef RgieCore_Aim:proc
externdef GenesisGenerate:proc
externdef GenesisArithmetic:proc
externdef GenesisPing:proc
externdef GenesisSetTscPerMs:proc
externdef GenesisPlan:proc
externdef GenesisVerify:proc
externdef GenesisTick:proc
externdef GenesisExecute:proc
externdef GenesisLastError:proc
.code
;
; C ABI: int64_t rgie_search_esp_aim(void* state, uint32_t node_id, uint64_t goal_hash)
;   RCX = state, EDX = node_id, R8 = goal_hash (ignored: the core AIM has no goal-hash input)
; Translation to RgieCore_Aim(state, ctxIds*, 1, outScores[256 qwords]): returns the id with the highest AIM
; score (> 0; lowest id on ties) or -1 if no learned continuation exists / null state.
; PROPOSED ABI, see docs/rgie/BRIDGE_ABI_PROPOSAL.md
public rgie_search_esp_aim
rgie_search_esp_aim proc frame
sub rsp, 828h
.allocstack 828h
.endprolog
test rcx, rcx
jz @@fail
mov dword ptr [rsp+20h], edx
lea rdx, [rsp+20h]
mov r8d, 1
lea r9, [rsp+28h]
call RgieCore_Aim
mov r8d, eax
mov rax, -1
xor r9d, r9d
xor r10d, r10d
@@scan:
cmp r10d, r8d
jae @@done
mov rdx, qword ptr [rsp+r10*8+28h]
cmp rdx, r9
jbe @@nx
mov r9, rdx
mov eax, r10d
@@nx:
inc r10d
jmp @@scan
@@done:
add rsp, 828h
ret
@@fail:
mov rax, -1
add rsp, 828h
ret
rgie_search_esp_aim endp
end
