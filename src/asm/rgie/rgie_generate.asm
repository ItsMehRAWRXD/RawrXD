option casemap:none
externdef GenesisSize:proc
externdef GenesisInit:proc
externdef GenesisIntern:proc
externdef GenesisLearn:proc
externdef GenesisEspScore:proc
externdef GenesisAim:proc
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
; C ABI: int64_t rgie_generate_next(void* state, uint32_t seed_id, uint64_t goal_hash)
;   RCX = state, EDX = seed_id, R8 = goal_hash (accepted for ABI compatibility; the core has no goal-hash input, ignored)
; Translation to RgieCore_Generate(state, seedIds*, 1, outIds*, maxLen = 1): returns the single next token id
; (>= 0) or -1 if nothing was generated (null state, unknown seed id, no learned continuation, cancelled, budget).
; PROPOSED ABI, see docs/rgie/BRIDGE_ABI_PROPOSAL.md
public rgie_generate_next
rgie_generate_next proc frame
sub rsp, 38h
.allocstack 38h
.endprolog
test rcx, rcx
jz @@fail
mov dword ptr [rsp+28h], edx
mov dword ptr [rsp+2Ch], 0FFFFFFFFh
mov qword ptr [rsp+20h], 1
lea rdx, [rsp+28h]
mov r8d, 1
lea r9, [rsp+2Ch]
call GenesisGenerate
test rax, rax
jz @@fail
mov eax, dword ptr [rsp+2Ch]
add rsp, 38h
ret
@@fail:
mov rax, -1
add rsp, 38h
ret
rgie_generate_next endp
end
