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
; C ABI: int64_t rgie_plan_path(void* state, uint32_t start_id, uint32_t goal_id, uint32_t* path_out /*PLAN_MAX dwords*/)
;   RCX = state, EDX = start_id, R8D = goal_id, R9 = path_out
; Translation to RgieCore_Plan(state, goalIds*, goalCount, outPlan*): goal set = { start_id, goal_id }.
; Plan emits the goals first (path_out[0] = start_id, path_out[1] = goal_id) followed by each goal's
; two strongest learned continuations. Return: plan length (> 0) or -1 on a null state/path_out.
; This is a goal decomposition, NOT a shortest-path search: the core has no path search.
; PROPOSED ABI, see docs/rgie/BRIDGE_ABI_PROPOSAL.md
public rgie_plan_path
rgie_plan_path proc frame
sub rsp, 28h
.allocstack 28h
.endprolog
test rcx, rcx
jz @@fail
test r9, r9
jz @@fail
mov dword ptr [rsp+20h], edx
mov dword ptr [rsp+24h], r8d
lea rdx, [rsp+20h]
mov r8d, 2
call GenesisPlan
add rsp, 28h
ret
@@fail:
mov rax, -1
add rsp, 28h
ret
rgie_plan_path endp
end
