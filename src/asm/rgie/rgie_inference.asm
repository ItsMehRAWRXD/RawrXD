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
; RCX = GenesisState*, RDX = current_node_id, R8 = goal_hash
; Executes single bounded inference step through GenesisStep.
public rgie_infer_step
rgie_infer_step proc frame
sub rsp, 40
.allocstack 40
.endprolog
call GenesisGenerate
add rsp, 40
ret
rgie_infer_step endp
end











