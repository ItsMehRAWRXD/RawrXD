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
; RCX = GenesisState*, RDX = start_id, R8 = goal_id, R9 = uint32* path_out
public rgie_plan_path
rgie_plan_path proc frame
sub rsp, 40
.allocstack 40
.endprolog
call GenesisPlan
add rsp, 40
ret
rgie_plan_path endp
end











