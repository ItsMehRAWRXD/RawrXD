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
; RCX = GenesisState*, RDX = seed_id, R8 = goal_hash
public rgie_generate_next
rgie_generate_next proc frame
sub rsp, 40
.allocstack 40
.endprolog
call GenesisGenerate
add rsp, 40
ret
rgie_generate_next endp
end











