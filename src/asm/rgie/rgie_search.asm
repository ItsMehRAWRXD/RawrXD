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
; RCX = GenesisState*, RDX = node_id, R8 = goal_hash
public rgie_search_esp_aim
rgie_search_esp_aim proc frame
sub rsp, 40
.allocstack 40
.endprolog
call RgieCore_Aim
add rsp, 40
ret
rgie_search_esp_aim endp
end











