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
; RCX = GenesisState*, RDX = uint32 from_id, R8 = uint32 to_id, R9D = weight
; Bridges RGIE graph updates directly into GenesisLearn.
public rgie_graph_upsert_edge
rgie_graph_upsert_edge proc frame
sub rsp, 40
.allocstack 40
.endprolog
call GenesisLearn
add rsp, 40
ret
rgie_graph_upsert_edge endp
end











