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
; C ABI: int64_t rgie_graph_upsert_edge(void* state, uint32_t from_id, uint32_t to_id, uint32_t weight)
;   RCX = state, EDX = from_id, R8D = to_id, R9D = weight
; Adds `weight` observations of the edge from_id -> to_id to the engine's transition matrix, via
; RgieCore_EdgeUpsert (same register shape -> tail jump).
; Return: new saturated edge weight (>= 0), or -1 (ids >= vocab count set LastError = ERR_BADID).
; (The old body called GenesisLearn(state, text, len) with ids in the text/len registers.)
; PROPOSED ABI, see docs/rgie/BRIDGE_ABI_PROPOSAL.md
externdef RgieCore_EdgeUpsert:proc
public rgie_graph_upsert_edge
rgie_graph_upsert_edge proc
jmp RgieCore_EdgeUpsert
rgie_graph_upsert_edge endp
end
