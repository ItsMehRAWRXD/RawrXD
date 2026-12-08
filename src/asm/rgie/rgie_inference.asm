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
; C ABI: int64_t rgie_infer_step(void* state, uint32_t current_node_id, uint64_t goal_hash)
; One bounded inference step = generate the single next token from current_node_id: identical to
; rgie_generate_next (same registers), so this is a tail jump. Return: next id or -1.
; PROPOSED ABI, see docs/rgie/BRIDGE_ABI_PROPOSAL.md
externdef rgie_generate_next:proc
public rgie_infer_step
rgie_infer_step proc
jmp rgie_generate_next
rgie_infer_step endp
end
