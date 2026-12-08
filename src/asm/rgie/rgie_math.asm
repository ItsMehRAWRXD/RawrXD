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
; C ABI: int rgie_math_eval(void* state, int opcode, int64_t a, int64_t b, int64_t* out128)
;   RCX = state, EDX = opcode (0 ADD,1 SUB,2 MUL,3 DIV,4 MOD), R8 = a, R9 = b, [rsp+28h] = out128 (2 qwords)
; This is exactly the register/stack shape of RgieCore_Arithmetic, so the bridge is a tail jump: the
; caller's 5th argument stays at [rsp+28h] for the ABI wrapper. (The old body re-framed the stack and
; lost the 5th argument, and its comment described a different register layout.)
; Return: RAX = RgieCore_Arithmetic status (0 ok, 1 overflow/carry, 3 div0, 4 bad op, 5 null out).
; PROPOSED ABI, see docs/rgie/BRIDGE_ABI_PROPOSAL.md
public rgie_math_eval
rgie_math_eval proc
jmp GenesisArithmetic
rgie_math_eval endp
end
