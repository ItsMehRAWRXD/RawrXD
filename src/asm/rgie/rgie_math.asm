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
; ECX = opcode (0=ADD,1=SUB,2=MUL,3=DIV), EDX = a, R8D = b, R9 = int64* out
; Delegates to verified GenesisArithmetic routine.
public rgie_math_eval
rgie_math_eval proc frame
sub rsp, 40
.allocstack 40
.endprolog
call GenesisArithmetic
add rsp, 40
ret
rgie_math_eval endp
end











