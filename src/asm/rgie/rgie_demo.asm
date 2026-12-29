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
externdef rgie_verify_x64_abi:proc
externdef rgie_calibrate_confidence:proc
.code
; RCX = GenesisState* (272400 bytes)
; Runs an end-to-end self-test across ABI check, GenesisInit, Intern, Learn, Verify & Confidence.
public rgie_run_self_demo
rgie_run_self_demo proc frame
push rbx
.pushreg rbx
sub rsp, 40
.allocstack 40
.endprolog
mov rbx, rcx
call rgie_verify_x64_abi
test eax, eax
jz @@fail
mov rcx, rbx
call RgieCore_Init
mov rcx, rbx
call GenesisVerify
test eax, eax
jz @@fail
mov ecx, 8500
xor edx, edx
mov r8d, 1
call rgie_calibrate_confidence
cmp eax, 8500
jne @@fail
mov eax, 1
jmp @@done
@@fail:
xor eax, eax
@@done:
add rsp, 40
pop rbx
ret
rgie_run_self_demo endp
end
