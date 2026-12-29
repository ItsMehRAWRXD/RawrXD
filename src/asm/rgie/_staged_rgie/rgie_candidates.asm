INCLUDE rgie.inc
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC



__IMPL_RgieCandidates_Generate EQU 1;============================================================================== ; rgie_candidates.asm ??? Response Candidate Generation (RGIE Module 025) ; Generates response variants from templates + slots. ;==============================================================================  INCLUDE rgie.inc  .code  ;--------------------------------------------------------------------------- ; RgieCandidates_Generate ;   rcx = ctx ;   rdx = template_ptr (null-terminated string with {slot} markers) ;   r8  = slot_values_ptr (array of null-terminated strings) ;   r9  = slot_count ;   [rsp+40] = out_candidates_ptr ; Returns: rax = candidate count ;--------------------------------------------------------------------------- PUBLIC RgieCandidates_Generate RgieCandidates_Generate PROC     push rbx     push rsi     push rdi     push r12     push r13     sub rsp, 48     .endprolog      mov rbx, rcx     mov rsi, rdx              ; template     mov r12, r8               ; slot values     mov r13, r9               ; slot count     mov rdi, [rsp + 48]       ; out array      xor rbx, rbx              ; candidate count     xor rax, rax              ; template scan .scan_loop:     movzx r8d, byte [rsi + rax]     test r8b, r8b     jz .emit     cmp r8b, '{'     jne .next_char     ; find closing }     inc rax     mov r9, rax .find_brace:     movzx r10d, byte [rsi + r10]     test r10b, r10b     jz .bad_template     cmp r10b, '}'     je .found_brace     inc r10     jmp .find_brace .found_brace:     ; extract slot name [r9, r10)     ; match with slot values     ; simplified: use first slot value     mov r9, [r12]             ; first slot value     mov [rdi + rbx * 8], r9     inc rbx     mov rax, r10     inc rax     jmp .scan_loop .next_char:     inc rax     jmp .scan_loop .emit:     ; emit final candidate     mov [rdi + rbx * 8], 0    ; null terminator     mov rax, rbx     jmp .done .bad_template:     xor rbx, rbx .done:     mov rax, rbx     add rsp, 48     pop r13     pop r12     pop rdi     pop rsi     pop rbx     ret RgieCandidates_Generate ENDP
END
