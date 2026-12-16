option casemap:none



; ============================================================



; GENESIS SEMANTIC LEARNING



;



; Native x64 MASM



; Windows x64 ABI



; No imports or external runtime.



;



; Caller-owned, nonoverlapping memory buffers.



; Caller synchronizes concurrent mutations.



; ============================================================



PUBLIC gl_init



PUBLIC gl_bytes



PUBLIC gl_validate



PUBLIC gl_teach



PUBLIC gl_parse



PUBLIC gl_match



PUBLIC gl_ruleok



PUBLIC gl_samepattern



PUBLIC gl_selftest



PUBLIC gl_debug_stage



PUBLIC gl_debug_count



PUBLIC gl_debug_src



PUBLIC gl_debug_dst



PUBLIC gl_debug_model



PUBLIC gl_debug_rule



PUBLIC gl_debug_confirm



PUBLIC gl_debug_index



GL_MAGIC       EQU 314C5347h



GL_VERSION     EQU 1



GL_MAXSYM      EQU 512



GL_MAXTOK      EQU 16



GL_MAXRULE     EQU 64



GL_HEADER      EQU 16



GL_ROWSIZE     EQU 96



GL_BYTES       EQU GL_HEADER + GL_MAXRULE * GL_ROWSIZE



; Model header.



GL_HMAGIC      EQU 0



GL_HVERSION    EQU 4



GL_HCOUNT      EQU 8



GL_HRESERVED   EQU 12



; Learned semantic rule.



GL_N           EQU 0



GL_INTENT      EQU 4



GL_PRED        EQU 8



GL_MASK        EQU 12



GL_FIRSTA      EQU 16



GL_FIRSTB      EQU 20



GL_CONFIRMED   EQU 24



GL_RESERVED    EQU 28



GL_PATTERN     EQU 32



; Semantic operation identifiers.



; Assertions and retractions are proposals only.



GL_QUERY       EQU 1



GL_ASSERT      EQU 2



GL_RETRACT     EQU 3



; Learned variable slots.



; Encoded as unsigned 32-bit to avoid MASM immediate-size issues.



GL_SLOT_A      EQU 0FFFFFFFFh



GL_SLOT_B      EQU 0FFFFFFFEh



; Training record, 84 bytes.



;



; DWORD token_count



; DWORD intent



; DWORD predicate



; DWORD subject



; DWORD object



; DWORD tokens[16]



;



; Subject/object zero means unknown in a query.



GL_TN          EQU 0



GL_TI          EQU 4



GL_TP          EQU 8



GL_TA          EQU 12



GL_TB          EQU 16



GL_TTOK        EQU 20



GL_TEACHBYTES  EQU 84



; Parse request, 84 bytes.



;



; DWORD token_count



; DWORD context_alias_1



; DWORD context_entity_1



; DWORD context_alias_2



; DWORD context_entity_2



; DWORD tokens[16]



;



; Alias/entity pairs may both be zero.



; Context aliases are resolved only in entity slots.



GL_PN          EQU 0



GL_PA1         EQU 4



GL_PE1         EQU 8



GL_PA2         EQU 12



GL_PE2         EQU 16



GL_PTOK        EQU 20



GL_PARSEBYTES  EQU 84



; Parse result:



;



; DWORD intent



; DWORD predicate



; DWORD subject



; DWORD object



GL_RESULTBYTES  EQU 16



.data



ALIGN 8



gl_debug_stage dd 0



gl_debug_count dd 0



gl_debug_src   dq 0



gl_debug_dst   dq 0



gl_debug_model dq 0



gl_debug_rule  dq 0



gl_debug_confirm dq 0



gl_debug_index dd 0



diag_name   db "gl_diag.txt", 0



hDiagFile   dq 0



.code



EXTERN CreateFileA:PROC



EXTERN WriteFile:PROC



EXTERN CloseHandle:PROC



; ============================================================



; DIAGNOSTIC: write stage marker to gl_diag.txt



; ECX = stage value (32-bit)



; EAX = 1 success, 0 failure



; ============================================================



.const



gld_filename db "gl_diag.txt",0



gld_hex      db "0123456789ABCDEF"



.code



gl_diag_write PROC FRAME



    sub rsp,58h



    .allocstack 58h



    .endprolog



    ; Stack layout:



    ; 00h-1Fh = shadow space



    ; 20h-37h = additional API arguments



    ; 38h     = stage



    ; 3Ch     = bytes written



    ; 40h     = file handle



    ; 48h-51h = diagnostic text



    mov DWORD PTR [rsp+38h],ecx



    mov DWORD PTR [rsp+3Ch],0



    ; Open/create file on first call only



    cmp QWORD PTR [hDiagFile], 0



    jne gld_have_handle



    lea rcx,gld_filename



    mov edx,40000000h           ; GENERIC_WRITE



    mov r8d,1                   ; FILE_SHARE_READ



    xor r9d,r9d                 ; lpSecurityAttributes



    mov QWORD PTR [rsp+20h],4   ; OPEN_ALWAYS



    mov QWORD PTR [rsp+28h],80h ; FILE_ATTRIBUTE_NORMAL



    mov QWORD PTR [rsp+30h],0   ; hTemplateFile



    call CreateFileA



    cmp rax,-1



    je gld_done



    mov QWORD PTR [rsp+40h],rax



    mov QWORD PTR [hDiagFile],rax



gld_have_handle:



    mov rcx,QWORD PTR [hDiagFile]



    ; Convert stage to eight hexadecimal digits.



    mov eax,DWORD PTR [rsp+38h]



    lea r10,gld_hex



    lea r11,[rsp+48h]



    mov ecx,8



gld_convert:



    mov edx,eax



    shr edx,28



    mov dl,BYTE PTR [r10+rdx]



    mov BYTE PTR [r11],dl



    shl eax,4



    inc r11



    dec ecx



    jnz gld_convert



    mov BYTE PTR [rsp+50h],13



    mov BYTE PTR [rsp+51h],10



    ; WriteFile(handle, buffer, 10, &written, NULL)



    lea rdx,[rsp+48h]



    mov r8d,10



    lea r9,[rsp+3Ch]



    mov QWORD PTR [rsp+20h],0   ; lpOverlapped = NULL



    call WriteFile



    test eax,eax



    jz gld_write_failed



    cmp DWORD PTR [rsp+3Ch],10



    jne gld_write_failed



    mov eax,1



    jmp gld_done



gld_write_failed:



    xor eax,eax



gld_done:



    add rsp,58h



    ret



gl_diag_write ENDP



; ============================================================



; MODEL SIZE QUERY



; ============================================================



gl_bytes PROC



    mov eax, GL_BYTES



    ret



gl_bytes ENDP



; ============================================================



; INITIALIZE CALLER-OWNED SEMANTIC MODEL



;



; RCX model buffer



; EDX exact buffer capacity



;



; EAX = 1 success, 0 invalid.



; ============================================================



gl_init PROC



    test rcx, rcx



    jz gli_bad



    cmp edx, GL_BYTES



    jne gli_bad



    push rdi



    mov r8, rcx



    mov rdi, rcx



    xor eax, eax



    mov ecx, GL_BYTES / 4



    cld



    rep stosd



    mov DWORD PTR [r8 + GL_HMAGIC], GL_MAGIC



    mov DWORD PTR [r8 + GL_HVERSION], GL_VERSION



    pop rdi



    mov eax, 1



    ret



gli_bad:



    xor eax, eax



    ret



gl_init ENDP



; ============================================================



; VALIDATE MODEL BUFFER



;



; RCX = model buffer



; EDX = buffer capacity (must equal GL_BYTES)



;



; EAX = 1 valid, 0 invalid.



; ============================================================



gl_validate PROC



    push rbx



    push rsi



    push rdi



    push r12



    push r13



    test rcx, rcx



    jz glv_bad



    cmp DWORD PTR [rcx + GL_HMAGIC], GL_MAGIC



    jne glv_bad



    cmp DWORD PTR [rcx + GL_HVERSION], GL_VERSION



    jne glv_bad



    mov rbx, rcx



    mov r13d, DWORD PTR [rbx + GL_HCOUNT]



    cmp r13d, GL_MAXRULE



    ja glv_bad



    cmp DWORD PTR [rbx + GL_HRESERVED], 0



    jne glv_bad



    mov edx, DWORD PTR [rbx + GL_HCOUNT]



    lea rsi, [rbx + GL_HEADER]



    xor edi, edi



glv_row:



    cmp edi, r13d



    jae glv_good



    mov rcx, rsi



    call gl_ruleok



    test eax, eax



    jz glv_bad



    add rsi, GL_ROWSIZE



    inc edi



    jmp glv_row



glv_good:



    mov eax, 1



    jmp glv_done



glv_bad:



    xor eax, eax



glv_done:



    pop r13



    pop r12



    pop rdi



    pop rsi



    pop rbx



    ret



gl_validate ENDP



; ============================================================



; VALIDATE SINGLE SEMANTIC RULE



;



; RCX = rule pointer



;



; EAX = 1 valid, 0 invalid.



; ============================================================



gl_ruleok PROC



    test rcx, rcx



    jz glro_bad



    mov eax, DWORD PTR [rcx + GL_N]



    cmp eax, 1



    jb glro_bad



    cmp eax, GL_MAXTOK



    ja glro_bad



    mov eax, DWORD PTR [rcx + GL_INTENT]



    cmp eax, GL_QUERY



    jb glro_bad



    cmp eax, GL_RETRACT



    ja glro_bad



    mov eax, DWORD PTR [rcx + GL_PRED]



    test eax, eax



    jz glro_bad



    mov eax, DWORD PTR [rcx + GL_MASK]



    cmp eax, 3



    ja glro_bad



    xor r8d, r8d



glro_token:



    cmp r8d, DWORD PTR [rcx + GL_N]



    jae glro_good



    lea r10, [rcx + r8 * 4]



    mov eax, DWORD PTR [r10 + 32]



    cmp eax, GL_SLOT_A



    je glro_next



    cmp eax, GL_SLOT_B



    je glro_next



    cmp eax, 1



    jb glro_bad



    cmp eax, GL_MAXSYM



    ja glro_bad



glro_next:



    inc r8d



    jmp glro_token



glro_good:



    mov eax, 1



    ret



glro_bad:



    xor eax, eax



    ret



gl_ruleok ENDP



; ============================================================



; COMPARE TWO SEMANTIC RULES FOR PATTERN EQUALITY



;



; RCX = rule A



; RDX = rule B



;



; EAX = 1 same pattern, 0 different.



; ============================================================



gl_samepattern PROC



    ; Compare token count and intent (first 8 bytes).



    mov rax,QWORD PTR [rcx]



    cmp rax,QWORD PTR [rdx]



    jne glsp_different



    ; Compare predicate and role mask (next 8 bytes).



    mov rax,QWORD PTR [rcx+8]



    cmp rax,QWORD PTR [rdx+8]



    jne glsp_different



    ; Compare all 16 abstract token positions.



    xor r8d,r8d



glsp_compare:



    mov eax,DWORD PTR [rcx+r8*4+32]



    cmp eax,DWORD PTR [rdx+r8*4+32]



    jne glsp_different



    inc r8d



    cmp r8d,16



    jb glsp_compare



    mov eax,1



    ret



glsp_different:



    xor eax,eax



    ret



gl_samepattern ENDP



; ============================================================



; LEARN A SEMANTIC TRANSFORMATION



;



; RCX = model



; RDX = training record



; R8D = training record size, 84



;



; EAX:



;   1 new pattern learned or existing pattern confirmed



;   2 repeated example, no change



;  -1 invalid input



;  -2 model capacity exhausted



;



; A second distinct binding confirms generalization.



; Repeating an identical example does not count as



; independent confirmation.



;



; This procedure does not execute the learned intent.



; ============================================================



gl_teach PROC



    push rbx



    push rsi



    push rdi



    push r12



    push r13



    push r14



    push r15



    sub rsp, 0A0h



    test rdx, rdx



    jz glt_bad



    cmp r8d, GL_TEACHBYTES



    jne glt_bad



    mov rbx, rcx



    mov rsi, rdx



    mov edx, GL_BYTES



    call gl_validate



    test eax, eax



    jz glt_bad



    mov DWORD PTR [gl_debug_stage], 31



    mov ecx, 31



        call gl_diag_write



    lea rdi, [rsp + 20h]



    mov ecx, GL_ROWSIZE / 8



    xor eax, eax



    cld



    rep stosq



    lea rdi, [rsp + 20h]



    mov DWORD PTR [gl_debug_stage], 32



    mov ecx, 32



        call gl_diag_write



    mov eax, DWORD PTR [rsi + GL_TN]



    cmp eax, 1



    jb glt_bad



    cmp eax, GL_MAXTOK



    ja glt_bad



    mov DWORD PTR [rdi + GL_N], eax



    mov eax, DWORD PTR [rsi + GL_TI]



    mov DWORD PTR [rdi + GL_INTENT], eax



    mov eax, DWORD PTR [rsi + GL_TP]



    mov DWORD PTR [rdi + GL_PRED], eax



    mov r13d, DWORD PTR [rsi + GL_TA]



    mov r14d, DWORD PTR [rsi + GL_TB]



    mov DWORD PTR [rdi + GL_FIRSTA], r13d



    mov DWORD PTR [rdi + GL_FIRSTB], r14d



    xor eax, eax



    test r13d, r13d



    jz glt_maskb



    or eax, 1



glt_maskb:



    test r14d, r14d



    jz glt_maskdone



    or eax, 2



glt_maskdone:



    mov DWORD PTR [rdi + GL_MASK], eax



    xor r12d, r12d



glt_token:



    cmp r12d, DWORD PTR [rdi + GL_N]



    jae glt_candidate



    mov eax, DWORD PTR [rsi + r12 * 4 + GL_TTOK]



    cmp eax, 1



    jb glt_bad



    cmp eax, GL_MAXSYM



    ja glt_bad



    cmp eax, r13d



    je glt_slot_a



    cmp eax, r14d



    je glt_slot_b



    jmp glt_store



glt_slot_a:



    mov eax, GL_SLOT_A



    jmp glt_store



glt_slot_b:



    mov eax, GL_SLOT_B



glt_store:



    mov DWORD PTR [rdi + r12 * 4 + GL_PATTERN], eax



    inc r12d



    jmp glt_token



glt_candidate:



    mov DWORD PTR [gl_debug_stage], 33



    mov ecx, 33



        call gl_diag_write



    mov rcx, rdi



    call gl_ruleok



    test eax, eax



    jz glt_bad



    lea r15, [rbx + GL_HEADER]



    mov DWORD PTR [rsp + 80h], 0



glt_scan:



    mov eax, DWORD PTR [rsp + 80h]



    mov edx, DWORD PTR [rbx + GL_HCOUNT]



    cmp edx, GL_MAXRULE



    ja glt_invalid



    cmp eax, edx



    jae glt_append



    ; Calculate existing rule address.



    imul eax, 96



    lea r15, [rbx + rax + 16]



    ; Compare the existing abstract pattern



    ; against the newly constructed candidate.



    mov rcx, r15



    lea rdx, [rsp + 20h]



    call gl_samepattern



    ; Preserve result before any diagnostic call.



    mov DWORD PTR [rsp + 84h], eax



    cmp eax, 1



    je glt_existing



    test eax, eax



    jnz glt_invalid



    inc DWORD PTR [rsp + 80h]



    jmp glt_scan



glt_existing:



    ; Recover validated matching rule index.



    mov eax, DWORD PTR [rsp + 80h]



    mov edx, DWORD PTR [rbx + GL_HCOUNT]



    cmp edx, GL_MAXRULE



    ja glt_invalid



    cmp eax, edx



    jae glt_invalid



    ; Reconstruct existing-rule address.



    imul eax, 96



    lea r15, [rbx + rax + 16]



    ; Recover candidate address independently.



    lea r10, [rsp + 20h]



    ; Diagnostic: capture model, rule, index, confirmation addresses



    mov QWORD PTR [gl_debug_model], rbx



    mov QWORD PTR [gl_debug_rule], r15



    mov DWORD PTR [gl_debug_index], eax



    lea r8, [r15 + GL_CONFIRMED]



    mov QWORD PTR [gl_debug_confirm], r8



    mov DWORD PTR [gl_debug_stage], 344



    ; Already confirmed?






    mov eax, DWORD PTR [r15 + GL_CONFIRMED]



    mov DWORD PTR [gl_debug_stage], 345



    cmp eax, 1



    je glt_unchanged



    test eax, eax



    jnz glt_invalid



    ; Compare original and new subject bindings.






    mov eax, DWORD PTR [r10 + GL_FIRSTA]






    cmp eax, DWORD PTR [r15 + GL_FIRSTA]






    jne glt_confirm



    ; Compare original and new object bindings.






    mov eax, DWORD PTR [r10 + GL_FIRSTB]






    cmp eax, DWORD PTR [r15 + GL_FIRSTB]






    je glt_unchanged



glt_confirm:






    mov DWORD PTR [gl_debug_stage], 346



    mov DWORD PTR [r15 + GL_CONFIRMED], 1



    mov DWORD PTR [gl_debug_stage], 347



    mov eax, 1



    jmp glt_done



glt_unchanged:



    mov eax, 2



    jmp glt_done



glt_append:



    mov eax, DWORD PTR [rbx + GL_HCOUNT]



    cmp eax, GL_MAXRULE



    jae glt_full



    ; Compute destination from validated rule count.



    imul eax, 96



    lea r15, [rbx + rax + 16]



    ; Restore the exact candidate source.



    lea rsi, [rsp + 20h]



    mov rdi, r15



    ; Copy exactly 96 bytes (12 QWORDs).



    mov ecx, 12



    mov DWORD PTR [gl_debug_stage], 35



    mov QWORD PTR [gl_debug_src], rsi



    mov QWORD PTR [gl_debug_dst], rdi



    mov DWORD PTR [gl_debug_count], ecx



    mov ecx, 35



        call gl_diag_write



    mov ecx, 12



    cld



    rep movsq



    inc DWORD PTR [rbx + GL_HCOUNT]



    mov DWORD PTR [gl_debug_stage], 36



    mov ecx, 36



        call gl_diag_write



    mov eax, 1



    jmp glt_done



glt_full:



    mov eax, -2



    jmp glt_done



glt_bad:



    mov eax, -1



glt_invalid:



    jmp glt_bad



glt_done:



    add rsp, 0A0h



    pop r15



    pop r14



    pop r13



    pop r12



    pop rdi



    pop rsi



    pop rbx



    ret



gl_teach ENDP



; ============================================================



; MATCH AN UTTERANCE AGAINST A LEARNED SEMANTIC PATTERN



;



; RCX validated semantic rule



; RDX validated parse request



; R8 candidate result



;



; EAX:



;   -1 no supported interpretation



;   >=0 specificity score (number of literal tokens)



;



; Context references resolve only inside entity slots.



; Repeated slots must resolve to identical entity IDs.



; ============================================================



gl_match PROC



    push rbx



    push rsi



    push rdi



    push r12



    push r13



    push r14



    push r15



    mov rbx, rcx



    mov rsi, rdx



    mov rdi, r8



    mov eax, DWORD PTR [rbx + GL_N]



    cmp eax, DWORD PTR [rsi + GL_PN]



    jne glm_bad



    xor r12d, r12d



    xor r13d, r13d



    xor r14d, r14d



    xor r15d, r15d



glm_token:



    cmp r15d, DWORD PTR [rbx + GL_N]



    jae glm_evidence



    mov edx, DWORD PTR [rbx + r15 * 4 + GL_PATTERN]



    mov eax, DWORD PTR [rsi + r15 * 4 + GL_PTOK]



    cmp edx, GL_SLOT_A



    je glm_context



    cmp edx, GL_SLOT_B



    je glm_context



    cmp eax, edx



    jne glm_bad



    inc r14d



    jmp glm_next



glm_context:



    cmp eax, DWORD PTR [rsi + GL_PA1]



    jne glm_context2



    mov eax, DWORD PTR [rsi + GL_PE1]



    jmp glm_bind



glm_context2:



    cmp eax, DWORD PTR [rsi + GL_PA2]



    jne glm_bind



    mov eax, DWORD PTR [rsi + GL_PE2]



glm_bind:



    test eax, eax



    jz glm_bad



    cmp edx, GL_SLOT_A



    jne glm_bindb



    test r12d, r12d



    jz glt_seta



    cmp r12d, eax



    jne glm_bad



    jmp glm_next



glt_seta:



    mov r12d, eax



    jmp glm_next



glm_bindb:



    test r13d, r13d



    jz glt_setb



    cmp r13d, eax



    jne glm_bad



    jmp glm_next



glt_setb:



    mov r13d, eax



glm_next:



    inc r15d



    jmp glm_token



glm_evidence:



    cmp DWORD PTR [rbx + GL_CONFIRMED], 1



    je glm_publish



    cmp r12d, DWORD PTR [rbx + GL_FIRSTA]



    jne glm_bad



    cmp r13d, DWORD PTR [rbx + GL_FIRSTB]



    jne glm_bad



glm_publish:



    mov eax, DWORD PTR [rbx + GL_INTENT]



    mov DWORD PTR [rdi], eax



    mov eax, DWORD PTR [rbx + GL_PRED]



    mov DWORD PTR [rdi + 4], eax



    mov DWORD PTR [rdi + 8], r12d



    mov DWORD PTR [rdi + 12], r13d



    mov eax, r14d



    jmp glm_done



glm_bad:



    mov eax, -1



glm_done:



    pop r15



    pop r14



    pop r13



    pop r12



    pop rdi



    pop rsi



    pop rbx



    ret



gl_match ENDP



; ============================================================



; LEARNED SEMANTIC PARSING



;



; RCX semantic model



; RDX parse request



; R8 output result, 16 bytes



; R9D exact request size, 84



;



; EAX:



;   1 supported interpretation



;   0 no supported interpretation



;  -1 invalid arguments or model



;  -2 competing interpretations at equal specificity



;



; Output remains unchanged unless return value is 1.



; ============================================================



gl_parse PROC



    push rbx



    push rsi



    push rdi



    push r12



    push r13



    push r14



    push r15



    sub rsp, 80h



    test rdx, rdx



    jz glp_bad



    test r8, r8



    jz glp_bad



    cmp r9d, GL_PARSEBYTES



    jne glp_bad



    mov rbx, rcx



    mov rsi, rdx



    mov rdi, r8



    mov edx, GL_BYTES



    call gl_validate



    test eax, eax



    jz glp_bad



    mov r14d, DWORD PTR [rsi + GL_PN]



    cmp r14d, 1



    jb glp_bad



    cmp r14d, GL_MAXTOK



    ja glp_bad



    mov ecx, GL_PA1



glp_context:



    mov eax, DWORD PTR [rsi + rcx]



    mov edx, DWORD PTR [rsi + rcx + 4]



    cmp eax, GL_MAXSYM



    ja glp_bad



    cmp edx, GL_MAXSYM



    ja glp_bad



    test eax, eax



    jnz glp_nonzero



    test edx, edx



    jnz glp_bad



    jmp glp_contextnext



glp_nonzero:



    test edx, edx



    jz glp_bad



glp_contextnext:



    add ecx, 8



    cmp ecx, GL_PTOK



    jb glp_context



    mov eax, DWORD PTR [rsi + GL_PA1]



    test eax, eax



    jz glp_tokens



    cmp eax, DWORD PTR [rsi + GL_PA2]



    je glp_bad



glp_tokens:



    xor ecx, ecx



glp_tokencheck:



    cmp ecx, r14d



    jae glp_search



    mov eax, DWORD PTR [rsi + rcx * 4 + GL_PTOK]



    cmp eax, 1



    jb glp_bad



    cmp eax, GL_MAXSYM



    ja glp_bad



    inc ecx



    jmp glp_tokencheck



glp_search:



    lea r12, [rbx + GL_HEADER]



    mov r13d, DWORD PTR [rbx + GL_HCOUNT]



    mov r15d, -1



    mov DWORD PTR [rsp + 40h], 0



glp_rule:



    test r13d, r13d



    jz glp_finish



    mov rcx, r12



    mov rdx, rsi



    lea r8, [rsp + 20h]



    call gl_match



    test eax, eax



    js glp_next



    cmp eax, r15d



    jg glp_better



    jl glp_next



    mov rax, [rsp + 20h]



    cmp rax, [rsp + 30h]



    jne glp_conflict



    mov rax, [rsp + 28h]



    cmp rax, [rsp + 38h]



    jne glp_conflict



    jmp glp_next



glp_conflict:



    mov DWORD PTR [rsp + 40h], 1



    jmp glp_next



glp_better:



    mov r15d, eax



    mov rax, [rsp + 20h]



    mov [rsp + 30h], rax



    mov rax, [rsp + 28h]



    mov [rsp + 38h], rax



    mov DWORD PTR [rsp + 40h], 0



glp_next:



    add r12, GL_ROWSIZE



    dec r13d



    jmp glp_rule



glp_finish:



    cmp r15d, 0



    jl glp_unknown



    cmp DWORD PTR [rsp + 40h], 0



    jne glp_ambiguous



    mov rax, [rsp + 30h]



    mov [rdi], rax



    mov rax, [rsp + 38h]



    mov [rdi + 8], rax



    mov eax, 1



    jmp glp_done



glp_unknown:



    xor eax, eax



    jmp glp_done



glp_ambiguous:



    mov eax, -2



    jmp glp_done



glp_bad:



    mov eax, -1



glp_done:



    add rsp, 80h



    pop r15



    pop r14



    pop r13



    pop r12



    pop rdi



    pop rsi



    pop rbx



    ret



gl_parse ENDP



; ============================================================



; GL_SELFTEST



;



; RCX = writable model buffer (GL_BYTES)



;



; EAX:



;   0  all tests passed



;   1..10 failing stage



;  -1 invalid scratch argument



; ============================================================



gl_selftest PROC

    sub rsp, 28h

    mov rbx, rcx

    test rbx, rbx
    jz gls_bad

    ; Stage 1: Initialize empty model.

    mov edx, GL_BYTES

    mov rcx, rbx

    call gl_init

    cmp eax, 1
    jne gls_fail1

    ; Stage 2: Validate empty model.

    mov rcx, rbx
    mov edx, GL_BYTES

    call gl_validate

    cmp eax, 1
    jne gls_fail2

    ; Stage 3: Build and teach a training record.
    ; Record: "iris sees moss"
    ;   token_count = 3
    ;   intent      = GL_ASSERT (2)
    ;   predicate   = 3  ("sees")
    ;   subject     = 1  ("iris")
    ;   object      = 2  ("moss")
    ;   tokens      = [1, 3, 2]

    lea rdx, [rsp + 20h]          ; training record on stack

    mov DWORD PTR [rdx + GL_TN],  3
    mov DWORD PTR [rdx + GL_TI],  GL_ASSERT
    mov DWORD PTR [rdx + GL_TP],  3
    mov DWORD PTR [rdx + GL_TA],  1
    mov DWORD PTR [rdx + GL_TB],  2
    mov DWORD PTR [rdx + GL_TTOK + 0], 1
    mov DWORD PTR [rdx + GL_TTOK + 4], 3
    mov DWORD PTR [rdx + GL_TTOK + 8], 2

    mov rcx, rbx
    mov r8d, GL_TEACHBYTES

    call gl_teach

    cmp eax, 1
    jne gls_fail3

    ; Stage 4: Validate model after teaching.

    mov rcx, rbx
    mov edx, GL_BYTES

    call gl_validate

    cmp eax, 1
    jne gls_fail4

    ; Stage 5: Parse a matching utterance.
    ; Request: "iris sees moss"
    ;   token_count = 3
    ;   aliases     = 0, 0
    ;   entities    = 0, 0
    ;   tokens      = [1, 3, 2]

    lea rdx, [rsp + 60h]          ; parse request on stack

    mov DWORD PTR [rdx + GL_PN],  3
    mov DWORD PTR [rdx + GL_PA1], 0
    mov DWORD PTR [rdx + GL_PE1], 0
    mov DWORD PTR [rdx + GL_PA2], 0
    mov DWORD PTR [rdx + GL_PE2], 0
    mov DWORD PTR [rdx + GL_PTOK + 0], 1
    mov DWORD PTR [rdx + GL_PTOK + 4], 3
    mov DWORD PTR [rdx + GL_PTOK + 8], 2

    lea r8, [rsp + 80h]           ; parse result on stack

    mov rcx, rbx
    mov r9d, GL_PARSEBYTES

    call gl_parse

    cmp eax, 1
    jne gls_fail5

    ; Verify parse result: intent=ASSERT(2), pred=3, subject=1, object=2

    cmp DWORD PTR [rsp + 80h + 0], 2
    jne gls_fail5

    cmp DWORD PTR [rsp + 80h + 4], 3
    jne gls_fail5

    cmp DWORD PTR [rsp + 80h + 8], 1
    jne gls_fail5

    cmp DWORD PTR [rsp + 80h + 12], 2
    jne gls_fail5

    ; Stage 6: Teach a second distinct pattern.
    ; Record: "moss sees iris"
    ;   token_count = 3
    ;   intent      = GL_ASSERT (2)
    ;   predicate   = 3  ("sees")
    ;   subject     = 2  ("moss")
    ;   object      = 1  ("iris")
    ;   tokens      = [2, 3, 1]

    lea rdx, [rsp + 20h]

    mov DWORD PTR [rdx + GL_TN],  3
    mov DWORD PTR [rdx + GL_TI],  GL_ASSERT
    mov DWORD PTR [rdx + GL_TP],  3
    mov DWORD PTR [rdx + GL_TA],  2
    mov DWORD PTR [rdx + GL_TB],  1
    mov DWORD PTR [rdx + GL_TTOK + 0], 2
    mov DWORD PTR [rdx + GL_TTOK + 4], 3
    mov DWORD PTR [rdx + GL_TTOK + 8], 1

    mov rcx, rbx
    mov r8d, GL_TEACHBYTES

    call gl_teach

    cmp eax, 1
    jne gls_fail6

    ; Stage 7: Parse "moss sees iris" against both patterns.

    lea rdx, [rsp + 60h]

    mov DWORD PTR [rdx + GL_PN],  3
    mov DWORD PTR [rdx + GL_PA1], 0
    mov DWORD PTR [rdx + GL_PE1], 0
    mov DWORD PTR [rdx + GL_PA2], 0
    mov DWORD PTR [rdx + GL_PE2], 0
    mov DWORD PTR [rdx + GL_PTOK + 0], 2
    mov DWORD PTR [rdx + GL_PTOK + 4], 3
    mov DWORD PTR [rdx + GL_PTOK + 8], 1

    lea r8, [rsp + 80h]

    mov rcx, rbx
    mov r9d, GL_PARSEBYTES

    call gl_parse

    cmp eax, 1
    jne gls_fail7

    cmp DWORD PTR [rsp + 80h + 8], 2
    jne gls_fail7

    cmp DWORD PTR [rsp + 80h + 12], 1
    jne gls_fail7

    ; Stage 8: Parse with unknown subject should fail.

    lea rdx, [rsp + 60h]

    mov DWORD PTR [rdx + GL_PN],  3
    mov DWORD PTR [rdx + GL_PA1], 0
    mov DWORD PTR [rdx + GL_PE1], 0
    mov DWORD PTR [rdx + GL_PA2], 0
    mov DWORD PTR [rdx + GL_PE2], 0
    mov DWORD PTR [rdx + GL_PTOK + 0], 99
    mov DWORD PTR [rdx + GL_PTOK + 4], 3
    mov DWORD PTR [rdx + GL_PTOK + 8], 2

    lea r8, [rsp + 80h]

    mov rcx, rbx
    mov r9d, GL_PARSEBYTES

    call gl_parse

    test eax, eax
    jz gls_fail8

    xor eax, eax
    jmp gls_done

gls_fail1:
    mov eax, 1
    jmp gls_done

gls_fail2:
    mov eax, 2
    jmp gls_done

gls_fail3:
    mov eax, 3
    jmp gls_done

gls_fail4:
    mov eax, 4
    jmp gls_done

gls_fail5:
    mov eax, 5
    jmp gls_done

gls_fail6:
    mov eax, 6
    jmp gls_done

gls_fail7:
    mov eax, 7
    jmp gls_done

gls_fail8:
    mov eax, 8
    jmp gls_done

gls_bad:

    mov eax, -1

gls_done:

    add rsp, 28h
    ret

gl_selftest ENDP



END



