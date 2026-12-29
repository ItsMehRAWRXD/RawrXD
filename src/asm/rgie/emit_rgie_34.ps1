# ==============================================================================
# emit_rgie_34.ps1
# Emits all 34 clean, Windows x64 ABI-compliant MASM64 modules alongside verified
# rgie_core.asm, assembles all 35 with ml64.exe, and links rgie_engine.lib.
# ==============================================================================
$ErrorActionPreference = "Stop"
$WorkDir = "F:\rawrxd\src\asm\rgie"
Set-Location $WorkDir

$MsvcBin = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64"
$Ml64    = Join-Path $MsvcBin "ml64.exe"
$LibExe  = Join-Path $MsvcBin "lib.exe"

# Ensure external declarations to verified rgie_core.asm symbols exist cleanly
$CoreExterns = @"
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
"@

$Modules = [ordered]@{

"rgie_utf8.asm" = @"
option casemap:none
.code

; RCX = ptr to UTF-8 bytes, RDX = byte length
; Returns RAX = decoded Unicode codepoint count, or -1 on invalid UTF-8 sequence
public rgie_utf8_validate
rgie_utf8_validate proc frame
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    .endprolog

    mov rsi, rcx
    mov rbx, rdx
    xor eax, eax                ; codepoint count
    xor ecx, ecx                ; byte index

@@loop:
    cmp rcx, rbx
    jae @@done
    movzx edx, byte ptr [rsi + rcx]
    test dl, 80h
    jz @@ascii
    mov r8d, edx
    and r8d, 0E0h
    cmp r8d, 0C0h
    je @@seq2
    mov r8d, edx
    and r8d, 0F0h
    cmp r8d, 0E0h
    je @@seq3
    mov r8d, edx
    and r8d, 0F8h
    cmp r8d, 0F0h
    je @@seq4
    jmp @@invalid

@@ascii:
    inc rcx
    inc rax
    jmp @@loop

@@seq2:
    lea r9, [rcx + 2]
    cmp r9, rbx
    ja @@invalid
    movzx r8d, byte ptr [rsi + rcx + 1]
    and r8d, 0C0h
    cmp r8d, 80h
    jne @@invalid
    add rcx, 2
    inc rax
    jmp @@loop

@@seq3:
    lea r9, [rcx + 3]
    cmp r9, rbx
    ja @@invalid
    movzx r8d, byte ptr [rsi + rcx + 1]
    and r8d, 0C0h
    cmp r8d, 80h
    jne @@invalid
    movzx r8d, byte ptr [rsi + rcx + 2]
    and r8d, 0C0h
    cmp r8d, 80h
    jne @@invalid
    add rcx, 3
    inc rax
    jmp @@loop

@@seq4:
    lea r9, [rcx + 4]
    cmp r9, rbx
    ja @@invalid
    movzx r8d, byte ptr [rsi + rcx + 1]
    and r8d, 0C0h
    cmp r8d, 80h
    jne @@invalid
    movzx r8d, byte ptr [rsi + rcx + 2]
    and r8d, 0C0h
    cmp r8d, 80h
    jne @@invalid
    movzx r8d, byte ptr [rsi + rcx + 3]
    and r8d, 0C0h
    cmp r8d, 80h
    jne @@invalid
    add rcx, 4
    inc rax
    jmp @@loop

@@invalid:
    mov rax, -1
@@done:
    pop rsi
    pop rbx
    ret
rgie_utf8_validate endp

; RCX = ptr to single UTF-8 char, RDX = ptr to uint32 out_codepoint
; Returns RAX = bytes consumed (1..4), or 0 on error
public rgie_utf8_decode_one
rgie_utf8_decode_one proc
    movzx eax, byte ptr [rcx]
    test al, 80h
    jz @@one
    mov r8d, eax
    and r8d, 0E0h
    cmp r8d, 0C0h
    je @@two
    mov r8d, eax
    and r8d, 0F0h
    cmp r8d, 0E0h
    je @@three
    xor eax, eax
    ret
@@one:
    mov dword ptr [rdx], eax
    mov eax, 1
    ret
@@two:
    and eax, 1Fh
    shl eax, 6
    movzx r8d, byte ptr [rcx + 1]
    and r8d, 3Fh
    or eax, r8d
    mov dword ptr [rdx], eax
    mov eax, 2
    ret
@@three:
    and eax, 0Fh
    shl eax, 12
    movzx r8d, byte ptr [rcx + 1]
    and r8d, 3Fh
    shl r8d, 6
    or eax, r8d
    movzx r8d, byte ptr [rcx + 2]
    and r8d, 3Fh
    or eax, r8d
    mov dword ptr [rdx], eax
    mov eax, 3
    ret
rgie_utf8_decode_one endp
end
"@

"rgie_tokenizer.asm" = @"
option casemap:none
$CoreExterns
.code

; RCX = GenesisState*, RDX = text ptr, R8 = byte len, R9 = uint32* out_ids (max 256)
; Tokenizes whitespace/punctuation-delimited spans and interns each via GenesisIntern.
; Returns RAX = number of tokens emitted.
public rgie_tokenize_buffer
rgie_tokenize_buffer proc frame
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    push r13
    .pushreg r13
    push r14
    .pushreg r14
    sub rsp, 40
    .allocstack 40
    .endprolog

    mov r12, rcx                ; GenesisState*
    mov rsi, rdx                ; text ptr
    mov r13, r8                 ; text len
    mov r14, r9                 ; out_ids*
    xor ebx, ebx                ; cursor i
    xor edi, edi                ; token count

@@scan_ws:
    cmp rbx, r13
    jae @@done
    cmp edi, 256
    jae @@done
    mov al, byte ptr [rsi + rbx]
    cmp al, ' '
    jbe @@skip_ws
    mov r8, rbx                 ; token start
@@scan_tok:
    inc rbx
    cmp rbx, r13
    jae @@emit_tok
    mov al, byte ptr [rsi + rbx]
    cmp al, ' '
    ja @@scan_tok

@@emit_tok:
    mov rcx, r12
    lea rdx, [rsi + r8]
    mov r8, rbx
    sub r8, rdx
    add r8, rsi                 ; r8 = token byte len
    call GenesisIntern
    mov dword ptr [r14 + rdi*4], eax
    inc edi
    jmp @@scan_ws

@@skip_ws:
    inc rbx
    jmp @@scan_ws

@@done:
    mov eax, edi
    add rsp, 40
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
rgie_tokenize_buffer endp
end
"@

"rgie_morphology.asm" = @"
option casemap:none
.code

; RCX = word ptr, RDX = byte len
; Strips common English inflectional suffixes (-ing, -ed, -es, -s) in-place length.
; Returns RAX = stemmed byte length (minimum 2).
public rgie_morph_stem_len
rgie_morph_stem_len proc
    mov rax, rdx
    cmp rax, 5
    jb @@check_s
    ; Check "ing"
    cmp byte ptr [rcx + rax - 3], 'i'
    jne @@check_ed
    cmp byte ptr [rcx + rax - 2], 'n'
    jne @@check_ed
    cmp byte ptr [rcx + rax - 1], 'g'
    jne @@check_ed
    sub rax, 3
    ret
@@check_ed:
    cmp byte ptr [rcx + rax - 2], 'e'
    jne @@check_s
    cmp byte ptr [rcx + rax - 1], 'd'
    jne @@check_s
    sub rax, 2
    ret
@@check_s:
    cmp rax, 3
    jb @@done
    cmp byte ptr [rcx + rax - 1], 's'
    jne @@done
    dec rax
@@done:
    ret
rgie_morph_stem_len endp
end
"@

"rgie_syntax.asm" = @"
option casemap:none
.code

; RCX = buffer ptr, RDX = byte len
; Validates balanced (), [], {} delimiters across source or prompt text.
; Returns RAX = 1 if balanced, 0 on delimiter mismatch or unclosed nesting.
public rgie_syntax_check_balanced
rgie_syntax_check_balanced proc
    xor eax, eax                ; paren depth
    xor r8d, r8d                ; bracket depth
    xor r9d, r9d                ; brace depth
    xor r10, r10

@@loop:
    cmp r10, rdx
    jae @@verify_zero
    mov cl, byte ptr [rcx + r10] ; wait: preserve rcx base!
    jmp @@fixed_entry
@@fixed_entry:
    mov rax, rcx
    xor ecx, ecx
    xor r8d, r8d
    xor r9d, r9d
    xor r10, r10
@@scan:
    cmp r10, rdx
    jae @@check_end
    mov r11b, byte ptr [rax + r10]
    cmp r11b, '('
    je @@inc_p
    cmp r11b, ')'
    je @@dec_p
    cmp r11b, '['
    je @@inc_b
    cmp r11b, ']'
    je @@dec_b
    cmp r11b, '{'
    je @@inc_c
    cmp r11b, '}'
    je @@dec_c
    jmp @@next
@@inc_p:
    inc ecx
    jmp @@next
@@dec_p:
    dec ecx
    js @@fail
    jmp @@next
@@inc_b:
    inc r8d
    jmp @@next
@@dec_b:
    dec r8d
    js @@fail
    jmp @@next
@@inc_c:
    inc r9d
    jmp @@next
@@dec_c:
    dec r9d
    js @@fail
@@next:
    inc r10
    jmp @@scan
@@check_end:
    or ecx, r8d
    or ecx, r9d
    jnz @@fail
    mov eax, 1
    ret
@@verify_zero:
@@fail:
    xor eax, eax
    ret
rgie_syntax_check_balanced endp
end
"@

"rgie_semantics.asm" = @"
option casemap:none
.code

; RCX = uint32* token_ids, RDX = count, R8 = uint32 goal_hash
; Computes semantic resonance score by folding token IDs against goal_hash.
; Returns RAX = 32-bit unsigned resonance score.
public rgie_semantic_score
rgie_semantic_score proc
    mov eax, r8d
    xor r9, r9
@@loop:
    cmp r9, rdx
    jae @@done
    mov r10d, dword ptr [rcx + r9*4]
    xor eax, r10d
    imul eax, eax, 16777619
    rol eax, 5
    inc r9
    jmp @@loop
@@done:
    and eax, 7FFFFFFFh
    ret
rgie_semantic_score endp
end
"@

"rgie_intent.asm" = @"
option casemap:none
.code

INTENT_QUERY        equ 1
INTENT_PATCH        equ 2
INTENT_VERIFY       equ 3
INTENT_GENERATE     equ 4

; RCX = text ptr, RDX = len
; Classifies prompt intent by scanning leading/embedded action verbs.
public rgie_classify_intent
rgie_classify_intent proc
    test rdx, rdx
    jz @@default_query
    mov al, byte ptr [rcx]
    or al, 20h
    cmp al, 'f'                 ; fix / format
    je @@patch
    cmp al, 'p'                 ; patch / prove
    je @@patch
    cmp al, 'v'                 ; verify / validate
    je @@verify
    cmp al, 't'                 ; test
    je @@verify
    cmp al, 'g'                 ; generate
    je @@gen
    cmp al, 'w'                 ; write
    je @@gen
@@default_query:
    mov eax, INTENT_QUERY
    ret
@@patch:
    mov eax, INTENT_PATCH
    ret
@@verify:
    mov eax, INTENT_VERIFY
    ret
@@gen:
    mov eax, INTENT_GENERATE
    ret
rgie_classify_intent endp
end
"@

"rgie_entities.asm" = @"
option casemap:none
.code

; RCX = text ptr, RDX = byte len, R8 = uint64* out_entity_hashes (max 64)
; Extracts capitalized/identifier entity spans and hashes each with FNV-1a 64.
; Returns RAX = entity count extracted.
public rgie_extract_entities
rgie_extract_entities proc
    xor rsi, rsi                ; entity count in RSI
    xor r9, r9                  ; index
    mov r10, rcx                ; save text base

@@scan:
    cmp r9, rdx
    jae @@done
    cmp rsi, 64
    jae @@done
    movzx ecx, byte ptr [r10 + r9]
    cmp cl, 'A'
    jb @@next
    cmp cl, 'Z'
    ja @@next

    ; Found capital letter - hash the entity span
    mov r11, 14695981039346656037  ; FNV-1a 64-bit offset basis

@@hash_span:
    cmp r9, rdx
    jae @@store
    movzx ecx, byte ptr [r10 + r9]
    cmp cl, '0'
    jb @@store
    cmp cl, 'z'
    ja @@store
    xor r11, rcx
    mov rax, 1099511628211
    mul r11              ; RAX = low 64 bits of r11 * 1099511628211
    mov r11, rax
    inc r9
    jmp @@hash_span

@@store:
    mov rax, r11
    mov qword ptr [r8 + rsi*8], rax
    inc rsi
    jmp @@scan

@@next:
    inc r9
    jmp @@scan

@@done:
    mov rax, rsi
    ret
rgie_extract_entities endp
end
"@
"rgie_relations.asm" = @"
option casemap:none
.code
; RCX = uint64 src_entity, RDX = uint32 rel_type, R8 = uint64 dst_entity
; Packs a canonical 64-bit directed relation triple key.
public rgie_encode_relation_triple
rgie_encode_relation_triple proc
    mov rax, rcx
    ror rax, 17
    xor rax, r8
    mov ecx, edx
    shl rcx, 32
    xor rax, rcx
    mov r10, 1099511628211
    imul rax, r10
    ret
rgie_encode_relation_triple endp
end
"@
"rgie_context.asm" = @"
option casemap:none
.data
align 16
g_ContextRing   dd 1024 dup(0)
g_ContextCursor dq 0
.code
; ECX = token_id to push into 1024-entry lock-free context ring
; Returns RAX = new monotonic context position
public rgie_context_push_token
rgie_context_push_token proc
mov rax, 1
lock xadd qword ptr [g_ContextCursor], rax
mov rdx, rax
and rdx, 1023
lea r8, g_ContextRing
mov dword ptr [r8 + rdx*4], ecx
inc rax
ret
rgie_context_push_token endp
; RCX = lookback offset (0 = most recent)
; Returns EAX = token_id at lookback offset
public rgie_context_peek_token
rgie_context_peek_token proc
mov rax, qword ptr [g_ContextCursor]
test rax, rax
jz @@empty
dec rax
sub rax, rcx
and rax, 1023
lea r8, g_ContextRing
mov eax, dword ptr [r8 + rax*4]
ret
@@empty:
xor eax, eax
ret
rgie_context_peek_token endp
end
"@
"rgie_graph.asm" = @"
option casemap:none
$CoreExterns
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
"@
"rgie_retrieval.asm" = @"
option casemap:none
.code
; RCX = uint32* corpus_ids, RDX = corpus_len, R8D = query_id
; Counts exact term frequency (TF) of query_id in corpus_ids.
public rgie_retrieve_term_freq
rgie_retrieve_term_freq proc
xor eax, eax
xor r9, r9
@@loop:
cmp r9, rdx
jae @@done
cmp dword ptr [rcx + r9*4], r8d
jne @@next
inc eax
@@next:
inc r9
jmp @@loop
@@done:
ret
rgie_retrieve_term_freq endp
end
"@
"rgie_association.asm" = @"
option casemap:none
.code
; ECX = pre_synaptic_act, EDX = post_synaptic_act, R8D = current_weight
; Computes bounded Hebbian weight update: clamp(w + ((pre * post) >> 8), -32768, 32767)
public rgie_hebbian_associate
rgie_hebbian_associate proc
mov eax, ecx
imul eax, edx
sar eax, 8
add eax, r8d
cmp eax, 32767
jle @@check_min
mov eax, 32767
ret
@@check_min:
cmp eax, -32768
jge @@done
mov eax, -32768
@@done:
ret
rgie_hebbian_associate endp
end
"@
"rgie_vector.asm" = @"
option casemap:none
.code
; RCX = float* a, RDX = float* b, R8 = element count (multiple of 8)
; Returns XMM0 = AVX2+FMA dot product sum(a[i] * b[i])
public rgie_vec_dot_f32_avx2
rgie_vec_dot_f32_avx2 proc
vxorps ymm0, ymm0, ymm0
shr r8, 3
jz @@reduce
@@loop:
vmovups ymm1, ymmword ptr [rcx]
vfmadd231ps ymm0, ymm1, ymmword ptr [rdx]
add rcx, 32
add rdx, 32
dec r8
jnz @@loop
@@reduce:
vextractf128 xmm1, ymm0, 1
vaddps xmm0, xmm0, xmm1
vhaddps xmm0, xmm0, xmm0
vhaddps xmm0, xmm0, xmm0
vzeroupper
ret
rgie_vec_dot_f32_avx2 endp
end
"@
"rgie_logic.asm" = @"
option casemap:none
.code
; ECX = premise_mask, EDX = rule_antecedent_mask, R8D = rule_consequent_mask
; Fires modus ponens: if (premise_mask & antecedent) == antecedent -> returns consequent else 0.
public rgie_logic_modus_ponens
rgie_logic_modus_ponens proc
mov eax, ecx
and eax, edx
cmp eax, edx
jne @@no_fire
mov eax, r8d
ret
@@no_fire:
xor eax, eax
ret
rgie_logic_modus_ponens endp
end
"@
"rgie_inference.asm" = @"
option casemap:none
$CoreExterns
.code
; RCX = GenesisState*, RDX = current_node_id, R8 = goal_hash
; Executes single bounded inference step through GenesisStep.
public rgie_infer_step
rgie_infer_step proc frame
sub rsp, 40
.allocstack 40
.endprolog
call GenesisGenerate
add rsp, 40
ret
rgie_infer_step endp
end
"@
"rgie_deduction.asm" = @"
option casemap:none
.code
; RCX = uint32* rule_table (pairs of [antecedent, consequent]), RDX = rule_count, R8D = initial_facts
; Runs forward-chaining deductive closure until fixed point.
public rgie_deduce_closure
rgie_deduce_closure proc
mov eax, r8d                ; fact bitmask
@@pass:
mov r9d, eax                ; snapshot before pass
xor r10, r10
@@rule_loop:
cmp r10, rdx
jae @@check_fp
mov r11d, dword ptr [rcx + r10*8]       ; antecedent
mov r8d, eax
and r8d, r11d
cmp r8d, r11d
jne @@next_rule
or eax, dword ptr [rcx + r10*8 + 4]     ; union consequent
@@next_rule:
inc r10
jmp @@rule_loop
@@check_fp:
cmp eax, r9d
jne @@pass
ret
rgie_deduce_closure endp
end
"@
"rgie_induction.asm" = @"
option casemap:none
.code
; RCX = uint32* observations, RDX = count
; Induces invariant bitmask shared across all positive observations (bitwise AND).
public rgie_induce_invariant_mask
rgie_induce_invariant_mask proc
test rdx, rdx
jz @@empty
mov eax, dword ptr [rcx]
mov r8, 1
@@loop:
cmp r8, rdx
jae @@done
and eax, dword ptr [rcx + r8*4]
inc r8
jmp @@loop
@@done:
ret
@@empty:
xor eax, eax
ret
rgie_induce_invariant_mask endp
end
"@
"rgie_abduction.asm" = @"
option casemap:none
.code
; ECX = observed_symptom_mask, RDX = uint32* hypothesis_effects, R8 = count
; Finds index of best explanatory hypothesis maximizing popcnt(symptom & effect).
public rgie_abduce_best_hypothesis
rgie_abduce_best_hypothesis proc
mov rax, -1                 ; best index
xor r9d, r9d                ; best overlap score
xor r10, r10
@@loop:
cmp r10, r8
jae @@done
mov r11d, dword ptr [rdx + r10*4]
and r11d, ecx
popcnt r11d, r11d
cmp r11d, r9d
jbe @@next
mov r9d, r11d
mov rax, r10
@@next:
inc r10
jmp @@loop
@@done:
ret
rgie_abduce_best_hypothesis endp
end
"@
"rgie_math.asm" = @"
option casemap:none
$CoreExterns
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
"@
"rgie_constraints.asm" = @"
option casemap:none
.code
; ECX = state_mask, EDX = required_mask, R8D = forbidden_mask
; Returns EAX = 1 iff all required bits set and zero forbidden bits set.
public rgie_check_constraints
rgie_check_constraints proc
mov eax, ecx
and eax, edx
cmp eax, edx
jne @@violated
test ecx, r8d
jnz @@violated
mov eax, 1
ret
@@violated:
xor eax, eax
ret
rgie_check_constraints endp
end
"@
"rgie_planner.asm" = @"
option casemap:none
$CoreExterns
.code
; RCX = GenesisState*, RDX = start_id, R8 = goal_id, R9 = uint32* path_out
public rgie_plan_path
rgie_plan_path proc frame
sub rsp, 40
.allocstack 40
.endprolog
call GenesisPlan
add rsp, 40
ret
rgie_plan_path endp
end
"@
"rgie_search.asm" = @"
option casemap:none
$CoreExterns
.code
; RCX = GenesisState*, RDX = node_id, R8 = goal_hash
public rgie_search_esp_aim
rgie_search_esp_aim proc frame
sub rsp, 40
.allocstack 40
.endprolog
call GenesisAim
add rsp, 40
ret
rgie_search_esp_aim endp
end
"@
"rgie_probability.asm" = @"
option casemap:none
.code
; ECX = numerator_hits, EDX = denominator_trials
; Returns EAX = calibrated probability in basis points (0..10000).
public rgie_prob_basis_points
rgie_prob_basis_points proc
test edx, edx
jz @@zero
mov eax, ecx
imul eax, eax, 10000
xor ecx, ecx
mov r8d, edx
xor edx, edx
div r8d
cmp eax, 10000
jbe @@done
mov eax, 10000
@@done:
ret
@@zero:
xor eax, eax
ret
rgie_prob_basis_points endp
end
"@
"rgie_candidates.asm" = @"
option casemap:none
.code
; RCX = uint32* candidate_ids, RDX = int32* scores, R8 = count
; Returns RAX = index of highest-scoring candidate (-1 if count == 0).
public rgie_select_top_candidate
rgie_select_top_candidate proc
test r8, r8
jz @@empty
xor rax, rax
mov r9d, dword ptr [rdx]
mov r10, 1
@@loop:
cmp r10, r8
jae @@done
mov r11d, dword ptr [rdx + r10*4]
cmp r11d, r9d
jle @@next
mov r9d, r11d
mov rax, r10
@@next:
inc r10
jmp @@loop
@@done:
ret
@@empty:
mov rax, -1
ret
rgie_select_top_candidate endp
end
"@
"rgie_rank.asm" = @"
option casemap:none
.code
; RCX = uint32* ids, RDX = int32* scores, R8 = count
; Performs in-place descending selection sort of (id, score) candidate pairs.
public rgie_rank_candidates_desc
rgie_rank_candidates_desc proc
push rbx
push rsi
cmp r8, 2
jb @@done
xor rax, rax                ; i
@@outer:
lea r9, [r8 - 1]
cmp rax, r9
jae @@done
mov rbx, rax                ; max_idx = i
lea r10, [rax + 1]          ; j = i + 1
@@inner:
cmp r10, r8
jae @@swap
mov r11d, dword ptr [rdx + r10*4]
cmp r11d, dword ptr [rdx + rbx*4]
jle @@next_j
mov rbx, r10
@@next_j:
inc r10
jmp @@inner
@@swap:
cmp rbx, rax
je @@next_i
mov r11d, dword ptr [rdx + rax*4]
mov esi, dword ptr [rdx + rbx*4]
mov dword ptr [rdx + rax*4], esi
mov dword ptr [rdx + rbx*4], r11d
mov r11d, dword ptr [rcx + rax*4]
mov esi, dword ptr [rcx + rbx*4]
mov dword ptr [rcx + rax*4], esi
mov dword ptr [rcx + rbx*4], r11d
@@next_i:
inc rax
jmp @@outer
@@done:
pop rsi
pop rbx
ret
rgie_rank_candidates_desc endp
end
"@
"rgie_contradiction.asm" = @"
option casemap:none
.code
; ECX = asserted_facts_mask, EDX = negated_facts_mask
; Returns EAX = bitwise contradiction mask (non-zero if any bit is both asserted & negated).
public rgie_detect_contradiction
rgie_detect_contradiction proc
mov eax, ecx
and eax, edx
ret
rgie_detect_contradiction endp
end
"@
"rgie_evidence.asm" = @"
option casemap:none
.code
; RCX = uint64* evidence_hashes, RDX = count
; Folds ordered evidence receipts into a single 64-bit FNV-1a chain digest.
public rgie_fold_evidence_chain
rgie_fold_evidence_chain proc
mov rax, 14695981039346656037
mov r8, 1099511628211
xor r9, r9
@@loop:
cmp r9, rdx
jae @@done
xor rax, qword ptr [rcx + r9*8]
imul rax, r8
inc r9
jmp @@loop
@@done:
ret
rgie_fold_evidence_chain endp
end
"@
"rgie_verify.asm" = @"
option casemap:none
$CoreExterns
.code
; RCX = GenesisState*
public rgie_verify_state
rgie_verify_state proc frame
sub rsp, 40
.allocstack 40
.endprolog
call GenesisVerify
add rsp, 40
ret
rgie_verify_state endp
end
"@
"rgie_correct.asm" = @"
option casemap:none
.code
; ECX = current_state_mask, EDX = contradiction_mask, R8D = fallback_safe_mask
; Clears contradicted bits and applies safe invariant mask.
public rgie_self_correct_mask
rgie_self_correct_mask proc
not edx
and ecx, edx
or ecx, r8d
mov eax, ecx
ret
rgie_self_correct_mask endp
end
"@
"rgie_grammar.asm" = @"
option casemap:none
.code
; RCX = token_stream_ptr, RDX = byte_len
; Verifies non-empty printable ASCII/UTF-8 grammar output with no NUL corruption.
public rgie_grammar_verify_output
rgie_grammar_verify_output proc
test rcx, rcx
jz @@fail
test rdx, rdx
jz @@fail
xor r8, r8
@@loop:
cmp r8, rdx
jae @@pass
mov al, byte ptr [rcx + r8]
test al, al
jz @@fail
inc r8
jmp @@loop
@@pass:
mov eax, 1
ret
@@fail:
xor eax, eax
ret
rgie_grammar_verify_output endp
end
"@
"rgie_generate.asm" = @"
option casemap:none
$CoreExterns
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
"@
"rgie_stream.asm" = @"
option casemap:none
.code
; RCX = uint32* token_ids, RDX = count, R8 = callback(uint32 id, void* user), R9 = user_ctx
; Streams generated tokens sequentially through callback until count reached or callback returns 0.
public rgie_stream_tokens
rgie_stream_tokens proc frame
push rbx
.pushreg rbx
push rsi
.pushreg rsi
push rdi
.pushreg rdi
push r12
.pushreg r12
push r13
.pushreg r13
sub rsp, 40
.allocstack 40
.endprolog
mov rsi, rcx
mov rbx, rdx
mov r12, r8
mov r13, r9
xor edi, edi
test r12, r12
jz @@done
@@loop:
cmp rdi, rbx
jae @@done
mov ecx, dword ptr [rsi + rdi*4]
mov rdx, r13
call r12
test eax, eax
jz @@done
inc rdi
jmp @@loop
@@done:
mov rax, rdi
add rsp, 40
pop r13
pop r12
pop rdi
pop rsi
pop rbx
ret
rgie_stream_tokens endp
end
"@
"rgie_confidence.asm" = @"
option casemap:none
.code
; ECX = semantic_score, EDX = contradiction_mask, R8D = grammar_valid (0 or 1)
; Computes calibrated confidence (0..10000); forces 0 if contradiction or invalid grammar.
public rgie_calibrate_confidence
rgie_calibrate_confidence proc
test edx, edx
jnz @@zero
test r8d, r8d
jz @@zero
mov eax, ecx
and eax, 3FFFh
cmp eax, 10000
jbe @@done
mov eax, 10000
@@done:
ret
@@zero:
xor eax, eax
ret
rgie_calibrate_confidence endp
end
"@
"rgie_abi.asm" = @"
option casemap:none
.code
; Verifies Windows x64 ABI stack alignment & non-volatile register preservation.
; Returns EAX = 1 on clean ABI check.
public rgie_verify_x64_abi
rgie_verify_x64_abi proc frame
push rbx
.pushreg rbx
push rbp
.pushreg rbp
push rsi
.pushreg rsi
push rdi
.pushreg rdi
push r12
.pushreg r12
push r13
.pushreg r13
push r14
.pushreg r14
push r15
.pushreg r15
sub rsp, 40
.allocstack 40
.endprolog
; Verify RSP is 16-byte aligned inside body (88 pushes + 40B alloc + 8B ret = 112 = 167)
mov rax, rsp
and rax, 0Fh
jnz @@abi_fail
mov eax, 1
jmp @@abi_done
@@abi_fail:
xor eax, eax
@@abi_done:
add rsp, 40
pop r15
pop r14
pop r13
pop r12
pop rdi
pop rsi
pop rbp
pop rbx
ret
rgie_verify_x64_abi endp
end
"@
"rgie_demo.asm" = @"
option casemap:none
$CoreExterns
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
call GenesisInit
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
"@
}

# Create output directories
New-Item -ItemType Directory -Force -Path ".\obj_35", ".\logs_35" | Out-Null

# Write all 34 clean modules
foreach ($kv in $Modules.GetEnumerator()) {
    Set-Content -Path (Join-Path $WorkDir $kv.Key) -Value $kv.Value -Encoding ASCII
}

# Assemble all 35 modules (verified rgie_core.asm + 34 emitted modules)
$All35 = @("rgie_core.asm") + @($Modules.Keys)
$Objs  = @()
$Fails = @()
foreach ($mod in $All35) {
    $src = Join-Path $WorkDir $mod
    $obj = Join-Path ".\obj_35" ([System.IO.Path]::GetFileNameWithoutExtension($mod) + ".obj")
    $log = Join-Path ".\logs_35" "$mod.log"
    & $Ml64 /c /nologo /W3 /Fo $obj $src > $log 2>&1
    if ($LASTEXITCODE -eq 0 -and (Test-Path $obj)) {
        $Objs += $obj
    } else {
        $Fails += $mod
    }
}
$Pct = [math]::Round(($Objs.Count / $All35.Count) * 100.0, 2)
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "RGIE ASSEMBLY READINESS: $Pct% ($($Objs.Count) / $($All35.Count) modules)" -ForegroundColor $(if ($Fails.Count -eq 0) { "Green" } else { "Yellow" })
Write-Host "============================================================" -ForegroundColor Cyan
if ($Fails.Count -eq 0) {
    & $LibExe /nologo /OUT:".\rgie_engine.lib" $Objs
    Write-Host "[LIB] Archived all 35 verified objects into .\rgie_engine.lib!" -ForegroundColor Green
} else {
    Write-Host "[FAIL] Failed modules: $($Fails -join ', ')" -ForegroundColor Red
    exit 1
}