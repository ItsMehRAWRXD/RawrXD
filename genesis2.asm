option casemap:none

EXTERN GetStdHandle:PROC
EXTERN ReadFile:PROC
EXTERN WriteFile:PROC
EXTERN CreateFileA:PROC
EXTERN CloseHandle:PROC
EXTERN GetFileSizeEx:PROC
EXTERN FlushFileBuffers:PROC
EXTERN GetTempFileNameA:PROC
EXTERN MoveFileExA:PROC
EXTERN DeleteFileA:PROC
EXTERN GetLastError:PROC
EXTERN ExitProcess:PROC

PUBLIC start

; ============================================================
; GENESIS NATIVE RELATIONAL COGNITION
; x64 MASM / Windows / Zero CRT
;
; Atom: predicate, subject, object
; Rule: head :- body1 [, body2]
; Variables: ?a through ?h
;
; Persistent knowledge + recursive inference + proofs.
; No external model, interpreter or third-party runtime.
; ============================================================

MAXSYM      EQU 512
MAXBASE     EQU 256
MAXRULE     EQU 64
MAXCLOSE    EQU 1024

SYMSZ       EQU 32
ATOMSZ      EQU 12
RULESZ      EQU 36
DERIVSZ     EQU 24

H_NSYM      EQU 12
H_NFACT     EQU 16
H_NRULE     EQU 20
H_CRC       EQU 24

OFFSYM      EQU 32
OFFFACT     EQU OFFSYM + MAXSYM * SYMSZ
OFFRULE     EQU OFFFACT + MAXBASE * ATOMSZ
DBSZ        EQU OFFRULE + MAXRULE * RULESZ

MAGIC64     EQU 0324D4152584E4547h
VERSION     EQU 2

CRC_POLY    EQU 042F0E1EBA9EA3693h
CRC_KAT     EQU 06C40DF5F0B497347h

MAXINPUT    EQU 1024
MAXBUDGET   EQU 2000000
MAXPROOF    EQU 64

G_READ      EQU 80000000h
G_WRITE     EQU 40000000h

OPEN_EXIST  EQU 3
OPEN_ALWAYS EQU 4

CMD MACRO token, target
    LOCAL next_cmd
    mov rcx,g_command
    lea rdx,token
    call gx_streq
    test eax,eax
    jz next_cmd
    jmp target
next_cmd:
ENDM

.data

g_path       db "genesis2.ramf",0
g_lockpath   db "genesis2.lock",0
g_dot        db ".",0
g_prefix     db "gnx",0

s_banner     db "Genesis Relational Cognition",13,10
             db "Native inference and persistent learning.",13,10
             db "Type help.",13,10,0

s_prompt     db "genesis> ",0
s_nl         db 13,10,0
s_space      db " ",0
s_ok         db "Knowledge committed.",13,10,0
s_same       db "No knowledge change.",13,10,0
s_bad        db "Invalid expression or symbol capacity reached.",13,10,0
s_full       db "Knowledge capacity reached.",13,10,0
s_rollback   db "Publication failed. Knowledge rolled back.",13,10,0
s_loadbad    db "Invalid snapshot. Refusing to overwrite.",13,10,0
s_locked     db "Cannot obtain exclusive store ownership.",13,10,0
s_unknown    db "Not derivable from current knowledge.",13,10,0
s_cut        db "Inference incomplete: resource limit reached.",13,10,0
s_proofcut   db "Proof display limit reached.",13,10,0
s_given      db "Given: ",0
s_derived    db "Derived: ",0
s_checkok    db "PASS: CRC64 and knowledge image.",13,10,0
s_checkbad   db "FAIL: integrity check.",13,10,0
s_hello      db "Hello. Teach me facts and relations.",13,10,0
s_bye        db "Genesis closed.",13,10,0

s_help       db "fact P A B",13,10
             db "forget P A B",13,10
             db "rule P A B Q C D [R E F]",13,10
             db "unrule P A B Q C D [R E F]",13,10
             db "ask P A B",13,10
             db "why P A B",13,10
             db "plan P A B",13,10
             db "Variables: ?a through ?h",13,10
             db "Constants: case-sensitive, no spaces.",13,10
             db "check / stats / hello / exit",13,10,0

s_symbols    db "Symbols: ",0
s_facts      db "Given facts: ",0
s_rules      db "Learned rules: ",0
s_closure    db "Current derivable facts: ",0

c_fact       db "fact",0
c_forget     db "forget",0
c_rule       db "rule",0
c_unrule     db "unrule",0
c_ask        db "ask",0
c_why        db "why",0
c_plan       db "plan",0
c_check      db "check",0
c_stats      db "stats",0
c_help       db "help",0
c_hello      db "hello",0
c_exit       db "exit",0

crc_vector   db "123456789"

; ============================================================
; GENESIS FRONTIER EXTENSION
; Native induction, planning, language and perception.
; ============================================================

EX_RELMAX       EQU 32
EX_RULEBUDGET   EQU 4000000
EX_BITMAP       EQU (MAXSYM * MAXSYM / 8)

EX_ACTMAX       EQU 64
EX_PROPMAX      EQU 64
EX_NODEMAX      EQU 4096
EX_HASHMAX      EQU 8192

EX_ACTSIZE      EQU 40
EX_NODESIZE     EQU 16

EX_PRE          EQU 8
EX_NEG          EQU 16
EX_ADD          EQU 24
EX_DEL          EQU 32

ex_c_discover   db "discover",0
ex_c_induce     db "induce",0
ex_c_revise     db "revise",0
ex_c_teach      db "teach",0
ex_c_who        db "who",0
ex_c_what       db "what",0
ex_c_see        db "see",0
ex_c_frontier   db "frontier",0

ex_s_help       db "teach SUBJECT RELATION OBJECT",13,10
                db "who RELATION OBJECT",13,10
                db "what SUBJECT RELATION",13,10
                db "revise RELATION SUBJECT OLD NEW",13,10
                db "discover TARGET [NEGATIVE_RELATION]",13,10
                db "induce TARGET [NEGATIVE_RELATION]",13,10
                db "plan WORLD GOAL",13,10
                db "see SCENE 64_BINARY_DIGITS",13,10
                db "frontier",13,10,0

ex_s_frontier   db "Native relational inference",13,10
                db "Empirical rule discovery",13,10
                db "Evidence-driven hypothesis ranking",13,10
                db "Transactional knowledge revision",13,10
                db "Finite-state symbolic planning",13,10
                db "Independent symbolic plan replay",13,10
                db "Binary visual component analysis",13,10
                db "Persistent perceptual grounding",13,10,0

ex_s_hyp        db "Candidate hypothesis: ",0
ex_s_head       db " ?a ?c <- ",0
ex_s_body1      db " ?a ?b AND ",0
ex_s_body2      db " ?b ?c",13,10,0

ex_s_hits       db "Observed matches: ",0
ex_s_preds      db "Distinct predictions: ",0
ex_s_unobs      db "Unobserved predictions: ",0
ex_s_score      db "Evidence score (0-1000): ",0

ex_s_nohyp      db "No qualifying hypothesis found.",13,10,0
ex_s_partial    db "Search incomplete: resource boundary.",13,10,0
ex_s_notadopt   db "Incomplete search. Rule not adopted.",13,10,0
ex_s_empirical  db "Empirical hypothesis, not proven universal.",13,10,0

ex_s_planbad    db "Invalid or incomplete planning model.",13,10,0
ex_s_noplan     db "No reachable goal in the finite model.",13,10,0
ex_s_plancut    db "Planning incomplete: state limit reached.",13,10,0
ex_s_planfail   db "Plan replay failed. Refusing result.",13,10,0
ex_s_planok     db "Verified symbolic plan:",13,10,0
ex_s_planend    db "Goal satisfied in the simulated state.",13,10,0
ex_s_initialok  db "Initial state already satisfies goal.",13,10,0

ex_s_seen       db "Visual observation committed.",13,10,0

ex_p_holds      db "holds",0
ex_p_want       db "want",0
ex_p_avoid      db "avoid",0
ex_p_requires   db "requires",0
ex_p_forbids    db "forbids",0
ex_p_adds       db "adds",0
ex_p_deletes    db "deletes",0
ex_p_world      db "world",0

ALIGN 8

ex_plan_names   dq OFFSET ex_p_holds
                dq OFFSET ex_p_want
                dq OFFSET ex_p_avoid
                dq OFFSET ex_p_requires
                dq OFFSET ex_p_forbids
                dq OFFSET ex_p_adds
                dq OFFSET ex_p_deletes
                dq OFFSET ex_p_world

ex_v_pixels     db "pixels",0
ex_v_components db "components",0
ex_v_width      db "width",0
ex_v_height     db "height",0

ALIGN 8

ex_vision_names dq OFFSET ex_v_pixels
                dq OFFSET ex_v_components
                dq OFFSET ex_v_width
                dq OFFSET ex_v_height

.data?

ALIGN 8

g_db         db DBSZ dup(?)
g_backup     db DBSZ dup(?)
g_verify     db DBSZ dup(?)

g_close      db MAXCLOSE * DERIVSZ dup(?)

g_pattern    dd 9 dup(?)
g_candidate  dd 3 dup(?)
g_bind1      dd 8 dup(?)
g_bind2      dd 8 dup(?)

g_line       db MAXINPUT dup(?)
g_temp       db 260 dup(?)
g_number     db 32 dup(?)

ALIGN 8

g_in         dq ?
g_out        dq ?
g_lock       dq ?
g_cursor     dq ?
g_command    dq ?
g_ruleptr    dq ?
g_size       dq ?

g_io         dd ?
g_outio      dd ?
g_delete     dd ?
g_limit      dd ?
g_why        dd ?

g_nclose     dd ?
g_passn      dd ?
g_changed    dd ?
g_cut        dd ?
g_budget     dd ?

g_i          dd ?
g_j          dd ?
g_ri         dd ?
g_found      dd ?

g_prule      dd ?
g_p1         dd ?
g_p2         dd ?
g_proofleft  dd ?

g_char       db ?

; Inductive learning state.

ex_positive     db EX_BITMAP dup(?)
ex_negative     db EX_BITMAP dup(?)
ex_predicted    db EX_BITMAP dup(?)

ex_relseen      db (MAXSYM+1) dup(?)

ALIGN 4

ex_relids       dd EX_RELMAX dup(?)

ex_target       dd ?
ex_negtarget    dd ?
ex_adopt        dd ?
ex_relcount     dd ?

ex_pidx         dd ?
ex_qidx         dd ?
ex_qrel         dd ?
ex_rrel         dd ?

ex_budget       dd ?
ex_truncated    dd ?

ex_predictions  dd ?
ex_hits         dd ?
ex_refutations  dd ?

ex_bestq        dd ?
ex_bestr        dd ?
ex_bestscore    dd ?
ex_besthits     dd ?
ex_bestpred     dd ?

ex_newobj       dd ?

; Planning state.

ALIGN 8

ex_initial      dq ?
ex_goalpos      dq ?
ex_goalneg      dq ?
ex_replaystate  dq ?

ex_actions      db EX_ACTMAX * EX_ACTSIZE dup(?)
ex_queue        db EX_NODEMAX * EX_NODESIZE dup(?)

ex_hash         dd EX_HASHMAX dup(?)
ex_path         dd EX_NODEMAX dup(?)
ex_plan_ids     dd 8 dup(?)

ex_propmap      db (MAXSYM+1) dup(?)
ex_actmap       db (MAXSYM+1) dup(?)

ALIGN 4

ex_nprop        dd ?
ex_nact         dd ?
ex_worldid      dd ?
ex_goalid       dd ?
ex_worldseen    dd ?

ex_nodes        dd ?
ex_head         dd ?
ex_actionindex  dd ?
ex_solution     dd ?
ex_searchcut    dd ?
ex_pathcount    dd ?

; Visual perception.

ex_features     dd 4 dup(?)
ex_scene        dd ?
ex_vi           dd ?
ex_vscan        dd ?
ex_vatom        dd 3 dup(?)
ex_vvalue       dd ?

ex_minx         dd ?
ex_miny         dd ?
ex_maxx         dd ?
ex_maxy         dd ?

.code

; ============================================================
; READ-ONLY SYMBOL LOOKUP
; Unlike gx_intern, this never creates new vocabulary.
; ============================================================

ex_lookup PROC
    push rbx
    push rsi
    push rdi
    sub rsp,20h

    mov rbx,rcx
    lea rsi,g_db+OFFSYM
    xor edi,edi

xl_loop:
    cmp edi,dword ptr [g_db+H_NSYM]
    jae xl_none

    mov rcx,rbx
    mov rdx,rsi
    call gx_streq

    test eax,eax
    jnz xl_found

    add rsi,SYMSZ
    inc edi
    jmp xl_loop

xl_found:
    lea eax,[rdi+1]
    jmp xl_done

xl_none:
    xor eax,eax

xl_done:
    add rsp,20h
    pop rdi
    pop rsi
    pop rbx
    ret
ex_lookup ENDP

; Read one constant token and intern it.

ex_readconst PROC
    sub rsp,28h

    call gx_token
    test rax,rax
    jz xrc_bad

    cmp byte ptr [rax],'?'
    je xrc_bad

    mov rcx,rax
    call gx_intern
    jmp xrc_done

xrc_bad:
    xor eax,eax

xrc_done:
    add rsp,28h
    ret
ex_readconst ENDP

; Convert unsigned integer to native decimal string.
; ECX = integer, RAX = string.

ex_numstr PROC
    mov eax,ecx
    mov r9d,10

    lea r8,g_number+31
    mov byte ptr [r8],0

xns_loop:
    xor edx,edx
    div r9d

    add dl,'0'
    dec r8
    mov [r8],dl

    test eax,eax
    jnz xns_loop

    mov rax,r8
    ret
ex_numstr ENDP

; ============================================================
; BYTE AND STRING OPERATIONS
; ============================================================

gx_strlen PROC
    xor eax,eax
sl_loop:
    cmp byte ptr [rcx+rax],0
    je sl_done
    inc rax
    jmp sl_loop
sl_done:
    ret
gx_strlen ENDP

gx_streq PROC
se_loop:
    mov al,[rcx]
    cmp al,[rdx]
    jne se_no
    test al,al
    jz se_yes
    inc rcx
    inc rdx
    jmp se_loop
se_yes:
    mov eax,1
    ret
se_no:
    xor eax,eax
    ret
gx_streq ENDP

; RCX destination, RDX source, R8D bytes.

gx_copy PROC
    push rsi
    push rdi

    mov rdi,rcx
    mov rsi,rdx
    mov ecx,r8d
    cld
    rep movsb

    pop rdi
    pop rsi
    ret
gx_copy ENDP

gx_zero PROC
    push rdi

    mov rdi,rcx
    mov ecx,edx
    xor eax,eax
    cld
    rep stosb

    pop rdi
    ret
gx_zero ENDP

gx_same PROC
sm_loop:
    test r8d,r8d
    jz sm_yes

    mov al,[rcx]
    cmp al,[rdx]
    jne sm_no

    inc rcx
    inc rdx
    dec r8d
    jmp sm_loop

sm_yes:
    mov eax,1
    ret

sm_no:
    xor eax,eax
    ret
gx_same ENDP

; ============================================================
; NATIVE CONSOLE
; ============================================================

gx_say PROC
    push rbx
    push rsi
    sub rsp,38h

    mov rbx,rcx
    call gx_strlen
    mov rsi,rax

sy_loop:
    test rsi,rsi
    jz sy_done

    mov rcx,g_out
    mov rdx,rbx
    mov r8d,esi
    lea r9,g_outio
    mov qword ptr [rsp+20h],0

    call WriteFile
    test eax,eax
    jz sy_done

    mov eax,g_outio
    test eax,eax
    jz sy_done

    cmp rax,rsi
    ja sy_done

    add rbx,rax
    sub rsi,rax
    jmp sy_loop

sy_done:
    add rsp,38h
    pop rsi
    pop rbx
    ret
gx_say ENDP

gx_number PROC
    sub rsp,28h

    mov eax,ecx
    mov r9d,10
    lea r8,g_number+31
    mov byte ptr [r8],0

nu_loop:
    xor edx,edx
    div r9d
    add dl,'0'
    dec r8
    mov [r8],dl
    test eax,eax
    jnz nu_loop

    mov rcx,r8
    call gx_say

    add rsp,28h
    ret
gx_number ENDP

; 1 line, 0 EOF, -1 invalid, -2 I/O error.

gx_readline PROC
    push rbx
    push rsi
    push rdi
    sub rsp,30h

    xor ebx,ebx
    xor esi,esi
    lea rdi,g_line

rl_loop:
    mov rcx,g_in
    lea rdx,g_char
    mov r8d,1
    lea r9,g_io
    mov qword ptr [rsp+20h],0

    call ReadFile
    test eax,eax
    jz rl_error

    cmp g_io,0
    je rl_eof

    mov al,g_char
    cmp al,10
    je rl_finish
    cmp al,13
    je rl_loop

    cmp al,9
    jne rl_char
    mov al,' '

rl_char:
    cmp al,32
    jb rl_invalid
    cmp al,127
    je rl_invalid

    cmp ebx,MAXINPUT-1
    jae rl_invalid

    mov [rdi+rbx],al
    inc ebx
    jmp rl_loop

rl_invalid:
    mov esi,1
    jmp rl_loop

rl_error:
    call GetLastError
    cmp eax,109
    je rl_eof
    cmp eax,38
    je rl_eof

    mov eax,-2
    jmp rl_done

rl_eof:
    test ebx,ebx
    jnz rl_finish
    test esi,esi
    jnz rl_finish

    xor eax,eax
    jmp rl_done

rl_finish:
    mov byte ptr [rdi+rbx],0
    mov eax,1

    test esi,esi
    jz rl_done

    mov eax,-1

rl_done:
    add rsp,30h
    pop rdi
    pop rsi
    pop rbx
    ret
gx_readline ENDP

; ============================================================
; TOKENIZATION AND SYMBOL INTERNING
; ============================================================

gx_token PROC
    mov rax,g_cursor

tk_skip:
    cmp byte ptr [rax],' '
    jne tk_start
    inc rax
    jmp tk_skip

tk_start:
    cmp byte ptr [rax],0
    je tk_none

    mov rdx,rax

tk_scan:
    cmp byte ptr [rdx],0
    je tk_done

    cmp byte ptr [rdx],' '
    je tk_split

    inc rdx
    jmp tk_scan

tk_split:
    mov byte ptr [rdx],0
    inc rdx

tk_done:
    mov g_cursor,rdx
    ret

tk_none:
    xor eax,eax
    ret
gx_token ENDP

; Symbol IDs are positive, one-based integers.
; Zero means failure.

gx_intern PROC
    push rbx
    push rsi
    push rdi
    sub rsp,20h

    mov rbx,rcx
    call gx_strlen

    test rax,rax
    jz in_bad
    cmp rax,SYMSZ-1
    ja in_bad

    lea rsi,g_db+OFFSYM
    xor edi,edi

in_scan:
    cmp edi,dword ptr [g_db+H_NSYM]
    jae in_new

    mov rcx,rbx
    mov rdx,rsi
    call gx_streq

    test eax,eax
    jnz in_found

    add rsi,SYMSZ
    inc edi
    jmp in_scan

in_new:
    cmp edi,MAXSYM
    jae in_bad

    mov rcx,rsi
    mov edx,SYMSZ
    call gx_zero

    mov rcx,rbx
    call gx_strlen

    mov r8d,eax
    mov rcx,rsi
    mov rdx,rbx
    call gx_copy

    inc dword ptr [g_db+H_NSYM]

in_found:
    lea eax,[rdi+1]
    jmp in_done

in_bad:
    xor eax,eax

in_done:
    add rsp,20h
    pop rdi
    pop rsi
    pop rbx
    ret
gx_intern ENDP

; Parse three tokens into an atom.
; RCX destination, EDX allow variables.
;
; Constants: positive IDs.
; Variables: -1 through -8.

gx_parse PROC
    push rbx
    push rsi
    push rdi
    sub rsp,20h

    mov rbx,rcx
    mov esi,edx
    mov edi,3

pa_loop:
    call gx_token
    test rax,rax
    jz pa_bad

    cmp byte ptr [rax],'?'
    jne pa_constant

    test esi,esi
    jz pa_bad

    cmp byte ptr [rax+2],0
    jne pa_bad

    movzx eax,byte ptr [rax+1]
    sub eax,'a'
    cmp eax,7
    ja pa_bad

    inc eax
    neg eax
    jmp pa_store

pa_constant:
    mov rcx,rax
    call gx_intern
    test eax,eax
    jz pa_bad

pa_store:
    mov [rbx],eax
    add rbx,4
    dec edi
    jnz pa_loop

    mov eax,1
    jmp pa_done

pa_bad:
    xor eax,eax

pa_done:
    add rsp,20h
    pop rdi
    pop rsi
    pop rbx
    ret
gx_parse ENDP

; ============================================================
; NATIVE CRC64 / ECMA-182
; ============================================================

gx_crc PROC
    xor eax,eax
    mov r8,CRC_POLY

cc_byte:
    test rdx,rdx
    jz cc_done

    movzx r11d,byte ptr [rcx]
    shl r11,56
    xor rax,r11
    mov r10d,8

cc_bit:
    shl rax,1
    jnc cc_next
    xor rax,r8

cc_next:
    dec r10d
    jnz cc_bit

    inc rcx
    dec rdx
    jmp cc_byte

cc_done:
    ret
gx_crc ENDP

gx_seal PROC
    sub rsp,28h

    mov rax,MAGIC64
    mov qword ptr [g_db],rax
    mov dword ptr [g_db+8],VERSION
    mov qword ptr [g_db+H_CRC],0

    lea rcx,g_db
    mov edx,DBSZ
    call gx_crc

    mov qword ptr [g_db+H_CRC],rax

    add rsp,28h
    ret
gx_seal ENDP

; ============================================================
; SEMANTIC VALIDATION
; ============================================================

; Return variable bitmask, or -1 for invalid atom.
; RCX atom, EDX permit variables.

gx_atomok PROC
    xor r8d,r8d
    mov r9d,3

ao_loop:
    mov r10d,[rcx]
    test r10d,r10d
    jz ao_bad
    js ao_variable

    cmp r10d,dword ptr [g_db+H_NSYM]
    ja ao_bad
    jmp ao_next

ao_variable:
    test edx,edx
    jz ao_bad

    neg r10d
    dec r10d
    cmp r10d,7
    ja ao_bad

    bts r8d,r10d

ao_next:
    add rcx,4
    dec r9d
    jnz ao_loop

    mov eax,r8d
    ret

ao_bad:
    mov eax,-1
    ret
gx_atomok ENDP

; All head variables must occur in a body atom.

gx_ruleok PROC
    push rbx
    push rsi
    push rdi
    sub rsp,20h

    mov rbx,rcx
    mov edx,1
    call gx_atomok

    cmp eax,-1
    je ro_bad
    mov esi,eax

    lea rcx,[rbx+12]
    mov edx,1
    call gx_atomok

    cmp eax,-1
    je ro_bad
    mov edi,eax

    cmp dword ptr [rbx+24],0
    jne ro_second

    cmp dword ptr [rbx+28],0
    jne ro_bad
    cmp dword ptr [rbx+32],0
    jne ro_bad

    jmp ro_mask

ro_second:
    lea rcx,[rbx+24]
    mov edx,1
    call gx_atomok

    cmp eax,-1
    je ro_bad

    or edi,eax

ro_mask:
    not edi
    test esi,edi
    jnz ro_bad

    mov eax,1
    jmp ro_done

ro_bad:
    xor eax,eax

ro_done:
    add rsp,20h
    pop rdi
    pop rsi
    pop rbx
    ret
gx_ruleok ENDP

gx_validate PROC
    push rbx
    push rsi
    push rdi
    sub rsp,20h

    mov rax,MAGIC64
    cmp qword ptr [g_db],rax
    jne va_bad

    cmp dword ptr [g_db+8],VERSION
    jne va_bad

    cmp dword ptr [g_db+H_NSYM],MAXSYM
    ja va_bad
    cmp dword ptr [g_db+H_NFACT],MAXBASE
    ja va_bad
    cmp dword ptr [g_db+H_NRULE],MAXRULE
    ja va_bad

    mov rbx,qword ptr [g_db+H_CRC]
    mov qword ptr [g_db+H_CRC],0

    lea rcx,g_db
    mov edx,DBSZ
    call gx_crc

    mov qword ptr [g_db+H_CRC],rbx
    cmp rax,rbx
    jne va_bad

    lea rsi,g_db+OFFSYM
    mov edi,dword ptr [g_db+H_NSYM]

va_symbols:
    test edi,edi
    jz va_facts_init

    cmp byte ptr [rsi],0
    je va_bad

    xor ecx,ecx

va_symbolchar:
    mov al,[rsi+rcx]
    test al,al
    jz va_symbolnext

    cmp al,33
    jb va_bad
    cmp al,127
    je va_bad

    inc ecx
    cmp ecx,SYMSZ
    jb va_symbolchar
    jmp va_bad

va_symbolnext:
    add rsi,SYMSZ
    dec edi
    jmp va_symbols

va_facts_init:
    lea rsi,g_db+OFFFACT
    mov edi,dword ptr [g_db+H_NFACT]

va_facts:
    test edi,edi
    jz va_rules_init

    mov rcx,rsi
    xor edx,edx
    call gx_atomok

    cmp eax,-1
    je va_bad

    add rsi,ATOMSZ
    dec edi
    jmp va_facts

va_rules_init:
    lea rsi,g_db+OFFRULE
    mov edi,dword ptr [g_db+H_NRULE]

va_rules:
    test edi,edi
    jz va_good

    mov rcx,rsi
    call gx_ruleok

    test eax,eax
    jz va_bad

    add rsi,RULESZ
    dec edi
    jmp va_rules

va_good:
    mov eax,1
    jmp va_done

va_bad:
    xor eax,eax

va_done:
    add rsp,20h
    pop rdi
    pop rsi
    pop rbx
    ret
gx_validate ENDP

; ============================================================
; PERSISTENCE
; ============================================================

gx_lock PROC
    sub rsp,38h

    lea rcx,g_lockpath
    mov edx,G_READ OR G_WRITE
    xor r8d,r8d
    xor r9d,r9d

    mov qword ptr [rsp+20h],OPEN_ALWAYS
    mov qword ptr [rsp+28h],80h
    mov qword ptr [rsp+30h],0

    call CreateFileA
    mov g_lock,rax

    cmp rax,-1
    sete al
    movzx eax,al
    xor eax,1

    add rsp,38h
    ret
gx_lock ENDP

; RCX filename, RDX destination.
; Returns 1 valid-length read, 0 absent, -1 failure.

gx_readimage PROC
    push rbx
    push rsi
    push rdi
    sub rsp,40h

    mov rsi,rdx

    mov edx,G_READ
    mov r8d,1
    xor r9d,r9d

    mov qword ptr [rsp+20h],OPEN_EXIST
    mov qword ptr [rsp+28h],80h
    mov qword ptr [rsp+30h],0

    call CreateFileA
    cmp rax,-1
    je ri_missing

    mov rbx,rax
    mov edi,-1

    mov rcx,rbx
    lea rdx,g_size
    call GetFileSizeEx

    test eax,eax
    jz ri_close

    cmp g_size,DBSZ
    jne ri_close

    mov rcx,rbx
    mov rdx,rsi
    mov r8d,DBSZ
    lea r9,g_io
    mov qword ptr [rsp+20h],0

    call ReadFile

    test eax,eax
    jz ri_close

    cmp g_io,DBSZ
    jne ri_close

    mov edi,1

ri_close:
    mov rcx,rbx
    call CloseHandle

    test eax,eax
    jnz ri_result
    mov edi,-1

ri_result:
    mov eax,edi
    jmp ri_done

ri_missing:
    call GetLastError
    cmp eax,2
    jne ri_bad

    xor eax,eax
    jmp ri_done

ri_bad:
    mov eax,-1

ri_done:
    add rsp,40h
    pop rdi
    pop rsi
    pop rbx
    ret
gx_readimage ENDP

; Atomic replacement after exact byte read-back verification.

gx_publish PROC
    push rbx
    sub rsp,40h

    call gx_seal
    call gx_validate

    test eax,eax
    jz pb_bad

    lea rcx,g_dot
    lea rdx,g_prefix
    xor r8d,r8d
    lea r9,g_temp
    call GetTempFileNameA

    test eax,eax
    jz pb_bad

    lea rcx,g_temp
    mov edx,G_READ OR G_WRITE
    xor r8d,r8d
    xor r9d,r9d

    mov qword ptr [rsp+20h],OPEN_EXIST
    mov qword ptr [rsp+28h],80h
    mov qword ptr [rsp+30h],0

    call CreateFileA

    cmp rax,-1
    je pb_delete

    mov rbx,rax

    mov rcx,rbx
    lea rdx,g_db
    mov r8d,DBSZ
    lea r9,g_io
    mov qword ptr [rsp+20h],0

    call WriteFile

    test eax,eax
    jz pb_closebad
    cmp g_io,DBSZ
    jne pb_closebad

    mov rcx,rbx
    call FlushFileBuffers

    test eax,eax
    jz pb_closebad

    mov rcx,rbx
    call CloseHandle

    test eax,eax
    jz pb_delete

    lea rcx,g_temp
    lea rdx,g_verify
    call gx_readimage

    cmp eax,1
    jne pb_delete

    lea rcx,g_db
    lea rdx,g_verify
    mov r8d,DBSZ
    call gx_same

    test eax,eax
    jz pb_delete

    ; Replace existing | write through.

    lea rcx,g_temp
    lea rdx,g_path
    mov r8d,9
    call MoveFileExA

    test eax,eax
    jz pb_delete

    mov eax,1
    jmp pb_done

pb_closebad:
    mov rcx,rbx
    call CloseHandle

pb_delete:
    lea rcx,g_temp
    call DeleteFileA

pb_bad:
    xor eax,eax

pb_done:
    add rsp,40h
    pop rbx
    ret
gx_publish ENDP

gx_restore PROC
    lea rcx,g_backup
    lea rdx,g_db
    mov r8d,DBSZ
    jmp gx_copy
gx_restore ENDP

; ============================================================
; GENERIC KNOWLEDGE TABLE MUTATION
; ============================================================

; RCX table, RDX count pointer,
; R8 candidate record, R9D record size.
;
; Return 1 changed, 0 unchanged, -1 full.

gx_edit PROC
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15
    sub rsp,20h

    mov rbx,rcx
    mov rsi,rdx
    mov rdi,r8
    mov r12d,r9d

    mov r14d,[rsi]
    xor r13d,r13d
    mov r15,rbx

ed_scan:
    cmp r13d,r14d
    jae ed_absent

    mov rcx,r15
    mov rdx,rdi
    mov r8d,r12d
    call gx_same

    test eax,eax
    jnz ed_present

    add r15,r12
    inc r13d
    jmp ed_scan

ed_present:
    cmp g_delete,0
    je ed_same

    dec r14d
    mov [rsi],r14d

    mov eax,r14d
    imul eax,r12d
    lea r13,[rbx+rax]

    mov rcx,r15
    mov rdx,r13
    mov r8d,r12d
    call gx_copy

    mov rcx,r13
    mov edx,r12d
    call gx_zero

    jmp ed_changed

ed_absent:
    cmp g_delete,0
    jne ed_same

    cmp r14d,g_limit
    jae ed_full

    mov rcx,r15
    mov rdx,rdi
    mov r8d,r12d
    call gx_copy

    inc dword ptr [rsi]

ed_changed:
    mov eax,1
    jmp ed_done

ed_same:
    xor eax,eax
    jmp ed_done

ed_full:
    mov eax,-1

ed_done:
    add rsp,20h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gx_edit ENDP

; ============================================================
; VARIABLE BINDING AND UNIFICATION
; ============================================================

; RCX pattern
; RDX grounded atom
; R8 variable binding table, eight DWORDs
;
; A repeated variable must bind to the same symbol.
; Existing bindings constrain later premises.

gx_match PROC
    mov r9d,3

mt_loop:
    mov eax,[rcx]
    mov r10d,[rdx]

    test eax,eax
    js mt_variable

    cmp eax,r10d
    jne mt_no
    jmp mt_next

mt_variable:
    neg eax
    dec eax

    mov r11d,[r8+rax*4]
    test r11d,r11d
    jz mt_bind

    cmp r11d,r10d
    jne mt_no
    jmp mt_next

mt_bind:
    mov [r8+rax*4],r10d

mt_next:
    add rcx,4
    add rdx,4
    dec r9d
    jnz mt_loop

    mov eax,1
    ret

mt_no:
    xor eax,eax
    ret
gx_match ENDP

; ============================================================
; DERIVED FACT STORE
;
; +00 Predicate
; +04 Subject
; +08 Object
; +12 Producing rule ID, zero for given facts
; +16 First premise ID
; +20 Second premise ID
; ============================================================

gx_add PROC
    push rbx
    push rsi
    push rdi
    sub rsp,20h

    lea rbx,g_close
    xor esi,esi

ad_scan:
    cmp esi,g_nclose
    jae ad_new

    mov rcx,rbx
    lea rdx,g_candidate
    mov r8d,ATOMSZ
    call gx_same

    test eax,eax
    jnz ad_same

    add rbx,DERIVSZ
    inc esi
    jmp ad_scan

ad_new:
    cmp esi,MAXCLOSE
    jae ad_full

    mov rcx,rbx
    lea rdx,g_candidate
    mov r8d,ATOMSZ
    call gx_copy

    mov eax,g_prule
    mov [rbx+12],eax
    mov eax,g_p1
    mov [rbx+16],eax
    mov eax,g_p2
    mov [rbx+20],eax

    inc g_nclose

    mov eax,1
    jmp ad_done

ad_same:
    xor eax,eax
    jmp ad_done

ad_full:
    mov eax,-1

ad_done:
    add rsp,20h
    pop rdi
    pop rsi
    pop rbx
    ret
gx_add ENDP

; Instantiate a learned rule using the unified variables.

gx_emit PROC
    sub rsp,28h

    mov eax,g_ri
    inc eax
    mov g_prule,eax

    mov eax,g_i
    inc eax
    mov g_p1,eax

    mov r10,g_ruleptr
    lea r11,g_bind2
    lea r9,g_candidate
    mov ecx,3

em_loop:
    mov eax,[r10]
    test eax,eax
    jns em_store

    neg eax
    dec eax
    mov eax,[r11+rax*4]

em_store:
    mov [r9],eax
    add r10,4
    add r9,4
    dec ecx
    jnz em_loop

    call gx_add

    cmp eax,1
    jne em_done

    mov g_changed,1

em_done:
    add rsp,28h
    ret
gx_emit ENDP

; ============================================================
; GENERIC FIXED-POINT REASONING
;
; Learn facts and rules from arbitrary domains.
; Recompute closure after revisions or forgetting.
; Recursive rules permitted.
;
; Deduplication prevents infinite cyclic derivation.
; Each pass consumes a finite prior fact set.
; ============================================================

gx_infer PROC
    sub rsp,28h

    mov g_nclose,0
    mov g_cut,0
    mov g_budget,MAXBUDGET

    mov g_prule,0
    mov g_p1,0
    mov g_p2,0
    mov g_i,0

if_base:
    mov eax,g_i
    cmp eax,dword ptr [g_db+H_NFACT]
    jae if_pass

    imul eax,ATOMSZ

    lea rdx,g_db+OFFFACT
    add rdx,rax

    lea rcx,g_candidate
    mov r8d,ATOMSZ
    call gx_copy

    call gx_add

    cmp eax,-1
    je if_cut

    inc g_i
    jmp if_base

if_pass:
    mov eax,g_nclose
    mov g_passn,eax

    mov g_changed,0
    mov g_ri,0

if_rule:
    mov eax,g_ri
    cmp eax,dword ptr [g_db+H_NRULE]
    jae if_passdone

    imul eax,RULESZ
    lea rdx,g_db+OFFRULE
    add rdx,rax
    mov g_ruleptr,rdx

    mov g_i,0

if_first:
    mov eax,g_i
    cmp eax,g_passn
    jae if_nextrule

    cmp g_budget,0
    je if_cut
    dec g_budget

    lea rcx,g_bind1
    mov edx,32
    call gx_zero

    mov eax,g_i
    imul eax,DERIVSZ

    lea rdx,g_close
    add rdx,rax

    mov rcx,g_ruleptr
    add rcx,12

    lea r8,g_bind1
    call gx_match

    test eax,eax
    jz if_nextfirst

    mov rax,g_ruleptr
    cmp dword ptr [rax+24],0
    jne if_secondinit

    ; One-premise rule.

    lea rcx,g_bind2
    lea rdx,g_bind1
    mov r8d,32
    call gx_copy

    mov g_p2,0
    call gx_emit

    cmp eax,-1
    je if_cut

    jmp if_nextfirst

if_secondinit:
    mov g_j,0

if_second:
    mov eax,g_j
    cmp eax,g_passn
    jae if_nextfirst

    cmp g_budget,0
    je if_cut
    dec g_budget

    ; Restore first-premise bindings for every alternative.

    lea rcx,g_bind2
    lea rdx,g_bind1
    mov r8d,32
    call gx_copy

    mov eax,g_j
    imul eax,DERIVSZ

    lea rdx,g_close
    add rdx,rax

    mov rcx,g_ruleptr
    add rcx,24

    lea r8,g_bind2
    call gx_match

    test eax,eax
    jz if_nextsecond

    mov eax,g_j
    inc eax
    mov g_p2,eax

    call gx_emit

    cmp eax,-1
    je if_cut

if_nextsecond:
    inc g_j
    jmp if_second

if_nextfirst:
    inc g_i
    jmp if_first

if_nextrule:
    inc g_ri
    jmp if_rule

if_passdone:
    cmp g_changed,0
    jne if_pass

    mov eax,1
    jmp if_done

if_cut:
    mov g_cut,1
    xor eax,eax

if_done:
    add rsp,28h
    ret
gx_infer ENDP

; ============================================================
; GROUNDED RESPONSE GENERATION
; ============================================================

gx_symbol PROC
    dec ecx
    shl ecx,5

    lea rax,g_db+OFFSYM
    add rax,rcx

    mov rcx,rax
    jmp gx_say
gx_symbol ENDP

gx_showatom PROC
    push rbx
    push rsi
    sub rsp,28h

    mov rbx,rcx
    mov esi,3

sa_loop:
    mov ecx,[rbx]
    call gx_symbol

    add rbx,4
    dec esi
    jz sa_end

    lea rcx,s_space
    call gx_say
    jmp sa_loop

sa_end:
    lea rcx,s_nl
    call gx_say

    add rsp,28h
    pop rsi
    pop rbx
    ret
gx_showatom ENDP

; ============================================================
; RECURSIVE PROOF GENERATION
; ============================================================

; RCX one-based derived fact ID.
; EDX current proof depth.

gx_proof PROC
    push rbx
    push rsi
    push rdi
    sub rsp,20h

    mov esi,edx

    test ecx,ecx
    jz pf_done

    cmp ecx,g_nclose
    ja pf_done

    cmp esi,16
    jae pf_cut
    cmp g_proofleft,0
    je pf_cut

    dec g_proofleft

    dec ecx
    imul ecx,DERIVSZ
    lea rbx,g_close
    add rbx,rcx

    cmp dword ptr [rbx+12],0
    jne pf_derived

    lea rcx,s_given
    call gx_say

    mov rcx,rbx
    call gx_showatom
    jmp pf_done

pf_derived:
    lea rcx,s_derived
    call gx_say

    mov rcx,rbx
    call gx_showatom

    mov ecx,[rbx+16]
    lea edx,[rsi+1]
    call gx_proof

    mov ecx,[rbx+20]
    lea edx,[rsi+1]
    call gx_proof

    jmp pf_done

pf_cut:
    lea rcx,s_proofcut
    call gx_say

pf_done:
    add rsp,20h
    pop rdi
    pop rsi
    pop rbx
    ret
gx_proof ENDP

; ============================================================
; FRONTIER EXTENSION PROCEDURES
; ============================================================

; ============================================================
; INDUCTIVE RULE DISCOVERY
;
; Learn candidate relationships:
;
; TARGET(a,c) <- Q(a,b), R(b,c)
;
; Q and R are discovered from existing observations.
;
; Evidence:
; - Distinct correctly predicted observations.
; - Distinct predictions not yet observed.
; - Explicit negative observations.
;
; Unknown observations are not treated as false.
; ============================================================

; Evaluate one candidate relation composition.
;
; ex_qrel and ex_rrel contain body predicates.
;
; Return:
;  1 completed
; -1 search budget exhausted

ex_evaluate PROC
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15
    sub rsp,20h

    lea rcx,ex_predicted
    mov edx,EX_BITMAP
    call gx_zero

    mov ex_predictions,0
    mov ex_hits,0
    mov ex_refutations,0

    mov r12d,ex_qrel
    mov r13d,ex_rrel

    lea rbx,g_db+OFFFACT
    mov edi,dword ptr [g_db+H_NFACT]

xe_outer:
    test edi,edi
    jz xe_complete

    cmp dword ptr [rbx],r12d
    jne xe_nextouter

    ; Bitmap row for first atom's subject.

    mov r15d,[rbx+4]
    dec r15d
    shl r15d,9

    lea rsi,g_db+OFFFACT
    mov r14d,dword ptr [g_db+H_NFACT]

xe_inner:
    test r14d,r14d
    jz xe_nextouter

    cmp ex_budget,0
    je xe_cut

    dec ex_budget

    cmp dword ptr [rsi],r13d
    jne xe_nextinner

    ; Unification of intermediate variable b.

    mov eax,[rbx+8]
    cmp eax,[rsi+4]
    jne xe_nextinner

    ; Unique prediction indexed by (a,c).

    mov eax,[rsi+8]
    dec eax
    add eax,r15d

    bts dword ptr [ex_predicted],eax
    jc xe_nextinner

    inc ex_predictions

    bt dword ptr [ex_positive],eax
    jnc xe_testnegative

    inc ex_hits

xe_testnegative:
    bt dword ptr [ex_negative],eax
    jnc xe_nextinner

    inc ex_refutations

xe_nextinner:
    add rsi,ATOMSZ
    dec r14d
    jmp xe_inner

xe_nextouter:
    add rbx,ATOMSZ
    dec edi
    jmp xe_outer

xe_complete:
    mov eax,1
    jmp xe_done

xe_cut:
    mov ex_truncated,1
    mov eax,-1

xe_done:
    add rsp,20h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
ex_evaluate ENDP

; Discover the strongest supported composition.
; Candidate bodies cannot use target or negative target.

ex_discover PROC
    push rbx
    push rsi
    push rdi
    sub rsp,20h

    lea rcx,ex_positive
    mov edx,EX_BITMAP
    call gx_zero

    lea rcx,ex_negative
    mov edx,EX_BITMAP
    call gx_zero

    lea rcx,ex_relseen
    mov edx,MAXSYM+1
    call gx_zero

    mov ex_budget,EX_RULEBUDGET
    mov ex_truncated,0
    mov ex_relcount,0

    mov ex_bestq,0
    mov ex_bestr,0
    mov ex_bestscore,0
    mov ex_besthits,0
    mov ex_bestpred,0

    lea rbx,g_db+OFFFACT
    mov esi,dword ptr [g_db+H_NFACT]

xd_collect:
    test esi,esi
    jz xd_search

    mov eax,[rbx]

    cmp eax,ex_target
    je xd_positive

    cmp eax,ex_negtarget
    je xd_negative

    lea rdx,ex_relseen

    cmp byte ptr [rdx+rax],0
    jne xd_nextfact

    mov byte ptr [rdx+rax],1

    mov ecx,ex_relcount
    cmp ecx,EX_RELMAX
    jae xd_relcut

    lea rdx,ex_relids
    mov [rdx+rcx*4],eax

    inc ex_relcount
    jmp xd_nextfact

xd_relcut:
    mov ex_truncated,1
    jmp xd_nextfact

xd_positive:
    mov eax,[rbx+4]
    dec eax
    shl eax,9

    add eax,[rbx+8]
    dec eax

    bts dword ptr [ex_positive],eax
    jmp xd_nextfact

xd_negative:
    mov eax,[rbx+4]
    dec eax
    shl eax,9

    add eax,[rbx+8]
    dec eax

    bts dword ptr [ex_negative],eax

xd_nextfact:
    add rbx,ATOMSZ
    dec esi
    jmp xd_collect

xd_search:
    mov ex_pidx,0

xd_outer:
    mov eax,ex_pidx
    cmp eax,ex_relcount
    jae xd_finish

    lea rdx,ex_relids
    mov eax,[rdx+rax*4]
    mov ex_qrel,eax

    mov ex_qidx,0

xd_inner:
    mov eax,ex_qidx
    cmp eax,ex_relcount
    jae xd_nextouter

    lea rdx,ex_relids
    mov eax,[rdx+rax*4]
    mov ex_rrel,eax

    call ex_evaluate

    cmp eax,-1
    je xd_finish

    ; Require at least two distinct observations.

    cmp ex_hits,2
    jb xd_nextinner

    ; Reject explicit contradictory evidence.

    cmp ex_refutations,0
    jne xd_nextinner

    ; Smoothed observed-coverage score.
    ;
    ; score = 1000*(hits+1)/(predictions+2)
    ;
    ; This is not a calibrated probability.

    mov eax,ex_hits
    inc eax
    imul eax,1000

    mov ecx,ex_predictions
    add ecx,2

    xor edx,edx
    div ecx

    cmp eax,600
    jb xd_nextinner

    cmp eax,ex_bestscore
    ja xd_best

    jb xd_nextinner

    mov ecx,ex_hits
    cmp ecx,ex_besthits
    jbe xd_nextinner

xd_best:
    mov ex_bestscore,eax

    mov eax,ex_hits
    mov ex_besthits,eax

    mov eax,ex_predictions
    mov ex_bestpred,eax

    mov eax,ex_qrel
    mov ex_bestq,eax

    mov eax,ex_rrel
    mov ex_bestr,eax

xd_nextinner:
    inc ex_qidx
    jmp xd_inner

xd_nextouter:
    inc ex_pidx
    jmp xd_outer

xd_finish:
    xor eax,eax

    cmp ex_bestq,0
    setne al

    add rsp,20h
    pop rdi
    pop rsi
    pop rbx
    ret
ex_discover ENDP

; Render empirical hypothesis and evidence.

ex_showhyp PROC
    sub rsp,28h

    lea rcx,ex_s_hyp
    call gx_say

    mov ecx,ex_target
    call gx_symbol

    lea rcx,ex_s_head
    call gx_say

    mov ecx,ex_bestq
    call gx_symbol

    lea rcx,ex_s_body1
    call gx_say

    mov ecx,ex_bestr
    call gx_symbol

    lea rcx,ex_s_body2
    call gx_say

    lea rcx,ex_s_hits
    call gx_say

    mov ecx,ex_besthits
    call gx_number

    lea rcx,s_nl
    call gx_say

    lea rcx,ex_s_preds
    call gx_say

    mov ecx,ex_bestpred
    call gx_number

    lea rcx,s_nl
    call gx_say

    lea rcx,ex_s_unobs
    call gx_say

    mov ecx,ex_bestpred
    sub ecx,ex_besthits
    call gx_number

    lea rcx,s_nl
    call gx_say

    lea rcx,ex_s_score
    call gx_say

    mov ecx,ex_bestscore
    call gx_number

    lea rcx,s_nl
    call gx_say

    lea rcx,ex_s_empirical
    call gx_say

    add rsp,28h
    ret
ex_showhyp ENDP

; ============================================================
; MODEL-BASED PLANNING
;
; State: 64-bit proposition set.
;
; Each action:
; +00 DWORD action symbol
; +08 QWORD positive preconditions
; +16 QWORD negative preconditions
; +24 QWORD added propositions
; +32 QWORD deleted propositions
;
; All effects are simulated inside memory.
; ============================================================

; Assign a proposition symbol to a local state bit.
; RCX symbol ID.
; Returns bit mask, or zero on capacity failure.

ex_propbit PROC
    lea rdx,ex_propmap

    movzx eax,byte ptr [rdx+rcx]
    test eax,eax
    jnz xpb_existing

    mov eax,ex_nprop

    cmp eax,EX_PROPMAX
    jae xpb_full

    inc eax

    mov ex_nprop,eax
    mov [rdx+rcx],al

xpb_existing:
    lea ecx,[rax-1]

    mov eax,1
    shl rax,cl
    ret

xpb_full:
    xor eax,eax
    ret
ex_propbit ENDP

; Obtain action descriptor for a symbol.
; RCX = action symbol.
; Returns descriptor or zero.

ex_actionptr PROC
    lea rdx,ex_actmap

    movzx eax,byte ptr [rdx+rcx]
    test eax,eax
    jnz xap_existing

    mov eax,ex_nact
    cmp eax,EX_ACTMAX
    jae xap_full

    inc eax
    mov ex_nact,eax
    mov [rdx+rcx],al

    mov r8d,eax
    dec r8d
    imul r8d,EX_ACTSIZE

    lea r9,ex_actions
    add r9,r8

    mov [r9],ecx
    mov rax,r9
    ret

xap_existing:
    dec eax
    imul eax,EX_ACTSIZE

    lea rdx,ex_actions
    add rax,rdx
    ret

xap_full:
    xor eax,eax
    ret
ex_actionptr ENDP

; Compile symbolic facts into an executable planning model.

ex_buildplan PROC
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    sub rsp,20h

    lea rcx,ex_actions
    mov edx,EX_ACTMAX*EX_ACTSIZE
    call gx_zero

    lea rcx,ex_propmap
    mov edx,MAXSYM+1
    call gx_zero

    lea rcx,ex_actmap
    mov edx,MAXSYM+1
    call gx_zero

    mov ex_initial,0
    mov ex_goalpos,0
    mov ex_goalneg,0

    mov ex_nprop,0
    mov ex_nact,0
    mov ex_worldseen,0

    xor ebx,ebx

xbp_names:
    cmp ebx,8
    jae xbp_factsinit

    lea rdx,ex_plan_names
    mov rcx,[rdx+rbx*8]

    call ex_lookup

    lea rdx,ex_plan_ids
    mov [rdx+rbx*4],eax

    inc ebx
    jmp xbp_names

xbp_factsinit:
    lea rbx,g_db+OFFFACT
    mov esi,dword ptr [g_db+H_NFACT]

xbp_fact:
    test esi,esi
    jz xbp_validate

    mov eax,[rbx]
    xor edi,edi

    lea rdx,ex_plan_ids

xbp_classify:
    cmp edi,8
    jae xbp_next

    cmp eax,[rdx+rdi*4]
    je xbp_kind

    inc edi
    jmp xbp_classify

xbp_kind:
    ; world W yes declares an empty or nonempty world.

    cmp edi,7
    jne xbp_holdtest

    mov eax,[rbx+4]
    cmp eax,ex_worldid
    jne xbp_next

    mov ex_worldseen,1
    jmp xbp_next

xbp_holdtest:
    cmp edi,0
    jne xbp_goaltest

    mov eax,[rbx+4]
    cmp eax,ex_worldid
    jne xbp_next

    mov ex_worldseen,1

    mov ecx,[rbx+8]
    call ex_propbit

    test rax,rax
    jz xbp_bad

    or ex_initial,rax
    jmp xbp_next

xbp_goaltest:
    cmp edi,2
    ja xbp_action

    mov eax,[rbx+4]
    cmp eax,ex_goalid
    jne xbp_next

    mov ecx,[rbx+8]
    call ex_propbit

    test rax,rax
    jz xbp_bad

    cmp edi,1
    jne xbp_negativegoal

    or ex_goalpos,rax
    jmp xbp_next

xbp_negativegoal:
    or ex_goalneg,rax
    jmp xbp_next

xbp_action:
    ; requires/forbids/adds/deletes

    mov ecx,[rbx+8]
    call ex_propbit

    test rax,rax
    jz xbp_bad

    mov r12,rax

    mov ecx,[rbx+4]
    call ex_actionptr

    test rax,rax
    jz xbp_bad

    mov edx,edi
    sub edx,3

    or qword ptr [rax+rdx*8+8],r12

xbp_next:
    add rbx,ATOMSZ
    dec esi
    jmp xbp_fact

xbp_validate:
    cmp ex_worldseen,0
    je xbp_bad

    mov rax,ex_goalpos
    or rax,ex_goalneg
    jz xbp_bad

    mov rax,ex_goalpos
    test rax,ex_goalneg
    jnz xbp_bad

    lea rbx,ex_actions
    mov esi,ex_nact

xbp_validateaction:
    test esi,esi
    jz xbp_good

    ; Contradictory preconditions.

    mov rax,[rbx+EX_PRE]
    test rax,[rbx+EX_NEG]
    jnz xbp_bad

    ; Contradictory effects.

    mov rax,[rbx+EX_ADD]
    test rax,[rbx+EX_DEL]
    jnz xbp_bad

    add rbx,EX_ACTSIZE
    dec esi
    jmp xbp_validateaction

xbp_good:
    mov eax,1
    jmp xbp_done

xbp_bad:
    xor eax,eax

xbp_done:
    add rsp,20h
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
ex_buildplan ENDP

; Check whether state satisfies the requested goal.

ex_goalok PROC
    mov rax,rcx
    and rax,ex_goalpos

    cmp rax,ex_goalpos
    jne xgo_no

    test rcx,ex_goalneg
    jnz xgo_no

    mov eax,1
    ret

xgo_no:
    xor eax,eax
    ret
ex_goalok ENDP

; Simulate one action.
;
; RCX = current state
; RDX = action descriptor
;
; RAX = resulting state
; EDX = success

ex_step PROC
    mov rax,rcx
    and rax,[rdx+EX_PRE]

    cmp rax,[rdx+EX_PRE]
    jne xst_no

    test rcx,[rdx+EX_NEG]
    jnz xst_no

    mov rax,[rdx+EX_DEL]
    not rax

    and rax,rcx
    or rax,[rdx+EX_ADD]

    mov edx,1
    ret

xst_no:
    xor eax,eax
    xor edx,edx
    ret
ex_step ENDP

; ============================================================
; DUPLICATE-SAFE STATE QUEUE
;
; Node:
; +00 QWORD state
; +08 DWORD parent node index
; +12 DWORD action index
;
; Hash table contains one-based node references.
; ============================================================

; RCX state, EDX parent, R8D action.
;
; Return:
;  1 inserted
;  0 previously visited
; -1 state capacity exhausted

ex_enqueue PROC
    mov r9,rcx
    mov r10d,edx
    mov r11d,r8d

    mov rax,rcx
    shr rax,33
    xor rax,rcx

    mov r13d,09E3779B1h
    imul eax,r13d
    and eax,EX_HASHMAX-1

    mov ecx,eax

xen_probe:
    lea rdx,ex_hash
    mov eax,[rdx+rcx*4]

    test eax,eax
    jz xen_insert

    dec eax
    shl eax,4

    lea rdx,ex_queue
    cmp qword ptr [rdx+rax],r9
    je xen_duplicate

    inc ecx
    and ecx,EX_HASHMAX-1
    jmp xen_probe

xen_insert:
    mov eax,ex_nodes

    cmp eax,EX_NODEMAX
    jae xen_full

    mov r8d,eax
    shl eax,4

    lea rdx,ex_queue
    add rdx,rax

    mov [rdx],r9
    mov [rdx+8],r10d
    mov [rdx+12],r11d

    lea eax,[r8+1]

    lea rdx,ex_hash
    mov [rdx+rcx*4],eax

    inc ex_nodes

    mov eax,1
    ret

xen_duplicate:
    xor eax,eax
    ret

xen_full:
    mov eax,-1
    ret
ex_enqueue ENDP

; ============================================================
; BREADTH-FIRST STATE-SPACE SEARCH
;
; Finds shortest plans in the represented unit-cost model
; when the search is not truncated.
; ============================================================

ex_search PROC
    sub rsp,28h

    lea rcx,ex_hash
    mov edx,EX_HASHMAX*4
    call gx_zero

    mov ex_nodes,0
    mov ex_head,0
    mov ex_searchcut,0

    mov rcx,ex_initial
    mov edx,-1
    mov r8d,-1

    call ex_enqueue

    cmp eax,1
    jne xsr_cut

xsr_node:
    mov eax,ex_head

    cmp eax,ex_nodes
    jae xsr_finished

    shl eax,4

    lea rdx,ex_queue
    mov rcx,[rdx+rax]

    call ex_goalok

    test eax,eax
    jnz xsr_found

    mov ex_actionindex,0

xsr_action:
    mov eax,ex_actionindex

    cmp eax,ex_nact
    jae xsr_nextnode

    imul eax,EX_ACTSIZE

    lea rdx,ex_actions
    add rdx,rax

    mov eax,ex_head
    shl eax,4

    lea rcx,ex_queue
    mov rcx,[rcx+rax]

    call ex_step

    test edx,edx
    jz xsr_nextaction

    mov rcx,rax
    mov edx,ex_head
    mov r8d,ex_actionindex

    call ex_enqueue

    cmp eax,-1
    jne xsr_nextaction

    ; Continue searching already-admitted states.

    mov ex_searchcut,1

xsr_nextaction:
    inc ex_actionindex
    jmp xsr_action

xsr_nextnode:
    inc ex_head
    jmp xsr_node

xsr_found:
    mov eax,ex_head
    mov ex_solution,eax

    mov eax,1
    jmp xsr_done

xsr_finished:
    cmp ex_searchcut,0
    jne xsr_cut

    xor eax,eax
    jmp xsr_done

xsr_cut:
    mov eax,-1

xsr_done:
    add rsp,28h
    ret
ex_search ENDP

; ============================================================
; PLAN RECONSTRUCTION AND INDEPENDENT REPLAY
; ============================================================

ex_replay PROC
    push rbx
    push rsi
    push rdi
    sub rsp,20h

    mov ebx,ex_solution
    xor esi,esi

xrp_collect:
    cmp ebx,ex_nodes
    jae xrp_bad

    mov eax,ebx
    shl eax,4

    lea rdi,ex_queue
    add rdi,rax

    mov eax,[rdi+8]

    cmp eax,-1
    je xrp_verifyinit

    ; Parents must precede children.

    cmp eax,ebx
    jae xrp_bad

    cmp esi,EX_NODEMAX
    jae xrp_bad

    mov edx,[rdi+12]

    cmp edx,ex_nact
    jae xrp_bad

    lea rcx,ex_path
    mov [rcx+rsi*4],edx

    inc esi
    mov ebx,eax
    jmp xrp_collect

xrp_verifyinit:
    cmp ebx,0
    jne xrp_bad

    mov ex_pathcount,esi

    mov rax,ex_initial
    mov ex_replaystate,rax

xrp_verify:
    test esi,esi
    jz xrp_goal

    dec esi

    lea rdx,ex_path
    mov eax,[rdx+rsi*4]

    imul eax,EX_ACTSIZE

    lea rdx,ex_actions
    add rdx,rax

    mov rcx,ex_replaystate
    call ex_step

    test edx,edx
    jz xrp_bad

    mov ex_replaystate,rax
    jmp xrp_verify

xrp_goal:
    mov rcx,ex_replaystate
    call ex_goalok

    test eax,eax
    jz xrp_bad

    ; Compare replayed final state with searched state.

    mov eax,ex_solution
    shl eax,4

    lea rdx,ex_queue

    mov rax,[rdx+rax]

    cmp rax,ex_replaystate
    jne xrp_bad

    mov eax,1
    jmp xrp_done

xrp_bad:
    xor eax,eax

xrp_done:
    add rsp,20h
    pop rdi
    pop rsi
    pop rbx
    ret
ex_replay ENDP

; Print plan only after successful verification.

ex_printplan PROC
    push rbx
    sub rsp,20h

    mov ebx,ex_pathcount

    test ebx,ebx
    jnz xpp_header

    lea rcx,ex_s_initialok
    call gx_say
    jmp xpp_done

xpp_header:
    lea rcx,ex_s_planok
    call gx_say

xpp_action:
    test ebx,ebx
    jz xpp_finish

    dec ebx

    lea rdx,ex_path
    mov eax,[rdx+rbx*4]

    imul eax,EX_ACTSIZE

    lea rdx,ex_actions
    mov ecx,[rdx+rax]

    call gx_symbol

    lea rcx,s_nl
    call gx_say

    jmp xpp_action

xpp_finish:
    lea rcx,ex_s_planend
    call gx_say

xpp_done:
    add rsp,20h
    pop rbx
    ret
ex_printplan ENDP

; ============================================================
; NATIVE VISUAL PERCEPTION
;
; Input: row-major 8x8 binary image.
;
; Features:
;  - Occupied pixels
;  - Four-connected components
;  - Bounding-box width
;  - Bounding-box height
;
; Uses integer bitboards, not external vision libraries.
; ============================================================

; RCX points to 64 binary characters plus NUL.

ex_vision PROC
    push rbx
    push rsi
    push rdi
    push r12

    mov rdi,rcx

    xor ebx,ebx
    xor ecx,ecx

    mov dword ptr [ex_features],0
    mov dword ptr [ex_features+4],0
    mov dword ptr [ex_features+8],0
    mov dword ptr [ex_features+12],0

    mov ex_minx,8
    mov ex_miny,8
    mov ex_maxx,0
    mov ex_maxy,0

xv_parse:
    cmp ecx,64
    jae xv_endinput

    mov al,[rdi+rcx]

    cmp al,'0'
    je xv_nextpixel

    cmp al,'1'
    jne xv_bad

    bts rbx,rcx

    inc dword ptr [ex_features]

    ; x = index modulo 8
    ; y = index divided by 8

    mov r8d,ecx
    and r8d,7

    mov r9d,ecx
    shr r9d,3

    cmp r8d,ex_minx
    jae xv_maxx

    mov ex_minx,r8d

xv_maxx:
    cmp r8d,ex_maxx
    jbe xv_miny

    mov ex_maxx,r8d

xv_miny:
    cmp r9d,ex_miny
    jae xv_maxy

    mov ex_miny,r9d

xv_maxy:
    cmp r9d,ex_maxy
    jbe xv_nextpixel

    mov ex_maxy,r9d

xv_nextpixel:
    inc ecx
    jmp xv_parse

xv_endinput:
    cmp byte ptr [rdi+64],0
    jne xv_bad

    test rbx,rbx
    jz xv_good

    mov eax,ex_maxx
    sub eax,ex_minx
    inc eax
    mov dword ptr [ex_features+8],eax

    mov eax,ex_maxy
    sub eax,ex_miny
    inc eax
    mov dword ptr [ex_features+12],eax

    ; Mask left/right edges to prevent row wrapping.

    mov r8,0FEFEFEFEFEFEFEFEh
    mov r9,07F7F7F7F7F7F7F7Fh

xv_component:
    test rbx,rbx
    jz xv_good

    bsf rcx,rbx

    mov esi,1
    shl rsi,cl

    inc dword ptr [ex_features+4]

xv_expand:
    mov rdi,rsi

    ; Left neighbor.

    mov rax,rsi
    and rax,r8
    shr rax,1

    ; Right neighbor.

    mov rdx,rsi
    and rdx,r9
    shl rdx,1

    or rax,rdx

    ; Upper neighbor.

    mov rdx,rsi
    shr rdx,8
    or rax,rdx

    ; Lower neighbor.

    mov rdx,rsi
    shl rdx,8
    or rax,rdx

    ; Only occupied pixels belong to a component.

    and rax,rbx
    or rsi,rax

    cmp rsi,rdi
    jne xv_expand

    ; Remove completed component.

    not rsi
    and rbx,rsi

    jmp xv_component

xv_good:
    mov eax,1
    jmp xv_done

xv_bad:
    xor eax,eax

xv_done:
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
ex_vision ENDP

; ============================================================
; PERCEPTUAL GROUNDING
;
; Translate measured image features into ordinary facts.
;
; pixels SCENE N
; components SCENE N
; width SCENE N
; height SCENE N
;
; Earlier measurements for the same scene are replaced
; as one persistent transaction.
; ============================================================

ex_storevision PROC
    sub rsp,28h

    mov ex_vi,0

xsv_feature:
    mov eax,ex_vi
    cmp eax,4
    jae xsv_good

    lea rdx,ex_vision_names
    mov rcx,[rdx+rax*8]

    call gx_intern

    test eax,eax
    jz xsv_bad

    mov dword ptr [ex_vatom],eax

    mov eax,ex_scene
    mov dword ptr [ex_vatom+4],eax

    mov eax,ex_vi
    lea rdx,ex_features

    mov ecx,[rdx+rax*4]
    call ex_numstr

    mov rcx,rax
    call gx_intern

    test eax,eax
    jz xsv_bad

    mov ex_vvalue,eax

    ; Remove old measurements with this predicate/scene.

    mov ex_vscan,0

xsv_remove:
    mov eax,ex_vscan

    cmp eax,dword ptr [g_db+H_NFACT]
    jae xsv_insert

    imul eax,ATOMSZ

    lea rdx,g_db+OFFFACT
    add rdx,rax

    mov eax,dword ptr [ex_vatom]
    cmp eax,[rdx]
    jne xsv_nextold

    mov eax,dword ptr [ex_vatom+4]
    cmp eax,[rdx+4]
    jne xsv_nextold

    mov eax,[rdx+8]
    mov dword ptr [ex_vatom+8],eax

    mov g_delete,1
    mov g_limit,MAXBASE

    lea rcx,g_db+OFFFACT
    lea rdx,g_db+H_NFACT
    lea r8,ex_vatom
    mov r9d,ATOMSZ

    call gx_edit

    cmp eax,1
    jne xsv_bad

    ; A final record may have moved into this position.

    jmp xsv_remove

xsv_nextold:
    inc ex_vscan
    jmp xsv_remove

xsv_insert:
    mov eax,ex_vvalue
    mov dword ptr [ex_vatom+8],eax

    mov g_delete,0
    mov g_limit,MAXBASE

    lea rcx,g_db+OFFFACT
    lea rdx,g_db+H_NFACT
    lea r8,ex_vatom
    mov r9d,ATOMSZ

    call gx_edit

    cmp eax,1
    jne xsv_bad

    inc ex_vi
    jmp xsv_feature

xsv_good:
    mov eax,1
    jmp xsv_done

xsv_bad:
    xor eax,eax

xsv_done:
    add rsp,28h
    ret
ex_storevision ENDP

; ============================================================
; INTEGRATED COGNITIVE RUNTIME
; ============================================================

start PROC
    sub rsp,38h

    mov ecx,-10
    call GetStdHandle
    mov g_in,rax

    mov ecx,-11
    call GetStdHandle
    mov g_out,rax

    call gx_lock
    test eax,eax
    jz fatal_locked

    lea rcx,g_db
    lea rdx,g_path

    ; Load filename -> database.

    lea rcx,g_path
    lea rdx,g_db
    call gx_readimage

    cmp eax,-1
    je fatal_load

    test eax,eax
    jnz startup_validate

    lea rcx,g_db
    mov edx,DBSZ
    call gx_zero
    call gx_seal

startup_validate:
    call gx_validate
    test eax,eax
    jz fatal_load

    lea rcx,s_banner
    call gx_say

main_loop:
    lea rcx,s_prompt
    call gx_say

    call gx_readline

    cmp eax,-2
    je fatal_exit
    cmp eax,-1
    je input_error

    test eax,eax
    jz normal_exit

    lea rax,g_line
    mov g_cursor,rax

    call gx_token
    test rax,rax
    jz main_loop

    mov g_command,rax

    ; Save pre-command knowledge transaction.

    lea rcx,g_backup
    lea rdx,g_db
    mov r8d,DBSZ
    call gx_copy

    lea rcx,g_pattern
    mov edx,RULESZ
    call gx_zero

    CMD c_fact,cmd_fact
    CMD c_forget,cmd_forget
    CMD c_rule,cmd_rule
    CMD c_unrule,cmd_unrule
    CMD c_ask,cmd_ask
    CMD c_why,cmd_why
    CMD c_plan,ex_cmd_plan
    CMD ex_c_discover,ex_cmd_discover
    CMD ex_c_induce,ex_cmd_induce
    CMD ex_c_revise,ex_cmd_revise
    CMD ex_c_teach,ex_cmd_teach
    CMD ex_c_who,ex_cmd_who
    CMD ex_c_what,ex_cmd_what
    CMD ex_c_see,ex_cmd_see
    CMD ex_c_frontier,ex_cmd_frontier
    CMD c_check,cmd_check
    CMD c_stats,cmd_stats
    CMD c_help,cmd_help
    CMD c_hello,cmd_hello
    CMD c_exit,normal_exit

    jmp invalid

; ============================================================
; LEARN AND FORGET FACTS
; ============================================================

cmd_fact:
    mov g_delete,0
    jmp fact_parse

cmd_forget:
    mov g_delete,1

fact_parse:
    lea rcx,g_pattern
    xor edx,edx
    call gx_parse

    test eax,eax
    jz invalid

    call gx_token
    test rax,rax
    jnz invalid

    mov g_limit,MAXBASE

    lea rcx,g_db+OFFFACT
    lea rdx,g_db+H_NFACT
    lea r8,g_pattern
    mov r9d,ATOMSZ

    call gx_edit
    jmp edit_result

; ============================================================
; LEARN AND REVISE REASONING RULES
; ============================================================

cmd_rule:
    mov g_delete,0
    jmp rule_parse

cmd_unrule:
    mov g_delete,1

rule_parse:
    lea rcx,g_pattern
    mov edx,1
    call gx_parse

    test eax,eax
    jz invalid

    lea rcx,g_pattern+12
    mov edx,1
    call gx_parse

    test eax,eax
    jz invalid

    ; Detect optional second premise.

    mov rax,g_cursor

rp_skip:
    cmp byte ptr [rax],' '
    jne rp_test
    inc rax
    jmp rp_skip

rp_test:
    cmp byte ptr [rax],0
    je rule_validate

    lea rcx,g_pattern+24
    mov edx,1
    call gx_parse

    test eax,eax
    jz invalid

    call gx_token
    test rax,rax
    jnz invalid

rule_validate:
    lea rcx,g_pattern
    call gx_ruleok

    test eax,eax
    jz invalid

    mov g_limit,MAXRULE

    lea rcx,g_db+OFFRULE
    lea rdx,g_db+H_NRULE
    lea r8,g_pattern
    mov r9d,RULESZ

    call gx_edit

edit_result:
    cmp eax,-1
    je table_full

    test eax,eax
    jz unchanged

    call gx_publish

    test eax,eax
    jz rollback

    lea rcx,s_ok
    call gx_say
    jmp main_loop

; ============================================================
; OPEN-ENDED RELATIONAL QUERY
; ============================================================

cmd_ask:
    mov g_why,0
    jmp query_parse

cmd_why:
    mov g_why,1

query_parse:
    lea rcx,g_pattern
    mov edx,1
    call gx_parse

    test eax,eax
    jz invalid

    call gx_token
    test rax,rax
    jnz invalid

query_evaluate:
    call gx_infer

    mov g_i,0
    mov g_found,0

query_loop:
    mov eax,g_i
    cmp eax,g_nclose
    jae query_finish

    lea rcx,g_bind1
    mov edx,32
    call gx_zero

    mov eax,g_i
    imul eax,DERIVSZ

    lea rdx,g_close
    add rdx,rax

    lea rcx,g_pattern
    lea r8,g_bind1
    call gx_match

    test eax,eax
    jz query_next

    inc g_found

    cmp g_why,0
    jne query_proof

    mov eax,g_i
    imul eax,DERIVSZ

    lea rcx,g_close
    add rcx,rax
    call gx_showatom

    jmp query_next

query_proof:
    mov g_proofleft,MAXPROOF

    mov ecx,g_i
    inc ecx
    xor edx,edx
    call gx_proof

    ; Return one grounded proof.

    jmp query_finish

query_next:
    inc g_i
    jmp query_loop

query_finish:
    cmp g_found,0
    jne query_limit

    cmp g_cut,0
    jne query_limit

    lea rcx,s_unknown
    call gx_say

query_limit:
    cmp g_cut,0
    je query_restore

    lea rcx,s_cut
    call gx_say

query_restore:
    ; Discard transient query-only symbols.

    call gx_restore
    jmp main_loop

; ============================================================
; SELF-CHECK AND CAPABILITY REPORTING
; ============================================================

cmd_check:
    lea rcx,crc_vector
    mov edx,9
    call gx_crc

    mov rdx,CRC_KAT
    cmp rax,rdx
    jne check_failed

    call gx_validate
    test eax,eax
    jz check_failed

    lea rcx,s_checkok
    call gx_say
    jmp main_loop

check_failed:
    lea rcx,s_checkbad
    call gx_say
    jmp fatal_exit

cmd_stats:
    call gx_infer

    lea rcx,s_symbols
    call gx_say
    mov ecx,dword ptr [g_db+H_NSYM]
    call gx_number
    lea rcx,s_nl
    call gx_say

    lea rcx,s_facts
    call gx_say
    mov ecx,dword ptr [g_db+H_NFACT]
    call gx_number
    lea rcx,s_nl
    call gx_say

    lea rcx,s_rules
    call gx_say
    mov ecx,dword ptr [g_db+H_NRULE]
    call gx_number
    lea rcx,s_nl
    call gx_say

    lea rcx,s_closure
    call gx_say
    mov ecx,g_nclose
    call gx_number
    lea rcx,s_nl
    call gx_say

    cmp g_cut,0
    je main_loop

    lea rcx,s_cut
    call gx_say
    jmp main_loop

cmd_help:
    lea rcx,s_help
    call gx_say

    lea rcx,ex_s_help
    call gx_say

    jmp main_loop

cmd_hello:
    lea rcx,s_hello
    call gx_say
    jmp main_loop

; ============================================================
; FRONTIER CAPABILITY HANDLERS
; ============================================================

ex_cmd_frontier:
    lea rcx,ex_s_frontier
    call gx_say

    lea rcx,ex_s_help
    call gx_say

    jmp main_loop

; ============================================================
; STRUCTURED NATURAL-LANGUAGE TEACHING
;
; teach Alice likes Music
;
; Becomes:
; likes Alice Music
; ============================================================

ex_cmd_teach:
    lea rcx,g_pattern
    xor edx,edx
    call gx_parse

    test eax,eax
    jz invalid

    call gx_token
    test rax,rax
    jnz invalid

    mov eax,dword ptr [g_pattern]
    mov edx,dword ptr [g_pattern+4]

    mov dword ptr [g_pattern],edx
    mov dword ptr [g_pattern+4],eax

    mov g_delete,0
    mov g_limit,MAXBASE

    lea rcx,g_db+OFFFACT
    lea rdx,g_db+H_NFACT
    lea r8,g_pattern
    mov r9d,ATOMSZ

    call gx_edit
    jmp edit_result

; ============================================================
; STRUCTURED INTERROGATIVES
;
; who likes Music
; -> ask likes ?a Music
; ============================================================

ex_cmd_who:
    call ex_readconst

    test eax,eax
    jz invalid

    mov dword ptr [g_pattern],eax
    mov dword ptr [g_pattern+4],-1

    call ex_readconst

    test eax,eax
    jz invalid

    mov dword ptr [g_pattern+8],eax

    call gx_token
    test rax,rax
    jnz invalid

    mov g_why,0

    jmp query_evaluate

; ============================================================
; what Alice likes
; -> ask likes Alice ?a
; ============================================================

ex_cmd_what:
    call ex_readconst

    test eax,eax
    jz invalid

    mov dword ptr [g_pattern+4],eax

    call ex_readconst

    test eax,eax
    jz invalid

    mov dword ptr [g_pattern],eax
    mov dword ptr [g_pattern+8],-1

    call gx_token
    test rax,rax
    jnz invalid

    mov g_why,0

    jmp query_evaluate

; ============================================================
; ATOMIC KNOWLEDGE REVISION
;
; revise color Object Red Blue
;
; Retract color(Object,Red).
; Insert color(Object,Blue).
; Commit both changes together.
; ============================================================

ex_cmd_revise:
    lea rcx,g_pattern
    xor edx,edx
    call gx_parse

    test eax,eax
    jz invalid

    call ex_readconst

    test eax,eax
    jz invalid

    mov ex_newobj,eax

    call gx_token
    test rax,rax
    jnz invalid

    mov eax,ex_newobj
    cmp eax,dword ptr [g_pattern+8]
    je unchanged

    ; Retract previous assertion.

    mov g_delete,1
    mov g_limit,MAXBASE

    lea rcx,g_db+OFFFACT
    lea rdx,g_db+H_NFACT
    lea r8,g_pattern
    mov r9d,ATOMSZ

    call gx_edit

    cmp eax,1
    jne unchanged

    ; Add replacement assertion.

    mov eax,ex_newobj
    mov dword ptr [g_pattern+8],eax

    mov g_delete,0

    lea rcx,g_db+OFFFACT
    lea rdx,g_db+H_NFACT
    lea r8,g_pattern
    mov r9d,ATOMSZ

    call gx_edit

    cmp eax,-1
    je table_full

    ; Even if the replacement existed, retraction changed DB.

    mov eax,1
    jmp edit_result

; ============================================================
; AUTOMATIC HYPOTHESIS DISCOVERY
; ============================================================

ex_cmd_discover:
    mov ex_adopt,0
    jmp ex_discover_parse

ex_cmd_induce:
    mov ex_adopt,1

ex_discover_parse:
    call gx_token

    test rax,rax
    jz invalid

    mov rcx,rax
    call ex_lookup

    test eax,eax
    jz invalid

    mov ex_target,eax
    mov ex_negtarget,0

    ; Optional negative observation predicate.

    call gx_token

    test rax,rax
    jz ex_discover_run

    mov rcx,rax
    call ex_lookup

    test eax,eax
    jz invalid

    cmp eax,ex_target
    je invalid

    mov ex_negtarget,eax

    call gx_token
    test rax,rax
    jnz invalid

ex_discover_run:
    call ex_discover

    test eax,eax
    jz ex_discover_none

    call ex_showhyp

    cmp ex_truncated,0
    je ex_discover_decision

    lea rcx,ex_s_partial
    call gx_say

ex_discover_decision:
    cmp ex_adopt,0
    je ex_frontier_return

    cmp ex_truncated,0
    jne ex_discover_noadopt

    ; Construct a range-restricted learned rule:
    ;
    ; target ?a ?c
    ; Q      ?a ?b
    ; R      ?b ?c

    mov eax,ex_target
    mov dword ptr [g_pattern],eax
    mov dword ptr [g_pattern+4],-1
    mov dword ptr [g_pattern+8],-3

    mov eax,ex_bestq
    mov dword ptr [g_pattern+12],eax
    mov dword ptr [g_pattern+16],-1
    mov dword ptr [g_pattern+20],-2

    mov eax,ex_bestr
    mov dword ptr [g_pattern+24],eax
    mov dword ptr [g_pattern+28],-2
    mov dword ptr [g_pattern+32],-3

    lea rcx,g_pattern
    call gx_ruleok

    test eax,eax
    jz invalid

    mov g_delete,0
    mov g_limit,MAXRULE

    lea rcx,g_db+OFFRULE
    lea rdx,g_db+H_NRULE
    lea r8,g_pattern
    mov r9d,RULESZ

    call gx_edit

    jmp edit_result

ex_discover_noadopt:
    lea rcx,ex_s_notadopt
    call gx_say

    jmp ex_frontier_return

ex_discover_none:
    lea rcx,ex_s_nohyp
    call gx_say

    cmp ex_truncated,0
    je ex_frontier_return

    lea rcx,ex_s_partial
    call gx_say

    jmp ex_frontier_return

; ============================================================
; GENUINE SYMBOLIC PLAN GENERATION
; ============================================================

ex_cmd_plan:
    call gx_token

    test rax,rax
    jz invalid

    mov rcx,rax
    call ex_lookup

    test eax,eax
    jz invalid

    mov ex_worldid,eax

    call gx_token

    test rax,rax
    jz invalid

    mov rcx,rax
    call ex_lookup

    test eax,eax
    jz invalid

    mov ex_goalid,eax

    call gx_token
    test rax,rax
    jnz invalid

    call ex_buildplan

    test eax,eax
    jz ex_plan_invalid

    call ex_search

    cmp eax,-1
    je ex_plan_limit

    test eax,eax
    jz ex_plan_unreachable

    ; Independently replay all selected symbolic actions.

    call ex_replay

    test eax,eax
    jz ex_plan_replayfail

    call ex_printplan

    cmp ex_searchcut,0
    je ex_frontier_return

    lea rcx,ex_s_partial
    call gx_say

    jmp ex_frontier_return

ex_plan_invalid:
    lea rcx,ex_s_planbad
    call gx_say
    jmp ex_frontier_return

ex_plan_limit:
    lea rcx,ex_s_plancut
    call gx_say
    jmp ex_frontier_return

ex_plan_unreachable:
    lea rcx,ex_s_noplan
    call gx_say
    jmp ex_frontier_return

ex_plan_replayfail:
    lea rcx,ex_s_planfail
    call gx_say
    jmp ex_frontier_return

; ============================================================
; VISUAL OBSERVATION AND KNOWLEDGE INTEGRATION
; ============================================================

ex_cmd_see:
    call ex_readconst

    test eax,eax
    jz invalid

    mov ex_scene,eax

    call gx_token

    test rax,rax
    jz invalid

    mov rcx,rax
    call ex_vision

    test eax,eax
    jz invalid

    call gx_token
    test rax,rax
    jnz invalid

    call ex_storevision

    test eax,eax
    jz table_full

    call gx_publish

    test eax,eax
    jz rollback

    lea rcx,ex_s_seen
    call gx_say

    jmp main_loop

; ============================================================
; READ-ONLY FRONTIER TRANSACTION COMPLETION
; ============================================================

ex_frontier_return:
    call gx_restore
    jmp main_loop

; ============================================================
; TRANSACTION ROLLBACK
; ============================================================

invalid:
    call gx_restore

input_error:
    lea rcx,s_bad
    call gx_say
    jmp main_loop

table_full:
    call gx_restore
    lea rcx,s_full
    call gx_say
    jmp main_loop

unchanged:
    call gx_restore
    lea rcx,s_same
    call gx_say
    jmp main_loop

rollback:
    call gx_restore
    lea rcx,s_rollback
    call gx_say
    jmp main_loop

; ============================================================
; TERMINATION
; ============================================================

fatal_locked:
    lea rcx,s_locked
    call gx_say

    mov ecx,2
    call ExitProcess

fatal_load:
    lea rcx,s_loadbad
    call gx_say

fatal_exit:
    mov rcx,g_lock
    call CloseHandle

    mov ecx,1
    call ExitProcess

normal_exit:
    lea rcx,s_bye
    call gx_say

    mov rcx,g_lock
    call CloseHandle

    xor ecx,ecx
    call ExitProcess

start ENDP

END
