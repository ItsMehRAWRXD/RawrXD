option casemap:none

; ============================================================
; GENESIS COMPOSITIONAL ABSTRACTION
; Windows x64 MASM / Zero CRT / No imports
;
; Learn, validate, reuse and compose symbolic transformations
; operating on 8x8 symbolic grids with 256 possible symbols.
;
; Skill descriptor:
;   DWORD magic
;   DWORD version
;   WORD source_mapping[64]    ; cell refs or literal symbols
;   WORD symbol_mapping[256]   ; learned symbol substitution
; ============================================================

PUBLIC ga_fit
PUBLIC ga_apply
PUBLIC ga_compose
PUBLIC ga_validate
PUBLIC ga_selftest
PUBLIC ga_skill_bytes
PUBLIC ga_example_bytes

GA_MAGIC        EQU 31415347h
GA_VERSION      EQU 1

GA_CELLS        EQU 64
GA_COLORS       EQU 256
GA_MAXEX        EQU 8

GA_SRC          EQU 8
GA_MAP          EQU GA_SRC+GA_CELLS*2
GA_SKILL_BYTES  EQU GA_MAP+GA_COLORS*2

GA_TRAIN        EQU 8
GA_TEST         EQU GA_TRAIN+GA_MAXEX*128
GA_EX_BYTES     EQU GA_TEST+GA_MAXEX*128

.data?

ALIGN 16

ga_testset      db GA_EX_BYTES dup(?)

ga_testskill    db GA_SKILL_BYTES dup(?)
ga_testcompose  db GA_SKILL_BYTES dup(?)

ga_testinput    db 64 dup(?)
ga_testref1     db 64 dup(?)
ga_testref2     db 64 dup(?)
ga_testoutput   db 64 dup(?)

ga_testseed     dd ?
ga_ckpt         dd ?

.code

; ============================================================
; ABI SIZE QUERIES
; ============================================================

ga_skill_bytes PROC
    mov eax,GA_SKILL_BYTES
    ret
ga_skill_bytes ENDP

ga_example_bytes PROC
    mov eax,GA_EX_BYTES
    ret
ga_example_bytes ENDP

; ============================================================
; EXACT GRID COMPARISON (QWORD compares)
; ============================================================

ga_equal PROC
    xor eax,eax

ge_loop:
    mov r8,[rcx+rax]
    cmp r8,[rdx+rax]
    jne ge_no
    add eax,8
    cmp eax,64
    jb ge_loop
    mov eax,1
    ret

ge_no:
    xor eax,eax
    ret
ga_equal ENDP

; ============================================================
; VALIDATE SKILL DESCRIPTOR
; ============================================================

ga_validate PROC
    test rcx,rcx
    jz gv_bad

    cmp dword ptr [rcx],GA_MAGIC
    jne gv_bad

    cmp dword ptr [rcx+4],GA_VERSION
    jne gv_bad

    xor edx,edx

gv_sources:
    movzx eax,word ptr [rcx+rdx*2+GA_SRC]
    cmp eax,64
    jb gv_nextsource
    cmp eax,100h
    jb gv_bad
    cmp eax,1FFh
    ja gv_bad
gv_nextsource:
    inc edx
    cmp edx,GA_CELLS
    jb gv_sources

    xor edx,edx

gv_symbols:
    cmp word ptr [rcx+rdx*2+GA_MAP],100h
    ja gv_bad
    inc edx
    cmp edx,GA_COLORS
    jb gv_symbols

    mov eax,1
    ret

gv_bad:
    xor eax,eax
    ret
ga_validate ENDP

; ============================================================
; BUILD SPATIAL TRANSFORMATION CANDIDATE
;
; Orientation bits: bit0=reflectX bit1=reflectY bit2=swapXY
; Translation: dx, dy in [-7, 7]
; Out-of-bounds -> literal zero
; ============================================================

ga_build PROC
    mov dword ptr [rcx],GA_MAGIC
    mov dword ptr [rcx+4],GA_VERSION

    xor r10d,r10d

gb_cell:
    mov r11d,r10d
    and r11d,7
    mov eax,r10d
    shr eax,3

    sub r11d,r8d
    sub eax,r9d

    cmp r11d,7
    ja gb_background
    cmp eax,7
    ja gb_background

    test edx,1
    jz gb_y
    xor r11d,7

gb_y:
    test edx,2
    jz gb_swap
    xor eax,7

gb_swap:
    test edx,4
    jz gb_index
    xchg eax,r11d

gb_index:
    lea eax,[r11+rax*8]
    jmp gb_store

gb_background:
    mov eax,100h

gb_store:
    mov word ptr [rcx+r10*2+GA_SRC],ax
    inc r10d
    cmp r10d,GA_CELLS
    jb gb_cell

    xor r10d,r10d

gb_reset:
    mov word ptr [rcx+r10*2+GA_MAP],100h
    inc r10d
    cmp r10d,GA_COLORS
    jb gb_reset

    ret
ga_build ENDP

; ============================================================
; LEARN SYMBOL TRANSFORMATION FROM ONE PAIR
; ============================================================

ga_fitpair PROC
    xor r9d,r9d

gfp_cell:
    movzx r10d,word ptr [rcx+r9*2+GA_SRC]
    movzx r11d,byte ptr [r8+r9]

    cmp r10d,GA_CELLS
    jb gfp_source

    and r10d,0FFh
    cmp r10d,r11d
    jne gfp_bad
    jmp gfp_next

gfp_source:
    movzx eax,byte ptr [rdx+r10]
    cmp word ptr [rcx+rax*2+GA_MAP],100h
    jne gfp_existing

    mov word ptr [rcx+rax*2+GA_MAP],r11w
    jmp gfp_next

gfp_existing:
    cmp word ptr [rcx+rax*2+GA_MAP],r11w
    jne gfp_bad

gfp_next:
    inc r9d
    cmp r9d,GA_CELLS
    jb gfp_cell

    mov eax,1
    ret

gfp_bad:
    xor eax,eax
    ret
ga_fitpair ENDP

; ============================================================
; APPLY LEARNED TRANSFORMATION
; ============================================================

ga_apply PROC
    push rbx
    push rsi
    push rdi
    sub rsp,60h

    test rdx,rdx
    jz gap_bad
    test r8,r8
    jz gap_bad

    mov rbx,rcx
    mov rsi,rdx
    mov rdi,r8

    call ga_validate
    test eax,eax
    jz gap_bad

    xor r8d,r8d

gap_cell:
    movzx r9d,word ptr [rbx+r8*2+GA_SRC]
    cmp r9d,GA_CELLS
    jb gap_source

    mov eax,r9d
    and eax,0FFh
    jmp gap_store

gap_source:
    movzx r10d,byte ptr [rsi+r9]
    movzx eax,word ptr [rbx+r10*2+GA_MAP]
    cmp eax,100h
    je gap_bad

gap_store:
    mov [rsp+r8+20h],al
    inc r8d
    cmp r8d,GA_CELLS
    jb gap_cell

    lea rsi,[rsp+20h]
    mov ecx,8
    cld
    rep movsq

    mov eax,1
    jmp gap_done

gap_bad:
    xor eax,eax

gap_done:
    add rsp,60h
    pop rdi
    pop rsi
    pop rbx
    ret
ga_apply ENDP

; ============================================================
; CHECK ALL PAIRS IN A COLLECTION
; ============================================================

ga_checkpairs PROC
    push rbx
    push rsi
    push rdi
    sub rsp,60h

    mov rbx,rcx
    mov rsi,rdx
    mov edi,r8d

gcp_loop:
    test edi,edi
    jz gcp_good

    mov rcx,rbx
    mov rdx,rsi
    lea r8,[rsp+20h]

    call ga_apply
    test eax,eax
    jz gcp_bad

    lea rcx,[rsp+20h]
    lea rdx,[rsi+64]
    call ga_equal
    test eax,eax
    jz gcp_bad

    add rsi,128
    dec edi
    jmp gcp_loop

gcp_good:
    mov eax,1
    jmp gcp_done

gcp_bad:
    xor eax,eax

gcp_done:
    add rsp,60h
    pop rdi
    pop rsi
    pop rbx
    ret
ga_checkpairs ENDP

; ============================================================
; LEARN ABSTRACT TRANSFORMATION
;
; Search: increasing Manhattan cost, 8 orientations,
; translations -7..7 in both dimensions.
; ============================================================

ga_fit PROC
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15
    sub rsp,300h

    test rcx,rcx
    jz gaf_bad
    test r8,r8
    jz gaf_bad
    cmp edx,GA_EX_BYTES
    jne gaf_bad
    cmp r9d,GA_SKILL_BYTES
    jne gaf_bad

    mov rbx,rcx
    mov r14,r8

    mov r12d,[rbx]
    mov r13d,[rbx+4]
    cmp r12d,2
    jb gaf_bad
    cmp r12d,GA_MAXEX
    ja gaf_bad
    cmp r13d,1
    jb gaf_bad
    cmp r13d,GA_MAXEX
    ja gaf_bad

    ; Reject exact train/test duplication
    lea rsi,[rbx+GA_TRAIN]

gaf_overlap_outer:
    mov eax,r12d
    shl eax,7
    lea rax,[rbx+rax+GA_TRAIN]
    cmp rsi,rax
    jae gaf_search

    lea rdi,[rbx+GA_TEST]

gaf_overlap_inner:
    mov eax,r13d
    shl eax,7
    lea rax,[rbx+rax+GA_TEST]
    cmp rdi,rax
    jae gaf_overlap_next

    mov rcx,rsi
    mov rdx,rdi
    call ga_equal
    test eax,eax
    jnz gaf_bad

    add rdi,128
    jmp gaf_overlap_inner

gaf_overlap_next:
    add rsi,128
    jmp gaf_overlap_outer

gaf_search:
    lea r15,[rsp+30h]
    mov dword ptr [rsp+20h],0        ; cost

gaf_cost:
    cmp dword ptr [rsp+20h],14
    ja gaf_none

    mov dword ptr [rsp+24h],0        ; orientation

gaf_orientation:
    cmp dword ptr [rsp+24h],8
    jae gaf_nextcost

    mov dword ptr [rsp+28h],-7       ; dx

gaf_dx:
    cmp dword ptr [rsp+28h],7
    jg gaf_nextorientation

    mov dword ptr [rsp+2Ch],-7       ; dy

gaf_dy:
    cmp dword ptr [rsp+2Ch],7
    jg gaf_nextdx

    ; cost check = |dx| + |dy|
    mov eax,[rsp+28h]
    cdq
    xor eax,edx
    sub eax,edx

    mov ecx,[rsp+2Ch]
    mov edx,ecx
    sar edx,31
    xor ecx,edx
    sub ecx,edx

    add eax,ecx
    cmp eax,[rsp+20h]
    jne gaf_nextdy

    mov rcx,r15
    mov edx,[rsp+24h]
    mov r8d,[rsp+28h]
    mov r9d,[rsp+2Ch]
    call ga_build

    lea rsi,[rbx+GA_TRAIN]
    mov eax,r12d
    shl eax,7
    lea rdi,[rsi+rax]

gaf_train:
    cmp rsi,rdi
    jae gaf_candidate

    mov rcx,r15
    mov rdx,rsi
    lea r8,[rsi+64]
    call ga_fitpair
    test eax,eax
    jz gaf_nextdy

    add rsi,128
    jmp gaf_train

gaf_candidate:
    mov rcx,r15
    lea rdx,[rbx+GA_TRAIN]
    mov r8d,r12d
    call ga_checkpairs
    test eax,eax
    jz gaf_bad

    mov rcx,r15
    lea rdx,[rbx+GA_TEST]
    mov r8d,r13d
    call ga_checkpairs
    test eax,eax
    jz gaf_rejected

    mov rsi,r15
    mov rdi,r14
    mov ecx,GA_SKILL_BYTES/8
    cld
    rep movsq

    mov eax,1
    jmp gaf_done

gaf_nextdy:
    inc dword ptr [rsp+2Ch]
    jmp gaf_dy

gaf_nextdx:
    inc dword ptr [rsp+28h]
    jmp gaf_dx

gaf_nextorientation:
    inc dword ptr [rsp+24h]
    jmp gaf_orientation

gaf_nextcost:
    inc dword ptr [rsp+20h]
    jmp gaf_cost

gaf_rejected:
    mov eax,2
    jmp gaf_done

gaf_none:
    xor eax,eax
    jmp gaf_done

gaf_bad:
    mov eax,-1

gaf_done:
    add rsp,300h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
ga_fit ENDP

; ============================================================
; COMPOSE TWO SKILLS: B(A(input))
; ============================================================

ga_compose PROC
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    sub rsp,2B0h

    test r8,r8
    jz gco_bad

    mov rbx,rcx
    mov rsi,rdx
    mov rdi,r8

    call ga_validate
    test eax,eax
    jz gco_bad

    mov rcx,rsi
    call ga_validate
    test eax,eax
    jz gco_bad

    lea r12,[rsp+20h]
    mov dword ptr [r12],GA_MAGIC
    mov dword ptr [r12+4],GA_VERSION

    xor r13d,r13d

gco_source:
    movzx eax,word ptr [rsi+r13*2+GA_SRC]
    cmp eax,GA_CELLS
    jae gco_storesource

    movzx eax,word ptr [rbx+rax*2+GA_SRC]
    cmp eax,GA_CELLS
    jb gco_storesource

    and eax,0FFh
    movzx eax,word ptr [rsi+rax*2+GA_MAP]
    cmp eax,100h
    je gco_bad
    or eax,100h

gco_storesource:
    mov word ptr [r12+r13*2+GA_SRC],ax
    inc r13d
    cmp r13d,GA_CELLS
    jb gco_source

    xor r13d,r13d

gco_symbol:
    movzx eax,word ptr [rbx+r13*2+GA_MAP]
    cmp eax,100h
    je gco_storesymbol

    movzx eax,word ptr [rsi+rax*2+GA_MAP]

gco_storesymbol:
    mov word ptr [r12+r13*2+GA_MAP],ax
    inc r13d
    cmp r13d,GA_COLORS
    jb gco_symbol

    mov rsi,r12
    mov ecx,GA_SKILL_BYTES/8
    cld
    rep movsq

    mov eax,1
    jmp gco_done

gco_bad:
    xor eax,eax

gco_done:
    add rsp,2B0h
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
ga_compose ENDP

; ============================================================
; DETERMINISTIC TEST GRID GENERATOR
; ============================================================

ga_testgrid PROC
    mov eax,[rdx]
    xor r8d,r8d

gtg_loop:
    mov r9d,eax
    shl r9d,13
    xor eax,r9d

    mov r9d,eax
    shr r9d,17
    xor eax,r9d

    mov r9d,eax
    shl r9d,5
    xor eax,r9d

    mov r9d,eax
    and r9d,3
    inc r9d

    mov [rcx+r8],r9b
    inc r8d
    cmp r8d,64
    jb gtg_loop

    mov [rdx],eax
    ret
ga_testgrid ENDP

; ============================================================
; REFERENCE TRANSFORMATION: quarter-turn + symbol cycle
; ============================================================

ga_reference PROC
    xor r8d,r8d

gar_loop:
    mov eax,r8d
    and eax,7
    xor eax,7
    shl eax,3

    mov r9d,r8d
    shr r9d,3
    add eax,r9d

    movzx eax,byte ptr [rcx+rax]
    and eax,3
    inc eax
    mov [rdx+r8],al

    inc r8d
    cmp r8d,64
    jb gar_loop

    ret
ga_reference ENDP

; ============================================================
; NATIVE SELF-TEST
; ============================================================

ga_selftest PROC
    push rbx
    push rsi
    push rdi
    sub rsp,20h

    mov dword ptr [ga_ckpt], 1
    mov ga_testseed,12345678h

    mov dword ptr [ga_testset],2
    mov dword ptr [ga_testset+4],1

    lea rbx,ga_testset+GA_TRAIN
    mov esi,2

gat_training:
    mov dword ptr [ga_ckpt], 2
    mov rcx,rbx
    lea rdx,ga_testseed
    call ga_testgrid

    mov dword ptr [ga_ckpt], 3
    mov rcx,rbx
    lea rdx,[rbx+64]
    call ga_reference

    add rbx,128
    dec esi
    jnz gat_training

    ; Independent validation example
    mov dword ptr [ga_ckpt], 4
    lea rcx,ga_testset+GA_TEST
    lea rdx,ga_testseed
    call ga_testgrid

    mov dword ptr [ga_ckpt], 5
    lea rcx,ga_testset+GA_TEST
    lea rdx,ga_testset+GA_TEST+64
    call ga_reference

    ; Learn unknown operation
    mov dword ptr [ga_ckpt], 6
    lea rcx,ga_testset
    mov edx,GA_EX_BYTES
    lea r8,ga_testskill
    mov r9d,GA_SKILL_BYTES
    call ga_fit

    cmp eax,1
    jne gat_fail1

    ; Additional input not used for learning
    mov dword ptr [ga_ckpt], 7
    lea rcx,ga_testinput
    lea rdx,ga_testseed
    call ga_testgrid

    mov dword ptr [ga_ckpt], 8
    lea rcx,ga_testinput
    lea rdx,ga_testref1
    call ga_reference

    mov dword ptr [ga_ckpt], 9
    lea rcx,ga_testskill
    lea rdx,ga_testinput
    lea r8,ga_testoutput
    call ga_apply

    test eax,eax
    jz gat_fail2

    lea rcx,ga_testoutput
    lea rdx,ga_testref1
    call ga_equal
    test eax,eax
    jz gat_fail2

    ; Compose learned operation with itself
    mov dword ptr [ga_ckpt], 10
    lea rcx,ga_testskill
    lea rdx,ga_testskill
    lea r8,ga_testcompose
    call ga_compose
    test eax,eax
    jz gat_fail3

    ; Expected composition
    mov dword ptr [ga_ckpt], 11
    lea rcx,ga_testref1
    lea rdx,ga_testref2
    call ga_reference

    mov dword ptr [ga_ckpt], 12
    lea rcx,ga_testcompose
    lea rdx,ga_testinput
    lea r8,ga_testoutput
    call ga_apply
    test eax,eax
    jz gat_fail4

    mov dword ptr [ga_ckpt], 13
    lea rcx,ga_testoutput
    lea rdx,ga_testref2
    call ga_equal
    test eax,eax
    jz gat_fail4

    ; Unknown symbol rejection
    mov byte ptr [ga_testinput],255
    mov ecx,64
    mov al,0A5h
    lea rdi,ga_testoutput
    cld
    rep stosb

    mov dword ptr [ga_ckpt], 14
    lea rcx,ga_testskill
    lea rdx,ga_testinput
    lea r8,ga_testoutput
    call ga_apply
    test eax,eax
    jnz gat_fail5

    lea rbx,ga_testoutput
    mov ecx,64

gat_unchanged:
    cmp byte ptr [rbx],0A5h
    jne gat_fail5
    inc rbx
    dec ecx
    jnz gat_unchanged

    xor eax,eax
    jmp gat_done

gat_fail1:
    mov eax,1
    jmp gat_done

gat_fail2:
    mov eax,2
    jmp gat_done

gat_fail3:
    mov eax,3
    jmp gat_done

gat_fail4:
    mov eax,4
    jmp gat_done

gat_fail5:
    mov eax,5

gat_done:
    add rsp,20h
    pop rdi
    pop rsi
    pop rbx
    ret
ga_selftest ENDP

END
