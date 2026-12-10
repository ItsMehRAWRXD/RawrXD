EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC
__IMPL_RgieMorph_MatchAtEnd EQU 1
__IMPL_RgieMorph_MatchAtStart EQU 1
__IMPL_RgieMorph_StrLen EQU 1
__IMPL_RgieMorph_Analyze EQU 1
;==============================================================================
; rgie_morphology.asm ??? Word Structure Analysis (RGIE Module 004)
; Detects simple affixes and classifies broad morphological class.
; Pure MASM x64. Manual byte comparison (no string instructions).
;==============================================================================

INCLUDE rgie.inc

.CODE

;---------------------------------------------------------------------------
; Suffix table: sequence of {bytes...,0} terminated by an extra 0.
;---------------------------------------------------------------------------
RgieMorph_Suffixes LABEL BYTE
    db "ing",0
    db "ed",0
    db "s",0
    db "es",0
    db "ly",0
    db "ion",0
    db "ment",0
    db "ness",0
    db 0                       ; end marker

RgieMorph_Prefixes LABEL BYTE
    db "re",0
    db "un",0
    db "pre",0
    db "dis",0
    db "mis",0
    db 0

;---------------------------------------------------------------------------
; RgieMorph_MatchAtEnd
;   rcx = word ptr, rdx = word len, r8 = suffix ptr, r9 = suffix len
; Returns: rax = 1 if word ends with suffix, else 0
;---------------------------------------------------------------------------
RgieMorph_MatchAtEnd PROC
    push rsi
    push rdi
    cmp rdx, r9
    jb @@RgieMorph_MatchAtEnd_no
    mov rsi, rcx
    add rsi, rdx
    sub rsi, r9               ; rsi = word + (len - suffixlen)
    mov rdi, r8               ; rdi = suffix ptr
    xor rax, rax
@@compare:
    movzx r10d, byte [rdi]
    cmp r10b, 0
    je @@RgieMorph_MatchAtEnd_yes                   ; reached end of suffix -> match
    cmp rax, r9
    jge @@RgieMorph_MatchAtEnd_no
    movzx r11d, byte [rsi + rax]
    cmp r11b, r10b
    jne @@RgieMorph_MatchAtEnd_no
    inc rax
    inc rdi
    jmp @@RgieMorph_MatchAtEnd_compare
@@yes:
    mov rax, 1
    jmp @@RgieMorph_MatchAtEnd_done
@@no:
    xor rax, rax
@@done:
    pop rdi
    pop rsi
    ret
RgieMorph_MatchAtEnd ENDP

;---------------------------------------------------------------------------
; RgieMorph_MatchAtStart
;   rcx = word ptr, rdx = word len, r8 = prefix ptr, r9 = prefix len
; Returns: rax = 1 if word starts with prefix, else 0
;---------------------------------------------------------------------------
RgieMorph_MatchAtStart PROC
    push rsi
    push rdi
    cmp rdx, r9
    jb @@RgieMorph_MatchAtStart_no
    mov rsi, rcx              ; rsi = word base
    mov rdi, r8               ; rdi = prefix ptr
    xor rax, rax
@@compare:
    movzx r10d, byte [rdi]
    cmp r10b, 0
    je @@RgieMorph_MatchAtStart_yes                   ; reached end of prefix -> match
    cmp rax, r9
    jge @@RgieMorph_MatchAtStart_no
    movzx r11d, byte [rsi + rax]
    cmp r11b, r10b
    jne @@RgieMorph_MatchAtStart_no
    inc rax
    inc rdi
    jmp @@RgieMorph_MatchAtStart_compare
@@yes:
    mov rax, 1
    jmp @@RgieMorph_MatchAtStart_done
@@no:
    xor rax, rax
@@done:
    pop rdi
    pop rsi
    ret
RgieMorph_MatchAtStart ENDP

;---------------------------------------------------------------------------
; RgieMorph_StrLen (internal helper)
;   rcx = null-terminated string ptr
; Returns: rax = length
;---------------------------------------------------------------------------
RgieMorph_StrLen PROC
    push rsi
    mov rsi, rcx
    xor rax, rax
@@loop:
    cmp byte [rsi + rax], 0
    je @@RgieMorph_StrLen_done
    inc rax
    jmp @@RgieMorph_StrLen_loop
@@done:
    pop rsi
    ret
RgieMorph_StrLen ENDP

;---------------------------------------------------------------------------
; RgieMorph_Analyze
;   rcx = ctx
;   rdx = word_ptr
;   r8  = word_len
; Returns: rax = class code (0=other,1=noun-like,2=verb-like)
;---------------------------------------------------------------------------
PUBLIC RgieMorph_Analyze
RgieMorph_Analyze PROC
    push rbx
    push rsi
    push rdi
    mov rsi, rdx              ; rsi = word base
    mov rdx, r8               ; rdx = word len
    test rdx, rdx
    jz @@RgieMorph_Analyze_other
    cmp rdx, 2
    jb @@RgieMorph_Analyze_other

    ; Try suffixes
    lea rdi, [RgieMorph_Suffixes]
@@suffix_loop:
    movzx eax, byte [rdi]
    test al, al
    jz @@RgieMorph_Analyze_try_prefix            ; end marker
    call RgieMorph_StrLen     ; rax = suffix len, rcx=rdi preserved
    mov r9, rax               ; r9 = suffix len
    mov r8, rdi               ; r8 = suffix ptr
    call RgieMorph_MatchAtEnd ; rcx=word,rdx=len,r8=suffix,r9=slen -> rax=match
    test rax, rax
    jnz @@RgieMorph_Analyze_suffix_match
    ; advance rdi past null
    mov rax, rdi
    call RgieMorph_StrLen     ; rax = len of this entry
    add rdi, rax
    inc rdi                   ; skip null
    jmp @@RgieMorph_Analyze_suffix_loop

@@suffix_match:
    ; Determine class by matched suffix text. Re-read first char of suffix.
    movzx eax, byte [rdi]
    cmp al, 'i'               ; "ing"
    je @@RgieMorph_Analyze_verbish
    cmp al, 'e'               ; "ed"
    je @@RgieMorph_Analyze_verbish
    cmp al, 'l'               ; "ly"
    je @@RgieMorph_Analyze_nounish
    cmp al, 'i'               ; "ion"
    je @@RgieMorph_Analyze_nounish
    cmp al, 'm'               ; "ment"
    je @@RgieMorph_Analyze_nounish
    cmp al, 'n'               ; "ness"
    je @@RgieMorph_Analyze_nounish
    cmp al, 's'               ; "s" or "es"
    je @@RgieMorph_Analyze_nounish
    jmp @@RgieMorph_Analyze_verbish

@@try_prefix:
    lea rdi, [RgieMorph_Prefixes]
@@prefix_loop:
    movzx eax, byte [rdi]
    test al, al
    jz @@RgieMorph_Analyze_classify_remainder
    call RgieMorph_StrLen
    mov r9, rax
    mov r8, rdi               ; r8 = prefix ptr
    call RgieMorph_MatchAtStart
    test rax, rax
    jnz @@RgieMorph_Analyze_prefix_match
    mov rax, rdi
    call RgieMorph_StrLen
    add rdi, rax
    inc rdi
    jmp @@RgieMorph_Analyze_prefix_loop

@@prefix_match:
    mov rax, 0                ; prefixed -> other
    jmp @@RgieMorph_Analyze_done

@@classify_remainder:
    movzx eax, byte [rsi + rdx - 1]
    cmp al, 'e'
    je @@RgieMorph_Analyze_nounish
    cmp al, 's'
    je @@RgieMorph_Analyze_nounish
    cmp al, 'd'
    je @@RgieMorph_Analyze_verbish
    cmp al, 'g'
    je @@RgieMorph_Analyze_verbish
    jmp @@RgieMorph_Analyze_other

@@nounish:
    mov rax, 1
    jmp @@RgieMorph_Analyze_done
@@verbish:
    mov rax, 2
    jmp @@RgieMorph_Analyze_done
@@other:
    xor rax, rax
@@done:
    pop rdi
    pop rsi
    pop rbx
    ret
RgieMorph_Analyze ENDP
END
