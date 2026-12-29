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











