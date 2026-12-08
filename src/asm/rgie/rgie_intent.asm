option casemap:none
.code
INTENT_QUERY        equ 1
INTENT_PATCH        equ 2
INTENT_VERIFY       equ 3
INTENT_GENERATE     equ 4
.const
; Verb table (taken from the original code comments): len, lowercase chars, intent id; terminated by len 0.
; A word matches when it BEGINS with the verb (fix, fixes, fixing / test, testing ...).
RgieIntentVerbs label byte
db 3,"fix",INTENT_PATCH
db 6,"format",INTENT_PATCH
db 5,"patch",INTENT_PATCH
db 5,"prove",INTENT_PATCH
db 6,"verify",INTENT_VERIFY
db 8,"validate",INTENT_VERIFY
db 4,"test",INTENT_VERIFY
db 8,"generate",INTENT_GENERATE
db 5,"write",INTENT_GENERATE
db 0
.code
; C ABI: int32_t rgie_classify_intent(const char* text, size_t len)
; RCX = text ptr, RDX = len.  Classifies prompt intent by scanning leading/embedded action verbs: the text is
; split into ASCII-letter words; the FIRST word (left to right) that begins with a verb from the table decides.
; No verb, empty text or null pointer -> INTENT_QUERY. (The old body looked only at the first character, so
; "what is this" matched "w"=write and "can you verify this" never matched.) Volatile registers only.
public rgie_classify_intent
rgie_classify_intent proc
    test rcx, rcx
    jz @@default_query
    test rdx, rdx
    jz @@default_query
    mov r8, rcx                 ; r8 = scan pointer
    lea r9, [rcx+rdx]           ; r9 = end
@@skip:
    cmp r8, r9
    jae @@default_query
    movzx eax, byte ptr [r8]
    or al, 20h
    sub al, "a"
    cmp al, 25
    jbe @@word
    inc r8
    jmp @@skip
@@word:
    mov r10, r8                 ; r10 = word end
@@wend:
    cmp r10, r9
    jae @@wdone
    movzx eax, byte ptr [r10]
    or al, 20h
    sub al, "a"
    cmp al, 25
    ja @@wdone
    inc r10
    jmp @@wend
@@wdone:
    lea r11, RgieIntentVerbs
@@entry:
    movzx eax, byte ptr [r11]   ; verb length, 0 = end of table
    test eax, eax
    jz @@advance
    mov rdx, r10
    sub rdx, r8                 ; word length
    cmp rdx, rax
    jb @@next_entry
    xor ecx, ecx
@@cmp:
    cmp ecx, eax
    jae @@hit
    movzx edx, byte ptr [r8+rcx]
    or dl, 20h
    cmp dl, byte ptr [r11+rcx+1]
    jne @@next_entry
    inc ecx
    jmp @@cmp
@@hit:
    movzx eax, byte ptr [r11+rax+1]
    ret
@@next_entry:
    movzx eax, byte ptr [r11]
    lea r11, [r11+rax+2]
    jmp @@entry
@@advance:
    mov r8, r10
    jmp @@skip
@@default_query:
    mov eax, INTENT_QUERY
    ret
rgie_classify_intent endp
end
