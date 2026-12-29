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
; GENESIS NATIVE COGNITION
; Windows x64 / MASM / Kernel32 / Zero CRT
; ============================================================

REC_MAX         EQU 256
REC_BYTES       EQU 256
KEY_BYTES       EQU 96
VAL_BYTES       EQU 160
HDR_BYTES       EQU 32
IMG_CAP         EQU HDR_BYTES + REC_MAX * REC_BYTES
LINE_CAP        EQU 512
WALK_MAX        EQU 16

IMG_MAGIC       EQU 0314D4152584E4547h
IMG_VERSION     EQU 1
CRC_POLY        EQU 042F0E1EBA9EA3693h
CRC_EXPECT      EQU 06C40DF5F0B497347h

GENERIC_READ    EQU 80000000h
GENERIC_WRITE   EQU 40000000h
OPEN_EXISTING   EQU 3
OPEN_ALWAYS     EQU 4
NORMAL_FILE     EQU 80h

FOLD MACRO reg
    LOCAL fold_done
    cmp reg, 'A'
    jb fold_done
    cmp reg, 'Z'
    ja fold_done
    add reg, 32
fold_done:
ENDM

ROUTE MACRO token, target
    LOCAL route_next
    mov rcx, g_cmd
    lea rdx, token
    call prefix
    test rax, rax
    jz route_next
    mov g_arg, rax
    jmp target
route_next:
ENDM

EXACT MACRO token, target
    LOCAL exact_next
    mov rcx, g_cmd
    lea rdx, token
    call eqi
    test eax, eax
    jz exact_next
    jmp target
exact_next:
ENDM

.data

g_path          db "genesis.ramf",0
g_lockpath      db "genesis.lock",0
g_directory     db ".",0
g_temp_prefix   db "gxs",0

s_banner        db "Genesis Native Cognition v1",13,10
                db "Persistent symbolic intelligence.",13,10
                db "Type help for commands.",13,10,0

s_prompt        db "genesis> ",0
s_nl            db 13,10,0
s_arrow         db " -> ",0

s_help          db "remember <subject> is <value>",13,10
                db "remember <subject> -> <value>",13,10
                db "correct <subject> is <value>",13,10
                db "what is <subject>?",13,10
                db "who is <subject>?",13,10
                db "recall <topic>",13,10
                db "forget <subject>",13,10
                db "follow <subject>",13,10
                db "plan <objective>",13,10
                db "why <subject>",13,10
                db "again / what is it?",13,10
                db "check / stats / exit",13,10,0

s_saved         db "Learned and persisted.",13,10,0
s_updated       db "Knowledge revised and persisted.",13,10,0
s_same          db "Already known.",13,10,0
s_forgot        db "Forgotten. Memory compacted.",13,10,0
s_unknown       db "I do not have that knowledge yet.",13,10,0
s_conflict      db "Contradiction detected. Existing knowledge:",13,10,0
s_correct       db "Use correct to explicitly revise it.",13,10,0
s_invalid       db "Invalid or oversized input.",13,10,0
s_full          db "Memory capacity reached.",13,10,0
s_rollback      db "Publication failed. Previous state retained.",13,10,0
s_lockerr       db "Cannot acquire exclusive memory ownership.",13,10,0
s_loaderr       db "Snapshot invalid or inaccessible. Refusing overwrite.",13,10,0
s_inputerr      db "Input failure.",13,10,0
s_cycle         db "Cycle detected. Reasoning stopped.",13,10,0
s_bound         db "Reasoning depth limit reached.",13,10,0
s_end           db "No further stored link.",13,10,0
s_plan          db "Learned sequential plan:",13,10,0
s_reason        db "Grounded knowledge path:",13,10,0
s_source        db "Basis: stored user assertion, not independent proof.",13,10,0
s_checkok       db "PASS: CRC64 vector and live-image validation.",13,10,0
s_checkfail     db "FAIL: integrity validation.",13,10,0
s_stats         db "Active memory records: ",0
s_hello         db "Hello. What would you like me to learn?",13,10,0
s_thanks        db "You are welcome.",13,10,0
s_bye           db "Genesis closed.",13,10,0
s_unhandled     db "I cannot resolve that request. Type help.",13,10,0

c_remember      db "remember ",0
c_learn         db "learn ",0
c_correct       db "correct ",0
c_update        db "update ",0
c_what          db "what is ",0
c_who           db "who is ",0
c_recall        db "recall ",0
c_about         db "tell me about ",0
c_forget        db "forget ",0
c_follow        db "follow ",0
c_plan          db "plan ",0
c_why           db "why ",0

c_again         db "again",0
c_it            db "it",0
c_help          db "help",0
c_check         db "check",0
c_stats         db "stats",0
c_exit          db "exit",0
c_quit          db "quit",0
c_hello         db "hello",0
c_hi            db "hi",0
c_thanks        db "thanks",0

d_is            db " is ",0
d_arrow         db " -> ",0
crc_vector      db "123456789"

.data?

ALIGN 8

g_live          db IMG_CAP dup (?)
g_stage         db IMG_CAP dup (?)
g_verify        db IMG_CAP dup (?)

g_line          db LINE_CAP dup (?)
g_last          db KEY_BYTES dup (?)
g_temp          db 260 dup (?)
g_num           db 32 dup (?)

ALIGN 8

g_seen          dq WALK_MAX dup (?)

g_stdin         dq ?
g_stdout        dq ?
g_lock          dq ?
g_cmd           dq ?
g_arg           dq ?
g_key           dq ?
g_val           dq ?
g_record        dq ?
g_scan          dq ?
g_walkkey       dq ?
g_walkrec       dq ?
g_file_size     dq ?

g_io            dd ?
g_outn          dd ?
g_mode          dd ?
g_changed       dd ?
g_index         dd ?
g_matches       dd ?
g_walkn         dd ?

g_byte          db ?

.code

; ============================================================
; STRING PRIMITIVES
; ============================================================

strlen PROC
    xor eax,eax
sl_loop:
    cmp byte ptr [rcx+rax],0
    je sl_done
    inc rax
    jmp sl_loop
sl_done:
    ret
strlen ENDP

; Case-insensitive ASCII equality.
eqi PROC
eq_loop:
    mov r8b,[rcx]
    mov r9b,[rdx]
    FOLD r8b
    FOLD r9b

    cmp r8b,r9b
    jne eq_no

    test r8b,r8b
    jz eq_yes

    inc rcx
    inc rdx
    jmp eq_loop

eq_yes:
    mov eax,1
    ret

eq_no:
    xor eax,eax
    ret
eqi ENDP

; Return pointer immediately following matched prefix.
prefix PROC
px_loop:
    mov r9b,[rdx]
    test r9b,r9b
    jz px_yes

    mov r8b,[rcx]
    FOLD r8b
    FOLD r9b

    cmp r8b,r9b
    jne px_no

    inc rcx
    inc rdx
    jmp px_loop

px_yes:
    mov rax,rcx
    ret

px_no:
    xor eax,eax
    ret
prefix ENDP

; Case-insensitive substring search.
findsub PROC
    push rbx
    push rsi
    sub rsp,28h

    mov rbx,rcx
    mov rsi,rdx

fs_loop:
    cmp byte ptr [rbx],0
    je fs_none

    mov rcx,rbx
    mov rdx,rsi
    call prefix

    test rax,rax
    jnz fs_found

    inc rbx
    jmp fs_loop

fs_found:
    mov rax,rbx
    jmp fs_done

fs_none:
    xor eax,eax

fs_done:
    add rsp,28h
    pop rsi
    pop rbx
    ret
findsub ENDP

; Trim ASCII spaces in place.
trim PROC
    mov rax,rcx

tr_front:
    cmp byte ptr [rax],' '
    jne tr_scan
    inc rax
    jmp tr_front

tr_scan:
    mov rdx,rax

tr_next:
    cmp byte ptr [rdx],0
    je tr_back
    inc rdx
    jmp tr_next

tr_back:
    cmp rdx,rax
    jbe tr_done

    cmp byte ptr [rdx-1],' '
    jne tr_done

    dec rdx
    mov byte ptr [rdx],0
    jmp tr_back

tr_done:
    ret
trim ENDP

; Copy a previously bounded NUL-terminated string.
copyz PROC
cz_loop:
    mov al,[rdx]
    mov [rcx],al
    inc rcx
    inc rdx
    test al,al
    jnz cz_loop
    ret
copyz ENDP

; Clear one complete record.
clearrec PROC
    xor eax,eax
    mov edx,REC_BYTES / 8
cr_loop:
    mov [rcx],rax
    add rcx,8
    dec edx
    jnz cr_loop
    ret
clearrec ENDP

copyrec PROC
    mov r8d,REC_BYTES / 8
cp_loop:
    mov rax,[rdx]
    mov [rcx],rax
    add rcx,8
    add rdx,8
    dec r8d
    jnz cp_loop
    ret
copyrec ENDP

copyimage PROC
    push rsi
    push rdi

    mov rdi,rcx
    mov rsi,rdx
    mov ecx,IMG_CAP

    cld
    rep movsb

    pop rdi
    pop rsi
    ret
copyimage ENDP

; Compare exactly R8 bytes.
equalbytes PROC
    test r8,r8
    jz eb_yes

eb_loop:
    mov al,[rcx]
    cmp al,[rdx]
    jne eb_no

    inc rcx
    inc rdx
    dec r8
    jnz eb_loop

eb_yes:
    mov eax,1
    ret

eb_no:
    xor eax,eax
    ret
equalbytes ENDP

; Validate a canonical fixed-width string field.
; Nonempty, terminated, no control bytes, zero padding.
fieldok PROC
    test edx,edx
    jz fo_no

    cmp byte ptr [rcx],0
    je fo_no

fo_loop:
    mov al,[rcx]
    test al,al
    jz fo_padding

    cmp al,32
    jb fo_no

    cmp al,127
    je fo_no

    inc rcx
    dec edx
    jnz fo_loop
    jmp fo_no

fo_padding:
    cmp byte ptr [rcx],0
    jne fo_no

    inc rcx
    dec edx
    jnz fo_padding

    mov eax,1
    ret

fo_no:
    xor eax,eax
    ret
fieldok ENDP

; ============================================================
; CONSOLE I/O
; ============================================================

say PROC
    push rbx
    push rsi
    sub rsp,38h

    mov rbx,rcx
    call strlen
    mov rsi,rax

say_loop:
    test rsi,rsi
    jz say_done

    mov rcx,g_stdout
    mov rdx,rbx
    mov r8d,esi
    lea r9,g_outn
    mov qword ptr [rsp+20h],0

    call WriteFile
    test eax,eax
    jz say_done

    mov eax,g_outn
    test eax,eax
    jz say_done

    cmp rax,rsi
    ja say_done

    add rbx,rax
    sub rsi,rax
    jmp say_loop

say_done:
    add rsp,38h
    pop rsi
    pop rbx
    ret
say ENDP

; Return:
;  1 = complete line
;  0 = EOF
; -1 = rejected line
; -2 = input error
readline PROC
    push rbx
    push rsi
    push rdi
    sub rsp,30h

    xor ebx,ebx
    xor esi,esi
    lea rdi,g_line

rl_loop:
    mov rcx,g_stdin
    lea rdx,g_byte
    mov r8d,1
    lea r9,g_io
    mov qword ptr [rsp+20h],0

    call ReadFile
    test eax,eax
    jz rl_error

    cmp g_io,0
    je rl_eof

    mov al,g_byte

    cmp al,10
    je rl_finish

    cmp al,13
    je rl_loop

    cmp al,9
    jne rl_check
    mov al,' '

rl_check:
    cmp al,32
    jb rl_bad

    cmp al,127
    je rl_bad

    cmp ebx,LINE_CAP-1
    jae rl_bad

    mov [rdi+rbx],al
    inc ebx
    jmp rl_loop

rl_bad:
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

    test esi,esi
    jnz rl_reject

    mov eax,1
    jmp rl_done

rl_reject:
    mov eax,-1

rl_done:
    add rsp,30h
    pop rdi
    pop rsi
    pop rbx
    ret
readline ENDP

printu32 PROC
    sub rsp,28h

    mov eax,ecx
    lea r8,g_num+31
    mov byte ptr [r8],0
    mov r9d,10

pu_loop:
    xor edx,edx
    div r9d

    add dl,'0'
    dec r8
    mov [r8],dl

    test eax,eax
    jnz pu_loop

    mov rcx,r8
    call say

    add rsp,28h
    ret
printu32 ENDP

showrec PROC
    push rbx
    sub rsp,20h

    mov rbx,rcx
    call say

    lea rcx,s_arrow
    call say

    lea rcx,[rbx+KEY_BYTES]
    call say

    lea rcx,s_nl
    call say

    add rsp,20h
    pop rbx
    ret
showrec ENDP

; ============================================================
; NATIVE CRC64/ECMA-182
; ============================================================

crc64 PROC
    xor eax,eax
    mov r8,CRC_POLY

crc_byte:
    test rdx,rdx
    jz crc_done

    movzx r11d,byte ptr [rcx]
    shl r11,56
    xor rax,r11

    mov r10d,8

crc_bit:
    shl rax,1
    jnc crc_next
    xor rax,r8

crc_next:
    dec r10d
    jnz crc_bit

    inc rcx
    dec rdx
    jmp crc_byte

crc_done:
    ret
crc64 ENDP

; ============================================================
; MEMORY IMAGE
;
; +00 QWORD magic
; +08 DWORD version
; +12 DWORD record count
; +16 QWORD image bytes
; +24 QWORD CRC64
; +32 records
;
; Record:
; +00 subject[96]
; +96 value[160]
; ============================================================

findrec PROC
    push rbx
    push rsi
    push rdi
    sub rsp,20h

    mov ebx,[rcx+12]
    lea rdi,[rcx+HDR_BYTES]
    mov rsi,rdx

fr_loop:
    test ebx,ebx
    jz fr_none

    mov rcx,rdi
    mov rdx,rsi
    call eqi

    test eax,eax
    jnz fr_found

    add rdi,REC_BYTES
    dec ebx
    jmp fr_loop

fr_found:
    mov rax,rdi
    jmp fr_done

fr_none:
    xor eax,eax

fr_done:
    add rsp,20h
    pop rdi
    pop rsi
    pop rbx
    ret
findrec ENDP

; Seal a candidate image.
; RCX = image, returns exact serialized size.
seal PROC
    push rbx
    sub rsp,20h

    mov rbx,rcx

    mov rax,IMG_MAGIC
    mov [rbx],rax
    mov dword ptr [rbx+8],IMG_VERSION

    mov eax,[rbx+12]
    shl rax,8
    add rax,HDR_BYTES

    mov [rbx+16],rax
    mov qword ptr [rbx+24],0

    mov rcx,rbx
    mov rdx,rax
    call crc64

    mov [rbx+24],rax
    mov rax,[rbx+16]

    add rsp,20h
    pop rbx
    ret
seal ENDP

; Validate structure, exact size, CRC, canonical fields,
; and case-insensitive uniqueness.
validate PROC
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    sub rsp,20h

    mov rbx,rcx
    mov rsi,rdx

    cmp rsi,HDR_BYTES
    jb va_bad

    cmp rsi,IMG_CAP
    ja va_bad

    mov rax,IMG_MAGIC
    cmp [rbx],rax
    jne va_bad

    cmp dword ptr [rbx+8],IMG_VERSION
    jne va_bad

    mov r12d,[rbx+12]
    cmp r12d,REC_MAX
    ja va_bad

    mov eax,r12d
    shl rax,8
    add rax,HDR_BYTES

    cmp rax,rsi
    jne va_bad

    cmp [rbx+16],rsi
    jne va_bad

    mov r13,[rbx+24]
    mov qword ptr [rbx+24],0

    mov rcx,rbx
    mov rdx,rsi
    call crc64

    mov [rbx+24],r13

    cmp rax,r13
    jne va_bad

    lea rdi,[rbx+HDR_BYTES]

va_records:
    test r12d,r12d
    jz va_good

    mov rcx,rdi
    mov edx,KEY_BYTES
    call fieldok

    test eax,eax
    jz va_bad

    lea rcx,[rdi+KEY_BYTES]
    mov edx,VAL_BYTES
    call fieldok

    test eax,eax
    jz va_bad

    mov rcx,rbx
    mov rdx,rdi
    call findrec

    cmp rax,rdi
    jne va_bad

    add rdi,REC_BYTES
    dec r12d
    jmp va_records

va_good:
    mov eax,1
    jmp va_done

va_bad:
    xor eax,eax

va_done:
    add rsp,20h
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
validate ENDP

; ============================================================
; TRANSACTIONAL PERSISTENCE
; ============================================================

; Exclusive ownership held for entire process lifetime.
lock_memory PROC
    sub rsp,38h

    lea rcx,g_lockpath
    mov edx,GENERIC_READ OR GENERIC_WRITE
    xor r8d,r8d
    xor r9d,r9d

    mov qword ptr [rsp+20h],OPEN_ALWAYS
    mov qword ptr [rsp+28h],NORMAL_FILE
    mov qword ptr [rsp+30h],0

    call CreateFileA

    mov g_lock,rax
    cmp rax,-1
    sete al
    movzx eax,al
    xor eax,1

    add rsp,38h
    ret
lock_memory ENDP

; Load only into staging memory.
; Invalid snapshots never replace the current image.
load_snapshot PROC
    push rbx
    sub rsp,40h

    lea rcx,g_path
    mov edx,GENERIC_READ
    mov r8d,1
    xor r9d,r9d

    mov qword ptr [rsp+20h],OPEN_EXISTING
    mov qword ptr [rsp+28h],NORMAL_FILE
    mov qword ptr [rsp+30h],0

    call CreateFileA

    cmp rax,-1
    je ls_missing

    mov rbx,rax

    mov rcx,rbx
    lea rdx,g_file_size
    call GetFileSizeEx

    test eax,eax
    jz ls_close_bad

    mov rax,g_file_size

    cmp rax,HDR_BYTES
    jb ls_close_bad

    cmp rax,IMG_CAP
    ja ls_close_bad

    mov rcx,rbx
    lea rdx,g_stage
    mov r8d,eax
    lea r9,g_io
    mov qword ptr [rsp+20h],0

    call ReadFile

    test eax,eax
    jz ls_close_bad

    mov eax,g_io
    cmp rax,g_file_size
    jne ls_close_bad

    mov rcx,rbx
    call CloseHandle

    test eax,eax
    jz ls_bad

    lea rcx,g_stage
    mov rdx,g_file_size
    call validate

    test eax,eax
    jz ls_bad

    lea rcx,g_live
    lea rdx,g_stage
    call copyimage

    jmp ls_good

ls_missing:
    call GetLastError
    cmp eax,2
    je ls_good
    jmp ls_bad

ls_close_bad:
    mov rcx,rbx
    call CloseHandle

ls_bad:
    xor eax,eax
    jmp ls_done

ls_good:
    mov eax,1

ls_done:
    add rsp,40h
    pop rbx
    ret
load_snapshot ENDP

; Publication:
; create unique temp file
; write exact image
; flush
; verify exact size
; reopen independently
; read back exact image
; compare bytes
; validate image
; replace destination
;
; On failure only the owned temp path is deleted.
publish_snapshot PROC
    push rbx
    sub rsp,40h

    lea rcx,g_directory
    lea rdx,g_temp_prefix
    xor r8d,r8d
    lea r9,g_temp

    call GetTempFileNameA

    test eax,eax
    jz ps_bad

    lea rcx,g_temp
    mov edx,GENERIC_READ OR GENERIC_WRITE
    xor r8d,r8d
    xor r9d,r9d

    mov qword ptr [rsp+20h],OPEN_EXISTING
    mov qword ptr [rsp+28h],NORMAL_FILE
    mov qword ptr [rsp+30h],0

    call CreateFileA

    cmp rax,-1
    je ps_delete

    mov rbx,rax

    mov rcx,rbx
    lea rdx,g_stage
    mov r8d,dword ptr [g_stage+16]
    lea r9,g_io
    mov qword ptr [rsp+20h],0

    call WriteFile

    test eax,eax
    jz ps_close_bad

    mov eax,g_io
    cmp eax,dword ptr [g_stage+16]
    jne ps_close_bad

    mov rcx,rbx
    call FlushFileBuffers

    test eax,eax
    jz ps_close_bad

    mov rcx,rbx
    lea rdx,g_file_size
    call GetFileSizeEx

    test eax,eax
    jz ps_close_bad

    mov rax,g_file_size
    cmp rax,qword ptr [g_stage+16]
    jne ps_close_bad

    mov rcx,rbx
    call CloseHandle

    test eax,eax
    jz ps_delete

    ; Independently reopen the persisted image.

    lea rcx,g_temp
    mov edx,GENERIC_READ
    xor r8d,r8d
    xor r9d,r9d

    mov qword ptr [rsp+20h],OPEN_EXISTING
    mov qword ptr [rsp+28h],NORMAL_FILE
    mov qword ptr [rsp+30h],0

    call CreateFileA

    cmp rax,-1
    je ps_delete

    mov rbx,rax

    mov rcx,rbx
    lea rdx,g_file_size
    call GetFileSizeEx

    test eax,eax
    jz ps_close_bad

    mov rax,g_file_size
    cmp rax,qword ptr [g_stage+16]
    jne ps_close_bad

    mov rcx,rbx
    lea rdx,g_verify
    mov r8d,dword ptr [g_stage+16]
    lea r9,g_io
    mov qword ptr [rsp+20h],0

    call ReadFile

    test eax,eax
    jz ps_close_bad

    mov eax,g_io
    cmp eax,dword ptr [g_stage+16]
    jne ps_close_bad

    mov rcx,rbx
    call CloseHandle

    test eax,eax
    jz ps_delete

    lea rcx,g_stage
    lea rdx,g_verify
    mov r8,qword ptr [g_stage+16]
    call equalbytes

    test eax,eax
    jz ps_delete

    lea rcx,g_verify
    mov rdx,qword ptr [g_stage+16]
    call validate

    test eax,eax
    jz ps_delete

    ; MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH

    lea rcx,g_temp
    lea rdx,g_path
    mov r8d,9
    call MoveFileExA

    test eax,eax
    jz ps_delete

    mov eax,1
    jmp ps_done

ps_close_bad:
    mov rcx,rbx
    call CloseHandle

ps_delete:
    lea rcx,g_temp
    call DeleteFileA

ps_bad:
    xor eax,eax

ps_done:
    add rsp,40h
    pop rbx
    ret
publish_snapshot ENDP

; Commit candidate only after verified publication.
commit_snapshot PROC
    sub rsp,28h

    lea rcx,g_stage
    call seal

    lea rcx,g_stage
    mov rdx,rax
    call validate

    test eax,eax
    jz cs_bad

    call publish_snapshot

    test eax,eax
    jz cs_bad

    lea rcx,g_live
    lea rdx,g_stage
    call copyimage

    mov eax,1
    jmp cs_done

cs_bad:
    xor eax,eax

cs_done:
    add rsp,28h
    ret
commit_snapshot ENDP

; ============================================================
; CONTEXT RESOLUTION
; ============================================================

; Strip trailing question mark and resolve "it".
resolve_query PROC
    push rbx
    sub rsp,20h

    call trim
    mov rbx,rax

    mov rcx,rbx
    call strlen

    test rax,rax
    jz rq_done

    cmp byte ptr [rbx+rax-1],'?'
    jne rq_context

    mov byte ptr [rbx+rax-1],0

    mov rcx,rbx
    call trim
    mov rbx,rax

rq_context:
    mov rcx,rbx
    lea rdx,c_it
    call eqi

    test eax,eax
    jz rq_done

    lea rbx,g_last

rq_done:
    mov rax,rbx

    add rsp,20h
    pop rbx
    ret
resolve_query ENDP

remember_context PROC
    mov rdx,rcx
    lea rcx,g_last
    jmp copyz
remember_context ENDP

; ============================================================
; MAIN COGNITIVE RUNTIME
; ============================================================

start PROC
    sub rsp,38h

    mov ecx,-10
    call GetStdHandle
    mov g_stdin,rax

    mov ecx,-11
    call GetStdHandle
    mov g_stdout,rax

    mov byte ptr [g_last],0

    call lock_memory
    test eax,eax
    jz fatal_lock

    mov dword ptr [g_live+12],0
    lea rcx,g_live
    call seal

    call load_snapshot

    test eax,eax
    jz fatal_load

    lea rcx,s_banner
    call say

main_loop:
    lea rcx,s_prompt
    call say

    call readline

    cmp eax,-2
    je fatal_input

    cmp eax,-1
    je bad_input

    test eax,eax
    jz normal_exit

    lea rcx,g_line
    call trim
    mov g_cmd,rax

    cmp byte ptr [rax],0
    je main_loop

    ROUTE c_remember,cmd_learn
    ROUTE c_learn,cmd_learn
    ROUTE c_correct,cmd_correct
    ROUTE c_update,cmd_correct
    ROUTE c_what,cmd_query
    ROUTE c_who,cmd_query
    ROUTE c_recall,cmd_recall
    ROUTE c_about,cmd_recall
    ROUTE c_forget,cmd_forget
    ROUTE c_follow,cmd_follow
    ROUTE c_plan,cmd_plan
    ROUTE c_why,cmd_why

    EXACT c_again,cmd_again
    EXACT c_help,cmd_help
    EXACT c_check,cmd_check
    EXACT c_stats,cmd_stats
    EXACT c_hello,cmd_hello
    EXACT c_hi,cmd_hello
    EXACT c_thanks,cmd_thanks
    EXACT c_exit,normal_exit
    EXACT c_quit,normal_exit

    lea rcx,s_unhandled
    call say
    jmp main_loop

; ============================================================
; LEARNING AND KNOWLEDGE REVISION
; ============================================================

cmd_learn:
    mov g_mode,0
    jmp learn_parse

cmd_correct:
    mov g_mode,1

learn_parse:
    mov rcx,g_arg
    call trim
    mov g_key,rax

    mov rcx,rax
    lea rdx,d_is
    call findsub

    test rax,rax
    jnz learn_split

    mov rcx,g_key
    lea rdx,d_arrow
    call findsub

    test rax,rax
    jz bad_input

learn_split:
    mov byte ptr [rax],0
    lea rcx,[rax+4]
    call trim
    mov g_val,rax

    mov rcx,g_key
    call trim
    mov g_key,rax

    mov rcx,rax
    call strlen

    test rax,rax
    jz bad_input

    cmp rax,KEY_BYTES-1
    ja bad_input

    mov rcx,g_val
    call strlen

    test rax,rax
    jz bad_input

    cmp rax,VAL_BYTES-1
    ja bad_input

    ; Stage a full copy, never mutate live memory.

    lea rcx,g_stage
    lea rdx,g_live
    call copyimage

    lea rcx,g_stage
    mov rdx,g_key
    call findrec

    test rax,rax
    jz learn_new

    mov g_record,rax

    lea rcx,[rax+KEY_BYTES]
    mov rdx,g_val
    call eqi

    test eax,eax
    jnz learn_same

    cmp g_mode,1
    jne learn_conflict

    mov g_changed,1
    jmp learn_write

learn_new:
    mov eax,dword ptr [g_stage+12]

    cmp eax,REC_MAX
    jae memory_full

    mov edx,eax
    shl rdx,8

    lea rax,g_stage+HDR_BYTES
    add rax,rdx

    mov g_record,rax

    inc dword ptr [g_stage+12]
    mov g_changed,0

learn_write:
    mov rcx,g_record
    call clearrec

    mov rcx,g_record
    mov rdx,g_key
    call copyz

    mov rcx,g_record
    add rcx,KEY_BYTES
    mov rdx,g_val
    call copyz

    call commit_snapshot

    test eax,eax
    jz rollback_message

    mov rcx,g_key
    call remember_context

    cmp g_changed,1
    je learn_updated

    lea rcx,s_saved
    call say
    jmp main_loop

learn_updated:
    lea rcx,s_updated
    call say
    jmp main_loop

learn_same:
    mov rcx,g_key
    call remember_context

    lea rcx,s_same
    call say
    jmp main_loop

learn_conflict:
    lea rcx,s_conflict
    call say

    mov rcx,g_record
    call showrec

    lea rcx,s_correct
    call say
    jmp main_loop

; ============================================================
; GROUNDED CONVERSATIONAL QUERY
; ============================================================

cmd_again:
    lea rax,g_last
    mov g_arg,rax

cmd_query:
    mov g_mode,0
    jmp query_resolve

cmd_why:
    mov g_mode,1

query_resolve:
    mov rcx,g_arg
    call resolve_query

    cmp byte ptr [rax],0
    je unknown_message

    mov rdx,rax
    lea rcx,g_live
    call findrec

    test rax,rax
    jz unknown_message

    mov g_record,rax

    mov rcx,rax
    call remember_context

    cmp g_mode,1
    jne query_output

    lea rcx,s_source
    call say

query_output:
    mov rcx,g_record
    call showrec
    jmp main_loop

; ============================================================
; TOPIC-TRIGGERED ASSOCIATIVE RECALL
; ============================================================

cmd_recall:
    mov rcx,g_arg
    call resolve_query

    cmp byte ptr [rax],0
    je bad_input

    mov g_key,rax

    mov g_index,0
    mov g_matches,0

    lea rax,g_live+HDR_BYTES
    mov g_scan,rax

recall_loop:
    mov eax,g_index
    cmp eax,dword ptr [g_live+12]
    jae recall_done

    mov rcx,g_scan
    mov rdx,g_key
    call findsub

    test rax,rax
    jnz recall_match

    mov rcx,g_scan
    add rcx,KEY_BYTES
    mov rdx,g_key
    call findsub

    test rax,rax
    jz recall_next

recall_match:
    inc g_matches

    mov rcx,g_scan
    call showrec

recall_next:
    inc g_index
    add g_scan,REC_BYTES
    jmp recall_loop

recall_done:
    cmp g_matches,0
    je unknown_message

    jmp main_loop

; ============================================================
; SELECTIVE FORGETTING AND COMPACTION
; ============================================================

cmd_forget:
    mov rcx,g_arg
    call resolve_query

    cmp byte ptr [rax],0
    je bad_input

    mov g_key,rax

    lea rcx,g_stage
    lea rdx,g_live
    call copyimage

    lea rcx,g_stage
    mov rdx,g_key
    call findrec

    test rax,rax
    jz unknown_message

    mov g_record,rax

    ; Move the final active record into the deleted slot.

    mov eax,dword ptr [g_stage+12]
    dec eax
    mov dword ptr [g_stage+12],eax

    shl rax,8
    lea rdx,g_stage+HDR_BYTES
    add rdx,rax

    mov g_scan,rdx

    cmp rdx,g_record
    je forget_clear

    mov rcx,g_record
    call copyrec

forget_clear:
    mov rcx,g_scan
    call clearrec

    call commit_snapshot

    test eax,eax
    jz rollback_message

    mov byte ptr [g_last],0

    lea rcx,s_forgot
    call say
    jmp main_loop

; ============================================================
; BOUNDED MULTI-HOP REASONING
; LEARNED SEQUENTIAL OBJECTIVE PLANNING
; ============================================================

cmd_follow:
    mov g_mode,0
    jmp walk_init

cmd_plan:
    mov g_mode,1

walk_init:
    mov rcx,g_arg
    call resolve_query

    cmp byte ptr [rax],0
    je bad_input

    mov g_walkkey,rax
    mov g_walkn,0

    cmp g_mode,1
    jne walk_reason

    lea rcx,s_plan
    call say
    jmp walk_loop

walk_reason:
    lea rcx,s_reason
    call say

walk_loop:
    cmp g_walkn,WALK_MAX
    jae walk_bounded

    lea rcx,g_live
    mov rdx,g_walkkey
    call findrec

    test rax,rax
    jz walk_terminal

    mov g_walkrec,rax

    ; Check previously visited record identities.

    xor ecx,ecx
    lea rdx,g_seen

walk_cyclecheck:
    cmp ecx,g_walkn
    jae walk_accept

    cmp [rdx+rcx*8],rax
    je walk_cycle

    inc ecx
    jmp walk_cyclecheck

walk_accept:
    mov ecx,g_walkn
    mov [rdx+rcx*8],rax
    inc g_walkn

    cmp g_walkn,1
    jne walk_print

    mov rcx,g_walkrec
    call remember_context

walk_print:
    mov rcx,g_walkrec
    call showrec

    ; Stored value becomes the next knowledge key.

    mov rax,g_walkrec
    add rax,KEY_BYTES
    mov g_walkkey,rax
    jmp walk_loop

walk_terminal:
    cmp g_walkn,0
    je unknown_message

    lea rcx,s_end
    call say
    jmp main_loop

walk_cycle:
    lea rcx,s_cycle
    call say
    jmp main_loop

walk_bounded:
    lea rcx,s_bound
    call say
    jmp main_loop

; ============================================================
; SELF-EVALUATION AND INTEGRITY
; ============================================================

cmd_check:
    lea rcx,crc_vector
    mov edx,9
    call crc64

    mov rdx,CRC_EXPECT
    cmp rax,rdx
    jne check_failed

    lea rcx,g_live
    mov rdx,qword ptr [g_live+16]
    call validate

    test eax,eax
    jz check_failed

    lea rcx,s_checkok
    call say
    jmp main_loop

check_failed:
    lea rcx,s_checkfail
    call say
    jmp fatal_exit

cmd_stats:
    lea rcx,s_stats
    call say

    mov ecx,dword ptr [g_live+12]
    call printu32

    lea rcx,s_nl
    call say
    jmp main_loop

; ============================================================
; CONVERSATIONAL RESPONSES
; ============================================================

cmd_help:
    lea rcx,s_help
    call say
    jmp main_loop

cmd_hello:
    lea rcx,s_hello
    call say
    jmp main_loop

cmd_thanks:
    lea rcx,s_thanks
    call say
    jmp main_loop

unknown_message:
    lea rcx,s_unknown
    call say
    jmp main_loop

bad_input:
    lea rcx,s_invalid
    call say
    jmp main_loop

memory_full:
    lea rcx,s_full
    call say
    jmp main_loop

rollback_message:
    lea rcx,s_rollback
    call say
    jmp main_loop

; ============================================================
; SHUTDOWN AND FAILURE BOUNDARIES
; ============================================================

fatal_lock:
    lea rcx,s_lockerr
    call say

    mov ecx,2
    call ExitProcess

fatal_load:
    lea rcx,s_loaderr
    call say
    jmp fatal_exit

fatal_input:
    lea rcx,s_inputerr
    call say

fatal_exit:
    mov rcx,g_lock
    call CloseHandle

    mov ecx,1
    call ExitProcess

normal_exit:
    lea rcx,s_bye
    call say

    mov rcx,g_lock
    call CloseHandle

    xor ecx,ecx
    call ExitProcess

start ENDP

END
