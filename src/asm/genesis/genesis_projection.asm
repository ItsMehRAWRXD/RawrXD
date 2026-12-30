; Caller-owned projection storage primitives for GC02.
; No process-local pointers are persisted by these descriptors.
OPTION CASEMAP:NONE

PUBLIC Genesis_UnifiedSyncBytes
PUBLIC Genesis_UnifiedProjectionInit
PUBLIC Genesis_UnifiedProjectionValidate
PUBLIC Genesis_UnifiedProjectionRollback
PUBLIC Genesis_UnifiedProjectionAcquire
PUBLIC Genesis_UnifiedProjectionRelease
PUBLIC Genesis_UnifiedProjectionPublish
PUBLIC Genesis_UnifiedProjectionBindEdgeProvenance

PROJECTION_ARENA   EQU 00h
PROJECTION_BYTES   EQU 08h
PROJECTION_MAPF   EQU 10h
PROJECTION_MAPR   EQU 18h
PROJECTION_PROV   EQU 20h
PROJECTION_PROVBYTES EQU 28h
PROJECTION_SOURCEGEN EQU 30h
PROJECTION_PUBGEN EQU 38h
PROJECTION_FLAGS   EQU 40h
PROJECTION_SIZE    EQU 58h
PROJECTION_READERS EQU 48h
PROJECTION_LOCK    EQU 50h
PROJECTION_EDGEPROV EQU 58h
PROJECTION_EDGEPROVCOUNT EQU 60h

COGNITIVE_ARENA_BYTES EQU 67648
SYNC_MAP_ENTRIES EQU 1024
SYNC_PROVENANCE_BYTES EQU 65536
SYNC_BYTES EQU (COGNITIVE_ARENA_BYTES + (SYNC_MAP_ENTRIES * 4) + (SYNC_MAP_ENTRIES * 4) + SYNC_PROVENANCE_BYTES + 128)

.code

; Returns the bounded caller-owned candidate storage requirement.
Genesis_UnifiedSyncBytes PROC
    mov eax, SYNC_BYTES
    ret
Genesis_UnifiedSyncBytes ENDP

; RCX=descriptor, RDX=arena, R8=arena bytes, R9=forward map.
; [rsp+28h]=reverse map, [rsp+30h]=provenance, [rsp+38h]=provenance bytes.
; The descriptor contains only caller-owned addresses and logical metadata.
Genesis_UnifiedProjectionInit PROC FRAME
    push rbx
    .pushreg rbx
    sub rsp, 20h
    .allocstack 20h
    .endprolog
    mov rbx, rcx
    test rbx, rbx
    jz pp_init_bad
    test rdx, rdx
    jz pp_init_bad
    cmp r8, COGNITIVE_ARENA_BYTES
    jb pp_init_bad
    test r9, r9
    jz pp_init_bad
    mov rax, [rsp+50h]
    test rax, rax
    jz pp_init_bad
    cmp QWORD PTR [rsp+58h], 0
    je pp_init_bad
    mov r10, [rsp+60h]
    cmp r10, SYNC_PROVENANCE_BYTES
    jb pp_init_bad
    mov [rbx+PROJECTION_ARENA], rdx
    mov [rbx+PROJECTION_BYTES], r8
    mov [rbx+PROJECTION_MAPF], r9
    mov rax, [rsp+50h]
    mov [rbx+PROJECTION_MAPR], rax
    mov rax, [rsp+58h]
    mov [rbx+PROJECTION_PROV], rax
    mov rax, [rsp+60h]
    mov [rbx+PROJECTION_PROVBYTES], rax
    mov QWORD PTR [rbx+PROJECTION_EDGEPROV], 0
    mov QWORD PTR [rbx+PROJECTION_EDGEPROVCOUNT], 0
    xor eax, eax
    mov [rbx+PROJECTION_SOURCEGEN], rax
    mov [rbx+PROJECTION_PUBGEN], rax
    mov [rbx+PROJECTION_READERS], rax
    mov [rbx+PROJECTION_LOCK], rax
    mov DWORD PTR [rbx+PROJECTION_FLAGS], 1
    mov eax, 1
    jmp pp_init_done
pp_init_bad:
    xor eax, eax
pp_init_done:
    add rsp, 20h
    pop rbx
    ret
Genesis_UnifiedProjectionInit ENDP

; RCX=descriptor. Validate all caller-owned storage and logical bounds.
Genesis_UnifiedProjectionValidate PROC
    test rcx, rcx
    jz pp_validate_bad
    cmp DWORD PTR [rcx+PROJECTION_FLAGS], 1
    jne pp_validate_bad
    cmp QWORD PTR [rcx+PROJECTION_ARENA], 0
    je pp_validate_bad
    cmp QWORD PTR [rcx+PROJECTION_BYTES], COGNITIVE_ARENA_BYTES
    jb pp_validate_bad
    cmp QWORD PTR [rcx+PROJECTION_MAPF], 0
    je pp_validate_bad
    cmp QWORD PTR [rcx+PROJECTION_MAPR], 0
    je pp_validate_bad
    cmp QWORD PTR [rcx+PROJECTION_PROV], 0
    je pp_validate_bad
    cmp QWORD PTR [rcx+PROJECTION_PROVBYTES], SYNC_PROVENANCE_BYTES
    jb pp_validate_bad
    mov eax, 1
    ret
pp_validate_bad:
    xor eax, eax
    ret
Genesis_UnifiedProjectionValidate ENDP

; Discard candidate metadata without touching the authoritative RAMF context.
Genesis_UnifiedProjectionRollback PROC
    test rcx, rcx
    jz pp_rollback_bad
    mov DWORD PTR [rcx+PROJECTION_FLAGS], 0
    xor eax, eax
    ret
pp_rollback_bad:
    mov eax, -1
    ret
Genesis_UnifiedProjectionRollback ENDP

; Acquire/release a projection reader reference.  The count is kept in the
; caller-owned descriptor and is never persisted as logical state.
Genesis_UnifiedProjectionAcquire PROC
    test rcx, rcx
    jz pp_acquire_bad
    cmp DWORD PTR [rcx+PROJECTION_FLAGS], 1
    jne pp_acquire_bad
pp_acquire_spin:
    xor eax, eax
    mov edx, 1
    lock cmpxchg QWORD PTR [rcx+PROJECTION_LOCK], rdx
    je pp_acquire_locked
    pause
    jmp pp_acquire_spin
pp_acquire_locked:
    inc QWORD PTR [rcx+PROJECTION_READERS]
    mov QWORD PTR [rcx+PROJECTION_LOCK], 0
    mov eax, 1
    ret
pp_acquire_bad:
    xor eax, eax
    ret
Genesis_UnifiedProjectionAcquire ENDP

Genesis_UnifiedProjectionRelease PROC
    test rcx, rcx
    jz pp_release_bad
    mov rax, [rcx+PROJECTION_READERS]
    test rax, rax
    jz pp_release_bad
    lock dec QWORD PTR [rcx+PROJECTION_READERS]
    xor eax, eax
    ret
pp_release_bad:
    mov eax, -1
    ret
Genesis_UnifiedProjectionRelease ENDP

; RCX=active descriptor, RDX=validated candidate descriptor.
; Publication is permitted only after candidate validation and only when the
; active descriptor has no readers.  The descriptor fields are then exchanged
; as one bounded publication operation from the caller's perspective.
Genesis_UnifiedProjectionPublish PROC FRAME
    push rbx
    .pushreg rbx
    sub rsp, 20h
    .allocstack 20h
    .endprolog
    mov rbx, rcx
    mov r11, rdx
    test rbx, rbx
    jz pp_publish_bad
    mov rcx, rdx
    call Genesis_UnifiedProjectionValidate
    test eax, eax
    jz pp_publish_bad
    xor eax, eax
    mov edx, 1
    lock cmpxchg QWORD PTR [rbx+PROJECTION_LOCK], rdx
    jne pp_publish_lock_busy
    cmp QWORD PTR [rbx+PROJECTION_READERS], 0
    jne pp_publish_busy
    mov r10, [rbx+PROJECTION_SOURCEGEN]
    cmp r10, [r11+PROJECTION_SOURCEGEN]
    ja pp_publish_stale
    mov rcx, rbx
    mov rax, r11
    mov r10, [rax+PROJECTION_EDGEPROV]
    mov [rcx+PROJECTION_EDGEPROV], r10
    mov r10, [rax+PROJECTION_EDGEPROVCOUNT]
    mov [rcx+PROJECTION_EDGEPROVCOUNT], r10
    ; Copy only logical descriptor state. Caller-owned storage addresses are
    ; transferred as a coherent bounded record; no authoritative RAMF bytes
    ; are copied or made independently authoritative.
    mov r10, [rax+00h]
    mov [rcx+00h], r10
    mov r10, [rax+08h]
    mov [rcx+08h], r10
    mov r10, [rax+10h]
    mov [rcx+10h], r10
    mov r10, [rax+18h]
    mov [rcx+18h], r10
    mov r10, [rax+20h]
    mov [rcx+20h], r10
    mov r10, [rax+28h]
    mov [rcx+28h], r10
    mov r10, [rax+30h]
    mov [rcx+30h], r10
    mov r10, [rax+38h]
    mov [rcx+38h], r10
    mov DWORD PTR [rcx+40h], 1
    mov QWORD PTR [rcx+PROJECTION_LOCK], 0
    mov eax, 1
    jmp pp_publish_done
pp_publish_busy:
    mov QWORD PTR [rbx+PROJECTION_LOCK], 0
    mov eax, -2
    jmp pp_publish_done
pp_publish_lock_busy:
    mov eax, -2
    jmp pp_publish_done
pp_publish_stale:
    mov QWORD PTR [rbx+PROJECTION_LOCK], 0
    mov eax, -3
    jmp pp_publish_done
pp_publish_bad:
    mov eax, -1
pp_publish_done:
    add rsp, 20h
    pop rbx
    ret
Genesis_UnifiedProjectionPublish ENDP

; RCX=descriptor, RDX=caller-owned DWORD provenance-id map, R8D=entry count.
Genesis_UnifiedProjectionBindEdgeProvenance PROC
    test rcx, rcx
    jz pp_ep_bad
    test rdx, rdx
    jz pp_ep_bad
    test r8d, r8d
    jz pp_ep_bad
    mov [rcx+PROJECTION_EDGEPROV], rdx
    mov r8d, r8d
    mov [rcx+PROJECTION_EDGEPROVCOUNT], r8
    mov eax, 1
    ret
pp_ep_bad:
    xor eax, eax
    ret
Genesis_UnifiedProjectionBindEdgeProvenance ENDP

END
