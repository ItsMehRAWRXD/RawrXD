; ==============================================================================
; rawr_b286_beacon_hexmag_memoryless.asm
; Pure x64 MASM (ml64.exe) - B286 Beaconism, HexMag Swarm & Memoryless Executor
; ==============================================================================
option casemap:none

externdef GetCurrentProcess:proc
externdef SetProcessWorkingSetSizeEx:proc
externdef LoadLibraryA:proc
externdef GetProcAddress:proc

HYSTERESIS_HIGH_WATER_BYTES     equ 268435456   ; 256 MiB high-water purge trigger
HYSTERESIS_LOW_WATER_BYTES      equ 67108864    ;  64 MiB low-water target floor

.const
szKernel32                      db "kernel32.dll", 0
szDiscardVirtualMemory          db "DiscardVirtualMemory", 0

.data
align 8
g_pfnDiscardVirtualMemory       dq 0
g_BeaconPulseCount              dq 0
g_HexMagActiveWorkers           dd 8
g_MemorylessBytesPurged         dq 0
g_HysteresisWindowBytes         dq 0
g_HysteresisPurgeActive         dd 0

.code

; ==============================================================================
; HexMagRouteExpertSwarm
; RCX = token_hash, EDX = total_experts, R8D = top_k, R9 = uint32* out_ids
; ==============================================================================
public HexMagRouteExpertSwarm
HexMagRouteExpertSwarm proc
    test edx, edx
    jz @@fail
    test r8d, r8d
    jz @@fail
    test r9, r9
    jz @@fail

    mov rax, rcx
    xor r10d, r10d
    mov r11d, edx

@@route_loop:
    cmp r10d, r8d
    jae @@done
    mov rcx, rax          ; rcx dead after line 43, reusable as scratch here
    mov rax, 1099511628211
    imul rax, rcx         ; rax = P * hash; low 64 bits identical to imul rax, rax, 1099511628211
    ror rax, 11
    push rdx
    xor edx, edx
    div r11d
    mov dword ptr [r9 + r10*4], edx
    pop rdx
    inc r10d
    jmp @@route_loop

@@done:
    mov eax, r10d
    ret
@@fail:
    xor eax, eax
    ret
HexMagRouteExpertSwarm endp

; ==============================================================================
; BeaconMemorylessEvictRange
; RCX = pConsumedMemory, RDX = cbBytes
; Demotes cache lines (clflushopt + sfence), discards physical pages via
; DiscardVirtualMemory, and trims working set with hysteresis damping.
; ==============================================================================
public BeaconMemorylessEvictRange
BeaconMemorylessEvictRange proc frame
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub rsp, 40
    .allocstack 40
    .endprolog

    mov rbx, rcx
    mov rsi, rdx

    cmp qword ptr [g_pfnDiscardVirtualMemory], 0
    jne @@do_evict
    lea rcx, szKernel32
    call LoadLibraryA
    test rax, rax
    jz @@do_evict
    mov rcx, rax
    lea rdx, szDiscardVirtualMemory
    call GetProcAddress
    mov qword ptr [g_pfnDiscardVirtualMemory], rax

@@do_evict:
    test rbx, rbx
    jz @@update_hysteresis
    test rsi, rsi
    jz @@update_hysteresis

    mov rax, rbx
    mov rcx, rsi
    shr rcx, 6
    jz @@discard
@@cl_loop:
    clflushopt byte ptr [rax]
    add rax, 64
    dec rcx
    jnz @@cl_loop
    sfence

@@discard:
    mov rax, qword ptr [g_pfnDiscardVirtualMemory]
    test rax, rax
    jz @@update_hysteresis
    mov rcx, rbx
    mov rdx, rsi
    call rax

    lock xadd qword ptr [g_MemorylessBytesPurged], rsi

@@update_hysteresis:
    mov rax, rsi
    lock xadd qword ptr [g_HysteresisWindowBytes], rax
    add rax, rsi

    cmp dword ptr [g_HysteresisPurgeActive], 1
    je @@check_low_water

    cmp rax, HYSTERESIS_HIGH_WATER_BYTES
    jb @@pulse_done
    mov dword ptr [g_HysteresisPurgeActive], 1
    jmp @@execute_ws_trim

@@check_low_water:
    cmp rax, HYSTERESIS_LOW_WATER_BYTES
    ja @@execute_ws_trim
    mov dword ptr [g_HysteresisPurgeActive], 0
    jmp @@pulse_done

@@execute_ws_trim:
    call GetCurrentProcess
    mov rcx, rax
    mov rdx, -1
    mov r8, -1
    xor r9d, r9d
    call SetProcessWorkingSetSizeEx

    mov rax, qword ptr [g_HysteresisWindowBytes]
    sub rax, rsi
    jns @@store_win
    xor eax, eax
@@store_win:
    mov qword ptr [g_HysteresisWindowBytes], rax

@@pulse_done:
    lock inc qword ptr [g_BeaconPulseCount]
    mov eax, 1

    add rsp, 40
    pop rsi
    pop rbx
    ret
BeaconMemorylessEvictRange endp

; ==============================================================================
; BeaconHysteresisStep
; RCX = delta_bytes_allocated (positive) or released (negative)
; Returns EAX = 1 if hysteresis purge state is active, 0 if below high-water.
; ==============================================================================
public BeaconHysteresisStep
BeaconHysteresisStep proc
    mov rax, rcx
    lock xadd qword ptr [g_HysteresisWindowBytes], rax
    add rax, rcx
    jns @@non_neg
    xor eax, eax
    mov qword ptr [g_HysteresisWindowBytes], rax
@@non_neg:
    cmp dword ptr [g_HysteresisPurgeActive], 1
    je @@is_active
    cmp rax, HYSTERESIS_HIGH_WATER_BYTES
    jb @@inactive
    mov dword ptr [g_HysteresisPurgeActive], 1
@@is_active:
    mov eax, 1
    ret
@@inactive:
    cmp rax, HYSTERESIS_LOW_WATER_BYTES
    ja @@keep_state
    mov dword ptr [g_HysteresisPurgeActive], 0
@@keep_state:
    mov eax, dword ptr [g_HysteresisPurgeActive]
    ret
BeaconHysteresisStep endp

end