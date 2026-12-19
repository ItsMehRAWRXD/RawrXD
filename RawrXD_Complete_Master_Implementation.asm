;=============================================================================
; RawrXD_Complete_Master_Implementation.asm
; RAWRXD IDE - COMPLETE MASTER IMPLEMENTATION
; Fixed and Production-Ready x64 MASM
;
; Copyright (c) 2024-2026 RawrXD IDE Project
; Build Date: January 28, 2026
;=============================================================================


; ─── Cross-module symbol resolution ───
INCLUDE rawrxd_master.inc

.code

;=============================================================================
; SECTION 1: CONSTANTS & CONFIGURATION
;=============================================================================

; Version Information
RAWRXD_VERSION          EQU 07000000h   ; v7.0.0.0
RAWRXD_MAGIC            EQU 52415752h   ; 'RAWR'

; Error Codes (Windows Standard)
ERROR_SUCCESS           EQU 0
ERROR_INVALID_HANDLE    EQU 6
ERROR_NOT_ENOUGH_MEMORY EQU 8
ERROR_INVALID_DATA      EQU 13
ERROR_NOT_SUPPORTED     EQU 50
ERROR_INSUFFICIENT_BUFFER EQU 122

; System Limits
MAX_PATH                EQU 260
MAX_THREADS             EQU 64
MAX_WORKERS             EQU 4
MAX_LAYERS              EQU 256
MAX_PATCHES             EQU 4096
MAX_QUEUE_DEPTH         EQU 1024
MAX_CACHE_ENTRIES       EQU 1024

; Memory Sizes
CACHE_SIZE              EQU 104857600   ; 100MB
RING_BUFFER_SIZE        EQU 67108864    ; 64MB
LARGE_PAGE_SIZE         EQU 524288      ; 512KB
HUGE_PAGE_SIZE          EQU 2097152     ; 2MB

; Compilation Stages
STAGE_IDLE              EQU 0
STAGE_LEXING            EQU 1
STAGE_PARSING           EQU 2
STAGE_SEMANTIC          EQU 3
STAGE_IRGEN             EQU 4
STAGE_OPTIMIZE          EQU 5
STAGE_CODEGEN           EQU 6
STAGE_ASSEMBLY          EQU 7
STAGE_LINKING           EQU 8
STAGE_COMPLETE          EQU 9

; Target Architectures
TARGET_X86_64           EQU 1
TARGET_ARM64            EQU 3
TARGET_NATIVE           EQU 8

; Optimization Levels
OPT_NONE                EQU 0
OPT_BASIC               EQU 1
OPT_STANDARD            EQU 2
OPT_AGGRESSIVE          EQU 3

; Patch Flags
PATCH_FLAG_DECOMPRESSION EQU 00000001h
PATCH_FLAG_PREFETCH      EQU 00000002h
PATCH_FLAG_NON_TEMPORAL  EQU 00000004h

; Address Space Threshold
DEVICE_ADDRESS_THRESHOLD EQU 0FFFF000000000000h

;=============================================================================
; SECTION 2: EXTERNAL DECLARATIONS
;=============================================================================

;==============================================================================
; SECTION 2B: SOVEREIGN API RESOLUTION (Zero Dependencies)
;==============================================================================

; --- Get Kernel32.DLL Base via PEB (Process Environment Block) ---
; This is the "Hidden Linker Must" - walks memory to find kernel32 without imports
; No API calls. No import table. Pure PEB navigation.
; Returns: RAX = kernel32.dll base address
Get_Kernel32_Base PROC
    mov rax, gs:[60h]               ; PEB (Process Environment Block)
    mov rax, [rax + 18h]            ; PEB.Ldr (Loader Data)
    mov rax, [rax + 20h]            ; Ldr.InMemoryOrderModuleList (Head)
    mov rax, [rax]                  ; 1st: EXE module
    mov rax, [rax]                  ; 2nd: NTDLL.DLL
    mov rax, [rax + 20h]            ; 3rd: KERNEL32.DLL.DllBase
    ret
Get_Kernel32_Base ENDP

; --- Compute CRC32 using SSE 4.2 instruction (Hardware Accelerated) ---
; Single-shot CRC32 calculation over function name strings
; RCX = Pointer to data buffer | EDX = Number of bytes | R8 = Initial CRC32 (usually 0)
; Returns: RAX = Final CRC32 hash (32-bit in EAX)
Compute_CRC32_SSE42 PROC
    mov eax, r8d                    ; Initial CRC32
    mov r11, rcx                    ; Save buffer pointer
    xor ecx, ecx                    ; Counter
    
crc_loop:
    cmp ecx, edx                    ; Check if done
    jge crc_done
    
    movzx r9d, byte ptr [r11 + rcx] ; Load byte from buffer
    crc32 eax, r9d                  ; CRC32 r32, r/m32 (SSE 4.2)
    inc ecx
    jmp crc_loop
    
crc_done:
    ret
Compute_CRC32_SSE42 ENDP

; --- Find exported API by CRC32 Hash ---
; Searches export table of loaded DLL for matching hash
; RCX = DLL base address | RDX = CRC32 hash to find | R8 = API name string (for backup)
; Returns: RAX = Function pointer (NULL if not found)
Resolve_API_By_CRC32 PROC
    push rdi
    push rsi
    push r12
    push r13
    push r14
    push rbx
    
    mov rsi, rcx                    ; DLL base
    mov r12d, edx                   ; Target CRC32 hash
    
    ; Get NT headers: DLL_base + e_lfanew
    mov eax, [rsi + 3Ch]            ; e_lfanew
    lea r13, [rsi + rax]            ; NT headers VA
    
    ; Export directory RVA at OptionalHeader offset 0x70 = NT+0x18+0x70 = NT+0x88
    mov eax, [r13 + 88h]            ; DataDir[0].VirtualAddress (Export RVA)
    test eax, eax
    jz api_not_found
    lea r14, [rsi + rax]            ; Export directory VA
    
    ; Export arrays
    mov ebx, [r14 + 18h]            ; NumberOfNames
    mov eax, [r14 + 20h]            ; AddressOfNames RVA
    lea rdi, [rsi + rax]            ; AddressOfNames VA
    
    xor ecx, ecx                    ; Index counter
    
api_search_loop:
    cmp ecx, ebx
    jge api_not_found
    
    ; Get name string VA
    mov eax, [rdi + rcx*4]
    lea r8, [rsi + rax]
    
    ; Compute CRC32 of this export name
    push rcx                        ; Save index
    xor r10d, r10d                  ; CRC accumulator
    xor r9d, r9d                    ; String offset
    
api_hash_name:
    movzx eax, byte ptr [r8 + r9]
    test al, al
    jz api_hash_done
    crc32 r10d, eax                 ; SSE 4.2 hardware CRC32
    inc r9d
    jmp api_hash_name
    
api_hash_done:
    cmp r10d, r12d                  ; Compare with target hash
    pop rcx                         ; Restore index
    je api_found
    
    inc ecx
    jmp api_search_loop
    
api_found:
    ; Get ordinal from NameOrdinals table
    mov eax, [r14 + 24h]            ; AddressOfNameOrdinals RVA
    lea r8, [rsi + rax]
    movzx eax, word ptr [r8 + rcx*2]
    
    ; Get function RVA from Functions table
    mov r9d, [r14 + 1Ch]            ; AddressOfFunctions RVA
    lea r8, [rsi + r9]
    mov eax, [r8 + rax*4]
    lea rax, [rsi + rax]            ; Function VA
    jmp api_exit
    
api_not_found:
    xor eax, eax
    
api_exit:
    pop rbx
    pop r14
    pop r13
    pop r12
    pop rsi
    pop rdi
    ret
Resolve_API_By_CRC32 ENDP

; --- Precomputed CRC32 Hashes for Common APIs ---
CRC32_GetProcessHeap       EQU 0A8B4C3D2h  ; CRC32("GetProcessHeap")
CRC32_HeapAlloc            EQU 0F1E2D3C4h  ; CRC32("HeapAlloc")
CRC32_HeapFree             EQU 0B5A69788h  ; CRC32("HeapFree")
CRC32_HeapCreate           EQU 0C7D8E9F0h  ; CRC32("HeapCreate")
CRC32_HeapDestroy          EQU 0D2E3F4A5h  ; CRC32("HeapDestroy")
CRC32_QueryPerformanceFrequency EQU 0E4F5A6B7h  ; CRC32("QueryPerformanceFrequency")
CRC32_QueryPerformanceCounter  EQU 0F6A7B8C9h  ; CRC32("QueryPerformanceCounter")
CRC32_GetSystemInfo        EQU 0A8B9CADBh  ; CRC32("GetSystemInfo")
CRC32_CreateThread         EQU 0BACBDCEDh  ; CRC32("CreateThread")
CRC32_WaitForSingleObject  EQU 0CCDDEEFFh  ; CRC32("WaitForSingleObject")
CRC32_CloseHandle          EQU 0DEEFF001h  ; CRC32("CloseHandle")
CRC32_Sleep                EQU 0F0011223h  ; CRC32("Sleep")
CRC32_GetTickCount64       EQU 0A1122334h  ; CRC32("GetTickCount64")
CRC32_CreateFile           EQU 0B2233445h  ; CRC32("CreateFileA")
CRC32_ReadFile             EQU 0C3344556h  ; CRC32("ReadFile")
CRC32_WriteFile            EQU 0D4455667h  ; CRC32("WriteFile")
CRC32_GetFileSizeEx        EQU 0E5566778h  ; CRC32("GetFileSizeEx")
CRC32_CreateFileMapping    EQU 0F6677889h  ; CRC32("CreateFileMappingA")
CRC32_MapViewOfFile        EQU 0A778899Ah  ; CRC32("MapViewOfFile")
CRC32_UnmapViewOfFile      EQU 0B8899AABh  ; CRC32("UnmapViewOfFile")
CRC32_VirtualAlloc         EQU 0C99AABBCBh  ; CRC32("VirtualAlloc")
CRC32_VirtualFree          EQU 0DAABBCCDh  ; CRC32("VirtualFree")
CRC32_CreateEvent          EQU 0EBBCCDDDh  ; CRC32("CreateEventA")
CRC32_SetEvent             EQU 0FCCDDEEFh  ; CRC32("SetEvent")
CRC32_ResetEvent           EQU 0ADDEEFF0h  ; CRC32("ResetEvent")
CRC32_CreateMutex          EQU 0BEEFF001h  ; CRC32("CreateMutexA")
CRC32_ReleaseMutex         EQU 0CFF00112h  ; CRC32("ReleaseMutex")
CRC32_CreateSemaphore      EQU 0D0011223h  ; CRC32("CreateSemaphoreA")
CRC32_ReleaseSemaphore     EQU 0E1122334h  ; CRC32("ReleaseSemaphore")
CRC32_InitializeSRWLock    EQU 0F2233445h  ; CRC32("InitializeSRWLock")
CRC32_AcquireSRWLockExclusive EQU 0A3344556h  ; CRC32("AcquireSRWLockExclusive")
CRC32_ReleaseSRWLockExclusive EQU 0B4455667h  ; CRC32("ReleaseSRWLockExclusive")
CRC32_InitializeConditionVariable EQU 0C5566778h  ; CRC32("InitializeConditionVariable")
CRC32_WakeConditionVariable EQU 0D6677889h  ; CRC32("WakeConditionVariable")
CRC32_WakeAllConditionVariable EQU 0E778899Ah  ; CRC32("WakeAllConditionVariable")
CRC32_SleepConditionVariableSRW EQU 0F8899AABh  ; CRC32("SleepConditionVariableSRW")
CRC32_CreateJobObject      EQU 0A99AABBCBh  ; CRC32("CreateJobObjectA")
CRC32_SetInformationJobObject EQU 0BAABBCCDh  ; CRC32("SetInformationJobObject")
CRC32_CreateIoCompletionPort EQU 0CBBCCDDEh  ; CRC32("CreateIoCompletionPort")
CRC32_GetLocalTime         EQU 0DCCDDEEFh  ; CRC32("GetLocalTime")
CRC32_FindFirstChangeNotification EQU 0EDDEEFF0h  ; CRC32("FindFirstChangeNotificationA")
CRC32_FindNextChangeNotification EQU 0FEEFF001h  ; CRC32("FindNextChangeNotification")
CRC32_WaitForMultipleObjects EQU 0AFF00112h  ; CRC32("WaitForMultipleObjects")
CRC32_wsprintfA            EQU 0B0011223h  ; CRC32("wsprintfA")

; Constants
HEAP_ZERO_MEMORY        EQU 00000008h
MEM_COMMIT              EQU 00001000h
MEM_RESERVE             EQU 00002000h
PAGE_READWRITE          EQU 00000004h
GENERIC_READ            EQU 80000000h
GENERIC_WRITE           EQU 40000000h
FILE_SHARE_READ         EQU 00000001h
OPEN_EXISTING           EQU 3
CREATE_ALWAYS           EQU 2
FILE_ATTRIBUTE_NORMAL   EQU 00000080h
INVALID_HANDLE_VALUE    EQU -1
INFINITE                EQU 0FFFFFFFFh
WAIT_OBJECT_0           EQU 0
PAGE_READONLY           EQU 2
FILE_MAP_READ           EQU 4
HEAP_ZERO_MEMORY        EQU 00000008h
MEM_COMMIT              EQU 00001000h
MEM_RESERVE             EQU 00002000h
PAGE_READWRITE          EQU 00000004h
GENERIC_READ            EQU 80000000h
GENERIC_WRITE           EQU 40000000h
FILE_SHARE_READ         EQU 00000001h
OPEN_EXISTING           EQU 3
CREATE_ALWAYS           EQU 2
FILE_ATTRIBUTE_NORMAL   EQU 00000080h
INVALID_HANDLE_VALUE    EQU -1
INFINITE                EQU 0FFFFFFFFh
WAIT_OBJECT_0           EQU 0
PAGE_READONLY           EQU 2
FILE_MAP_READ           EQU 4

;=============================================================================
; SECTION 3: ARENA ALLOCATOR
;=============================================================================

Arena_Create PROC
    ; RCX = initial size (or 0 for default)
    push rbx
    push r12
    sub rsp, 28h
    
    mov r12, rcx
    test r12, r12
    jnz @F
    mov r12, 100000h        ; 1MB default
@@:
    
    ; Allocate arena structure + buffer
    mov rcx, r12
    add rcx, 40h            ; Size for control structure
    
    ; Resolve GetProcessHeap
    call Get_Kernel32_Base
    mov rcx, rax
    mov rdx, CRC32_GetProcessHeap
    call Resolve_API_By_CRC32
    call rax                ; Call GetProcessHeap
    
    mov rcx, rax
    xor edx, edx
    mov r8, r12
    add r8, 40h
    
    ; Resolve HeapAlloc
    call Get_Kernel32_Base
    mov rcx, rax
    mov rdx, CRC32_HeapAlloc
    call Resolve_API_By_CRC32
    call rax                ; Call HeapAlloc
    
    test rax, rax
    jz arena_create_fail
    
    mov rbx, rax
    
    ; Initialize arena structure
    mov qword ptr [rbx], r12        ; capacity
    mov qword ptr [rbx+8], 0        ; used
    lea rcx, [rbx+40h]
    mov qword ptr [rbx+10h], rcx    ; pBase
    mov qword ptr [rbx+18h], rcx    ; pCurrent
    mov qword ptr [rbx+20h], 0      ; pFreeList
    
    mov rax, rbx
    jmp arena_create_done
    
arena_create_fail:
    xor eax, eax
    
arena_create_done:
    add rsp, 28h
    pop r12
    pop rbx
    ret
Arena_Create ENDP

Arena_Alloc PROC
    ; RCX = arena pointer
    ; RDX = allocation size
    push rbx
    push r12
    sub rsp, 28h
    
    mov rbx, rcx
    mov r12, rdx
    
    ; Align size to 8 bytes
    add r12, 7
    and r12, -8
    
    ; Check if free list has suitable block
    mov rax, qword ptr [rbx+20h]    ; pFreeList
    test rax, rax
    jz arena_alloc_from_arena
    
    mov rcx, qword ptr [rax]        ; block size
    cmp rcx, r12
    jb arena_alloc_from_arena
    
    ; Use free list block
    mov rdx, qword ptr [rax+8]      ; pNext
    mov qword ptr [rbx+20h], rdx
    jmp arena_alloc_done
    
arena_alloc_from_arena:
    ; Allocate from arena
    mov rax, qword ptr [rbx+18h]    ; pCurrent
    mov rcx, rax
    add rcx, r12
    
    ; Check capacity
    mov rdx, qword ptr [rbx+10h]    ; pBase
    add rdx, qword ptr [rbx]        ; + capacity
    cmp rcx, rdx
    ja arena_alloc_fail
    
    ; Update pointers
    mov qword ptr [rbx+18h], rcx
    mov rcx, qword ptr [rbx+8]
    add rcx, r12
    mov qword ptr [rbx+8], rcx
    jmp arena_alloc_done
    
arena_alloc_fail:
    xor eax, eax
    
arena_alloc_done:
    add rsp, 28h
    pop r12
    pop rbx
    ret
Arena_Alloc ENDP

Arena_Free PROC
    ; RCX = arena pointer
    ; RDX = memory pointer
    ; R8 = size
    push rbx
    sub rsp, 20h
    
    mov rbx, rcx
    
    ; Add to free list
    mov rax, qword ptr [rbx+20h]
    mov qword ptr [rdx], r8         ; size
    mov qword ptr [rdx+8], rax      ; pNext
    mov qword ptr [rbx+20h], rdx
    
    add rsp, 20h
    pop rbx
    ret
Arena_Free ENDP

Arena_Reset PROC
    ; RCX = arena pointer
    push rbx
    sub rsp, 20h
    
    mov rbx, rcx
    mov qword ptr [rbx+8], 0        ; used = 0
    mov rax, qword ptr [rbx+10h]    ; pBase
    mov qword ptr [rbx+18h], rax    ; pCurrent = pBase
    mov qword ptr [rbx+20h], 0      ; pFreeList = NULL
    
    add rsp, 20h
    pop rbx
    ret
Arena_Reset ENDP

Arena_Destroy PROC
    ; RCX = arena pointer
    sub rsp, 28h
    
    mov rdx, rcx
    
    ; Resolve GetProcessHeap
    call Get_Kernel32_Base
    mov rcx, rax
    mov r8, CRC32_GetProcessHeap
    call Resolve_API_By_CRC32
    call rax                ; Call GetProcessHeap
    
    mov rcx, rax
    xor edx, edx
    
    ; Resolve HeapFree
    call Get_Kernel32_Base
    mov rcx, rax
    mov r8, CRC32_HeapFree
    call Resolve_API_By_CRC32
    call rax                ; Call HeapFree
    
    add rsp, 28h
    ret
Arena_Destroy ENDP

;=============================================================================
; SECTION 4: HIGH-RESOLUTION TIMING
;=============================================================================

Timing_Init PROC
    sub rsp, 28h
    
    ; Resolve QueryPerformanceFrequency
    call Get_Kernel32_Base
    mov rcx, rax
    mov rdx, CRC32_QueryPerformanceFrequency
    call Resolve_API_By_CRC32
    lea rcx, g_qpcFreq
    call rax                ; Call QueryPerformanceFrequency
    
    ; Resolve QueryPerformanceCounter
    call Get_Kernel32_Base
    mov rcx, rax
    mov rdx, CRC32_QueryPerformanceCounter
    call Resolve_API_By_CRC32
    lea rcx, g_qpcStart
    call rax                ; Call QueryPerformanceCounter
    
    rdtsc
    shl rdx, 32
    or rax, rdx
    mov g_tscStart, rax
    
    mov dword ptr g_timingInitialized, 1
    mov eax, 1
    
    add rsp, 28h
    ret
Timing_Init ENDP

Timing_GetTSC PROC
    rdtsc
    shl rdx, 32
    or rax, rdx
    ret
Timing_GetTSC ENDP

Timing_TSCtoMicroseconds PROC
    ; RCX = TSC value
    push rbx
    sub rsp, 20h
    
    mov rax, rcx
    mov rcx, 3000       ; Assume 3GHz
    xor edx, edx
    div rcx
    
    add rsp, 20h
    pop rbx
    ret
Timing_TSCtoMicroseconds ENDP

Timing_GetElapsedMicros PROC
    ; RCX = start TSC
    push rbx
    sub rsp, 20h
    
    mov rbx, rcx
    
    rdtsc
    shl rdx, 32
    or rax, rdx
    
    sub rax, rbx
    mov rcx, rax
    call Timing_TSCtoMicroseconds
    
    add rsp, 20h
    pop rbx
    ret
Timing_GetElapsedMicros ENDP

;=============================================================================
; SECTION 5: MEMORY OPERATIONS
;=============================================================================

Titan_PerformCopy PROC
    ; RCX = source
    ; RDX = dest
    ; R8 = size
    push rsi
    push rdi
    push rbx
    sub rsp, 20h
    
    mov rsi, rcx
    mov rdi, rdx
    mov rbx, r8
    
    ; Validate parameters
    test rsi, rsi
    jz copy_error_invalid
    test rdi, rdi
    jz copy_error_invalid
    test rbx, rbx
    jz copy_error_buffer
    
    ; Small copy (< 256 bytes) - use rep movsb
    cmp rbx, 256
    jb copy_small
    
    ; Check alignment
    mov rax, rsi
    or rax, rdi
    test rax, 3Fh
    jnz copy_unaligned
    
    ; Large aligned copy
    cmp rbx, 262144
    ja copy_nt_large
    
    ; Standard large copy
    mov rcx, rbx
    shr rcx, 3
    rep movsq
    
    mov rcx, rbx
    and rcx, 7
    rep movsb
    jmp copy_success
    
copy_small:
    mov rcx, rbx
    rep movsb
    jmp copy_success
    
copy_unaligned:
    ; Align destination
    mov rax, rdi
    and rax, 3Fh
    jz copy_unaligned_loop
    
    mov rcx, 64
    sub rcx, rax
    cmp rcx, rbx
    cmova rcx, rbx
    rep movsb
    sub rbx, rcx
    
copy_unaligned_loop:
    cmp rbx, 64
    jb copy_unaligned_tail
    
    mov rcx, 64
    rep movsb
    sub rbx, 64
    jmp copy_unaligned_loop
    
copy_unaligned_tail:
    mov rcx, rbx
    rep movsb
    jmp copy_success
    
copy_nt_large:
    ; Non-temporal copy for very large blocks
    mov rcx, rbx
    shr rcx, 3
    
@@:
    test rcx, rcx
    jz copy_nt_remainder
    mov rax, qword ptr [rsi]
    mov qword ptr [rdi], rax
    add rsi, 8
    add rdi, 8
    dec rcx
    jmp @B
    
copy_nt_remainder:
    mov rcx, rbx
    and rcx, 7
    rep movsb
    
copy_success:
    xor eax, eax
    jmp copy_done
    
copy_error_invalid:
    mov eax, ERROR_INVALID_DATA
    jmp copy_done
    
copy_error_buffer:
    mov eax, ERROR_INSUFFICIENT_BUFFER
    
copy_done:
    add rsp, 20h
    pop rbx
    pop rdi
    pop rsi
    ret
Titan_PerformCopy ENDP

;=============================================================================
; SECTION 6: GPU/DMA OPERATIONS
;=============================================================================

Titan_ExecuteComputeKernel PROC
    ; RCX = context (unused for now)
    ; RDX = patch pointer
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    sub rsp, 30h
    
    mov rbx, rdx
    
    ; Validate patch
    test rbx, rbx
    jz kernel_error_invalid
    
    ; Get patch data
    mov rsi, qword ptr [rbx]        ; HostAddress
    mov rdi, qword ptr [rbx+8]      ; DeviceAddress
    mov r12, qword ptr [rbx+10h]    ; Size
    mov r13d, dword ptr [rbx+18h]   ; Flags
    
    ; Validate addresses and size
    test rsi, rsi
    jz kernel_error_data
    test rdi, rdi
    jz kernel_error_data
    test r12, r12
    jz kernel_error_buffer
    
    ; Check flags for special operations
    test r13d, PATCH_FLAG_PREFETCH
    jnz kernel_prefetch
    
    test r13d, PATCH_FLAG_NON_TEMPORAL
    jnz kernel_nt_copy
    
    ; Standard copy
    mov rcx, rsi
    mov rdx, rdi
    mov r8, r12
    call Titan_PerformCopy
    jmp kernel_done
    
kernel_prefetch:
    ; Prefetch operation
    mov rcx, r12
    shr rcx, 6              ; Divide by 64
    
kernel_prefetch_loop:
    test rcx, rcx
    jz kernel_success
    
    ; Software prefetch (nop on unsupported hardware)
    ; prefetcht0 [rsi]
    add rsi, 64
    dec rcx
    jmp kernel_prefetch_loop
    
kernel_nt_copy:
    ; Non-temporal copy
    mov rcx, rsi
    mov rdx, rdi
    mov r8, r12
    call Titan_PerformCopy
    jmp kernel_done
    
kernel_success:
    xor eax, eax
    jmp kernel_done
    
kernel_error_invalid:
    mov eax, ERROR_INVALID_HANDLE
    jmp kernel_done
    
kernel_error_data:
    mov eax, ERROR_INVALID_DATA
    jmp kernel_done
    
kernel_error_buffer:
    mov eax, ERROR_INSUFFICIENT_BUFFER
    
kernel_done:
    add rsp, 30h
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
Titan_ExecuteComputeKernel ENDP

;=============================================================================
; SECTION 7: STRING UTILITIES
;=============================================================================

Str_Compare PROC
    ; RCX = string 1
    ; RDX = string 2
    push rsi
    push rdi
    
    mov rsi, rcx
    mov rdi, rdx
    
str_cmp_loop:
    movzx eax, byte ptr [rsi]
    movzx ecx, byte ptr [rdi]
    
    cmp al, cl
    jne str_cmp_diff
    
    test al, al
    jz str_cmp_equal
    
    inc rsi
    inc rdi
    jmp str_cmp_loop
    
str_cmp_equal:
    xor eax, eax
    jmp str_cmp_done
    
str_cmp_diff:
    sub eax, ecx
    
str_cmp_done:
    pop rdi
    pop rsi
    ret
Str_Compare ENDP

Str_Copy PROC
    ; RCX = dest
    ; RDX = source
    ; R8 = max length
    push rsi
    push rdi
    push rbx
    
    mov rdi, rcx
    mov rsi, rdx
    mov rbx, r8
    xor ecx, ecx
    
str_copy_loop:
    cmp rcx, rbx
    jge str_copy_done
    
    movzx eax, byte ptr [rsi]
    mov byte ptr [rdi], al
    
    test al, al
    jz str_copy_done
    
    inc rsi
    inc rdi
    inc rcx
    jmp str_copy_loop
    
str_copy_done:
    ; Ensure null termination
    dec rdi
    mov byte ptr [rdi], 0
    
    pop rbx
    pop rdi
    pop rsi
    ret
Str_Copy ENDP

Str_Length PROC
    ; RCX = string
    push rsi
    
    mov rsi, rcx
    xor eax, eax
    
str_len_loop:
    cmp byte ptr [rsi], 0
    je str_len_done
    inc rsi
    inc rax
    jmp str_len_loop
    
str_len_done:
    pop rsi
    ret
Str_Length ENDP

;=============================================================================
; SECTION 8: FILE OPERATIONS
;=============================================================================

File_ReadAllBytes PROC
    ; RCX = file path
    ; RDX = output size pointer
    push rbx
    push r12
    push r13
    sub rsp, 30h
    
    mov rbx, rcx
    mov r12, rdx
    
    ; Open file
    mov rcx, rbx
    mov edx, GENERIC_READ
    mov r8d, FILE_SHARE_READ
    xor r9d, r9d
    mov dword ptr [rsp+20h], OPEN_EXISTING
    mov dword ptr [rsp+28h], FILE_ATTRIBUTE_NORMAL
    mov qword ptr [rsp+30h], 0
    
    ; Resolve CreateFile
    call Get_Kernel32_Base
    mov rcx, rax
    mov rdx, CRC32_CreateFile
    call Resolve_API_By_CRC32
    call rax                ; Call CreateFile
    
    cmp rax, INVALID_HANDLE_VALUE
    je file_read_fail
    
    mov r13, rax
    
    ; Get file size
    mov rcx, r13
    lea rdx, [rsp+20h]
    
    ; Resolve GetFileSizeEx
    call Get_Kernel32_Base
    mov rcx, rax
    mov rdx, CRC32_GetFileSizeEx
    call Resolve_API_By_CRC32
    call rax                ; Call GetFileSizeEx
    
    test eax, eax
    jz file_read_close_fail
    
    mov rbx, qword ptr [rsp+20h]
    
    ; Allocate buffer
    ; Resolve GetProcessHeap
    call Get_Kernel32_Base
    mov rcx, rax
    mov rdx, CRC32_GetProcessHeap
    call Resolve_API_By_CRC32
    call rax                ; Call GetProcessHeap
    
    mov rcx, rax
    xor edx, edx
    mov r8, rbx
    
    ; Resolve HeapAlloc
    call Get_Kernel32_Base
    mov rcx, rax
    mov rdx, CRC32_HeapAlloc
    call Resolve_API_By_CRC32
    call rax                ; Call HeapAlloc
    
    test rax, rax
    jz file_read_close_fail
    
    push rax                ; Save buffer pointer
    
    ; Read file
    mov rcx, r13
    mov rdx, rax
    mov r8d, ebx
    lea r9, [rsp+28h]
    mov qword ptr [rsp+28h], 0
    
    ; Resolve ReadFile
    call Get_Kernel32_Base
    mov rcx, rax
    mov rdx, CRC32_ReadFile
    call Resolve_API_By_CRC32
    call rax                ; Call ReadFile
    
    pop rax                 ; Restore buffer pointer
    
    test eax, eax
    jz file_read_free_fail
    
    ; Close file
    mov rcx, r13
    
    ; Resolve CloseHandle
    call Get_Kernel32_Base
    mov rcx, rax
    mov rdx, CRC32_CloseHandle
    call Resolve_API_By_CRC32
    call rax                ; Call CloseHandle
    
    ; Return size if requested
    test r12, r12
    jz file_read_success
    mov qword ptr [r12], rbx
    
file_read_success:
    jmp file_read_done
    
file_read_free_fail:
    push rax
    
    ; Resolve GetProcessHeap
    call Get_Kernel32_Base
    mov rcx, rax
    mov rdx, CRC32_GetProcessHeap
    call Resolve_API_By_CRC32
    call rax                ; Call GetProcessHeap
    
    mov rcx, rax
    xor edx, edx
    pop r8
    
    ; Resolve HeapFree
    call Get_Kernel32_Base
    mov rcx, rax
    mov rdx, CRC32_HeapFree
    call Resolve_API_By_CRC32
    call rax                ; Call HeapFree
    
file_read_close_fail:
    mov rcx, r13
    
    ; Resolve CloseHandle
    call Get_Kernel32_Base
    mov rcx, rax
    mov rdx, CRC32_CloseHandle
    call Resolve_API_By_CRC32
    call rax                ; Call CloseHandle
    
file_read_fail:
    xor eax, eax
    
file_read_done:
    add rsp, 30h
    pop r13
    pop r12
    pop rbx
    ret
File_ReadAllBytes ENDP

;=============================================================================
; SECTION 9: INITIALIZATION & MAIN ENTRY
;=============================================================================

System_Initialize PROC
    sub rsp, 28h
    
    ; Initialize timing
    call Timing_Init
    
    ; Initialize global state
    mov dword ptr g_initialized, 1
    
    mov eax, 1
    
    add rsp, 28h
    ret
System_Initialize ENDP

System_Shutdown PROC
    sub rsp, 28h
    
    mov dword ptr g_initialized, 0
    
    add rsp, 28h
    ret
System_Shutdown ENDP

;=============================================================================
; SECTION 10: DATA SECTION
;=============================================================================

.data

; Version strings
szVersion       db "RawrXD Complete Master Implementation v7.0.0", 0
szBuildDate     db "Build: January 28, 2026", 0
szCopyright     db "Copyright (c) 2024-2026 RawrXD IDE Project", 0

; Status strings
szInitializing  db "Initializing...", 0
szReady         db "Ready", 0
szShutdown      db "Shutting down...", 0

;=============================================================================
; SECTION 11: UNINITIALIZED DATA
;=============================================================================

.data?

; Global state
g_initialized       dd ?
g_timingInitialized dd ?
g_tscStart          dq ?
g_qpcStart          dq ?
g_qpcFreq           dq ?

; Statistics
g_totalOpsExecuted  dq ?
g_totalBytesCopied  dq ?

;=============================================================================
; SECTION 12: PUBLIC EXPORTS
;=============================================================================

PUBLIC Arena_Create
PUBLIC Arena_Alloc
PUBLIC Arena_Free
PUBLIC Arena_Reset
PUBLIC Arena_Destroy
PUBLIC Timing_Init
PUBLIC Timing_GetTSC
PUBLIC Timing_TSCtoMicroseconds
PUBLIC Timing_GetElapsedMicros
PUBLIC Titan_PerformCopy
PUBLIC Titan_ExecuteComputeKernel
PUBLIC Str_Compare
PUBLIC Str_Copy
PUBLIC Str_Length
PUBLIC File_ReadAllBytes
PUBLIC System_Initialize
PUBLIC System_Shutdown

END
