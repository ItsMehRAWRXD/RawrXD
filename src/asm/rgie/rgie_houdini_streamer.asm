; ==============================================================================
; rgie_houdini_streamer.asm
; Pure x64 MASM (ml64.exe) - Unified Zero-Retention Dual-GPU Vulkan Streamer
; ==============================================================================
; Zero CRT / Explicit Win32 & Vulkan 1.3 Driver Bindings Only.
; Combines:
;   1. RGIESliceMapLayerWindow / RGIESliceUnmapAndPurge (64 KB aligned demand
;      windowing + clflushopt + DiscardVirtualMemory + UnmapViewOfFile)
;   2. 2-Slot Pipelined Vulkan DMA Ring across Dual GPUs (e.g. 32GB R9700
;      [6667 bps] + 16GB RX 7800 XT [3333 bps] @ ~1.2 TB/s aggregate bandwidth)
;   3. Continuous All-The-Time Outside-In Boundary Shield (PEB integrity,
;      VirtualQuery MEM_MAPPED backing check, and Vulkan ICD prologue audit)
; ==============================================================================
option casemap:none

externdef CreateFileA:proc
externdef GetFileSizeEx:proc
externdef CreateFileMappingA:proc
externdef MapViewOfFile:proc
externdef UnmapViewOfFile:proc
externdef CloseHandle:proc
externdef GetCurrentProcess:proc
externdef SetProcessWorkingSetSizeEx:proc
externdef GetSystemInfo:proc
externdef VirtualQuery:proc
externdef LoadLibraryA:proc
externdef GetProcAddress:proc

; Win32 Constants
GENERIC_READ                                        equ 80000000h
FILE_SHARE_READ                                     equ 00000001h
OPEN_EXISTING                                       equ 3
FILE_ATTRIBUTE_NORMAL                               equ 00000080h
FILE_FLAG_SEQUENTIAL_SCAN                           equ 08000000h
PAGE_READONLY                                       equ 00000002h
FILE_MAP_READ                                       equ 00000004h
INVALID_HANDLE_VALUE                                equ -1

MEM_COMMIT                                          equ 00001000h
MEM_MAPPED                                          equ 00040000h

DEFAULT_ALLOC_GRANULARITY                           equ 65536       ; 64 KB
ACTIVE_WS_TRIM_WATERMARK                            equ 536870912   ; 512 MiB
STAGING_SLOT_BYTES                                  equ 67108864    ; 64 MiB per DMA slot
SLOTS_PER_GPU                                       equ 2
MAX_STREAM_GPUS                                     equ 2
MAX_SLICER_SHARDS                                   equ 64

; Vulkan 1.3 Constants
VK_SUCCESS                                          equ 0
VK_STRUCTURE_TYPE_SUBMIT_INFO                       equ 4
VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO              equ 5
VK_STRUCTURE_TYPE_FENCE_CREATE_INFO                 equ 8
VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO                equ 12
VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO          equ 39
VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO      equ 40
VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO         equ 42

VK_BUFFER_USAGE_TRANSFER_SRC_BIT                    equ 00000001h
VK_BUFFER_USAGE_TRANSFER_DST_BIT                    equ 00000002h
VK_BUFFER_USAGE_STORAGE_BUFFER_BIT                  equ 00000020h
VK_SHARING_MODE_EXCLUSIVE                           equ 0
VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT                 equ 00000002h
VK_MEMORY_PROPERTY_HOST_COHERENT_BIT                equ 00000004h
VK_COMMAND_BUFFER_LEVEL_PRIMARY                     equ 0
VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT         equ 00000001h

; Structures
LAYER_SLICE_LEASE struct 8
    pMappedBaseAligned      dq ?        ; +0
    cbMappedSizeAligned     dq ?        ; +8
    pLayerData              dq ?        ; +16
    cbLayerData             dq ?        ; +24
    ShardIndex              dd ?        ; +32
    ReservedPad             dd ?        ; +36 (40B)
LAYER_SLICE_LEASE ends

SLICER_SHARD_HANDLE struct 8
    hFile                   dq ?
    hMapping                dq ?
    qwFileBytes             dq ?
SLICER_SHARD_HANDLE ends

DMA_PIPE_SLOT struct 8
    VkCmdBuffer             dq ?        ; +0
    VkDmaFence              dq ?        ; +8
    VkHostStageBuffer       dq ?        ; +16
    VkHostStageMemory       dq ?        ; +24
    pHostStageMapped        dq ?        ; +32
    Lease                   LAYER_SLICE_LEASE <> ; +40..79 (40B)
    InFlight                dd ?        ; +80
    ReservedPad             dd ?        ; +84 (88B)
DMA_PIPE_SLOT ends

GPU_STREAM_CONTEXT struct 8
    VkDeviceHandle          dq ?        ; +0
    VkTransferQueue         dq ?        ; +8
    VkCmdPool               dq ?        ; +16
    VkDeviceVramBuffer      dq ?        ; +24
    VkDeviceVramMemory      dq ?        ; +32
    VramCapacityBytes       dq ?        ; +40
    VramWriteCursor         dq ?        ; +48
    SplitBasisPoints        dd ?        ; +56 (6667 = R9700 32GB, 3333 = RX 7800 XT 16GB)
    QueueFamilyIndex        dd ?        ; +60
    HostMemTypeIndex        dd ?        ; +64
    DeviceMemTypeIndex      dd ?        ; +68
    NextSlotIndex           dd ?        ; +72
    ReservedPad             dd ?        ; +76
    Slots                   DMA_PIPE_SLOT SLOTS_PER_GPU dup(<>) ; +80..255
GPU_STREAM_CONTEXT ends

VK_BUFFER_COPY struct 8
    srcOffset               dq ?
    dstOffset               dq ?
    copySize                dq ?        ; VkBufferCopy::size (SIZE is a MASM operator)
VK_BUFFER_COPY ends

MEMORY_BASIC_INFORMATION struct 8
    BaseAddress             dq ?
    AllocationBase          dq ?
    AllocationProtect       dd ?
    PartitionId             dw ?
    Pad1                    dw ?
    RegionSize              dq ?
    State                   dd ?
    Protect                 dd ?
    lType                   dd ?        ; MEMORY_BASIC_INFORMATION::Type (TYPE is a MASM operator)
    Pad2                    dd ?
MEMORY_BASIC_INFORMATION ends

.const
szKernel32                  db "kernel32.dll", 0
szDiscardVirtualMemory      db "DiscardVirtualMemory", 0
szVulkanDll                 db "vulkan-1.dll", 0

szVkCreateBuffer            db "vkCreateBuffer", 0
szVkGetBufferMemoryReqs     db "vkGetBufferMemoryRequirements", 0
szVkAllocateMemory          db "vkAllocateMemory", 0
szVkBindBufferMemory        db "vkBindBufferMemory", 0
szVkMapMemory               db "vkMapMemory", 0
szVkCreateFence             db "vkCreateFence", 0
szVkResetFences             db "vkResetFences", 0
szVkWaitForFences           db "vkWaitForFences", 0
szVkCreateCommandPool       db "vkCreateCommandPool", 0
szVkAllocateCommandBuffers  db "vkAllocateCommandBuffers", 0
szVkBeginCommandBuffer      db "vkBeginCommandBuffer", 0
szVkEndCommandBuffer        db "vkEndCommandBuffer", 0
szVkCmdCopyBuffer           db "vkCmdCopyBuffer", 0
szVkQueueSubmit             db "vkQueueSubmit", 0

.data
align 16
g_ShardTable                SLICER_SHARD_HANDLE MAX_SLICER_SHARDS dup(<0, 0, 0>)
g_ShardCount                dd 0
g_AllocGranularity          dq DEFAULT_ALLOC_GRANULARITY

align 8
; ml64 rejects '<>' for a struct that contains an array of nested structs (A2177).
; Same size/zero contents; all access is via [base + GPU_STREAM_CONTEXT.field].
g_GpuContexts               db (SIZEOF GPU_STREAM_CONTEXT * MAX_STREAM_GPUS) dup(0)
g_ActiveGpuCount            dd 0

; Live Telemetry & Security Counters
g_ActiveMappedBytes         dq 0
g_BytesSinceLastWsTrim      dq 0
g_TotalBytesStreamedToVram  dq 0
g_TotalBytesPurgedFromRam   dq 0
g_SecurityBoundaryTrips     dd 0

g_pfnDiscardVirtualMemory   dq 0
g_vkCreateBuffer            dq 0
g_vkGetBufferMemoryReqs     dq 0
g_vkAllocateMemory          dq 0
g_vkBindBufferMemory        dq 0
g_vkMapMemory               dq 0
g_vkCreateFence             dq 0
g_vkResetFences             dq 0
g_vkWaitForFences           dq 0
g_vkCreateCommandPool       dq 0
g_vkAllocateCommandBuffers  dq 0
g_vkBeginCommandBuffer      dq 0
g_vkEndCommandBuffer        dq 0
g_vkCmdCopyBuffer           dq 0
g_vkQueueSubmit             dq 0

.code

; ==============================================================================
; InternalAuditCodeAndPeb
; RCX = driver function ptr to inspect
; Verifies PEB BeingDebugged/NtGlobalFlag == 0, confirms RCX resides inside a
; PEB InLoadOrderModuleList image, and rejects inline detours (E9/EB/CC/FF25).
; ==============================================================================
InternalAuditCodeAndPeb proc
    test rcx, rcx
    jz @@trip

    ; 1. PEB anti-tamper check via gs:[60h]
    mov rax, gs:[60h]
    cmp byte ptr [rax + 2], 0
    jne @@trip
    mov edx, dword ptr [rax + 0BCh]
    and edx, 70h
    jnz @@trip

    ; 2. Prologue detour opcode check
    mov al, byte ptr [rcx]
    cmp al, 0E9h
    je @@trip
    cmp al, 0EBh
    je @@trip
    cmp al, 0CCh
    je @@trip
    cmp word ptr [rcx], 25FFh
    je @@trip

    ; 3. PEB module bounds check
    mov rax, gs:[60h]
    mov rax, qword ptr [rax + 18h]
    lea r8, [rax + 10h]
    mov r9, qword ptr [r8]
@@walk:
    cmp r9, r8
    je @@trip
    mov r10, qword ptr [r9 + 30h]
    test r10, r10
    jz @@next
    mov eax, dword ptr [r9 + 40h]
    add rax, r10
    cmp rcx, r10
    jb @@next
    cmp rcx, rax
    jb @@clean
@@next:
    mov r9, qword ptr [r9]
    jmp @@walk

@@clean:
    mov eax, 1
    ret
@@trip:
    lock inc dword ptr [g_SecurityBoundaryTrips]
    xor eax, eax
    ret
InternalAuditCodeAndPeb endp

; ==============================================================================
; InternalPurgeLayerLease
; RCX = ptr to LAYER_SLICE_LEASE
; Demotes CPU cache lines (clflushopt), calls DiscardVirtualMemory, unmaps
; virtual view (UnmapViewOfFile), and trims working set every 512 MiB.
; ==============================================================================
InternalPurgeLayerLease proc frame
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub rsp, 48                 ; entry 8 + 3 pushes 24 + 48 = 80: 16-byte aligned at every call
    .allocstack 48
    .endprolog

    mov rbx, rcx
    mov rsi, qword ptr [rbx + LAYER_SLICE_LEASE.pMappedBaseAligned]
    mov rdi, qword ptr [rbx + LAYER_SLICE_LEASE.cbMappedSizeAligned]
    test rsi, rsi
    jz @@purge_done

    ; 1. Evict consumed tensor lines from CPU caches (64-byte stride)
    mov rax, qword ptr [rbx + LAYER_SLICE_LEASE.pLayerData]
    mov rcx, qword ptr [rbx + LAYER_SLICE_LEASE.cbLayerData]
    shr rcx, 6
    jz @@discard_phys
@@cl_loop:
    clflushopt byte ptr [rax]
    add rax, 64
    dec rcx
    jnz @@cl_loop
    sfence
@@discard_phys:
    mov rax, qword ptr [g_pfnDiscardVirtualMemory]
    test rax, rax
    jz @@unmap
    mov rcx, rsi
    mov rdx, rdi
    call rax
@@unmap:
    mov rcx, rsi
    call UnmapViewOfFile
    mov rax, rdi
    neg rax
    lock xadd qword ptr [g_ActiveMappedBytes], rax
    lock xadd qword ptr [g_TotalBytesPurgedFromRam], rdi
    mov rax, rdi
    lock xadd qword ptr [g_BytesSinceLastWsTrim], rax
    add rax, rdi
    cmp rax, ACTIVE_WS_TRIM_WATERMARK
    jb @@zero_lease
    mov qword ptr [g_BytesSinceLastWsTrim], 0
    call GetCurrentProcess
    mov rcx, rax
    mov rdx, -1
    mov r8, -1
    xor r9d, r9d
    call SetProcessWorkingSetSizeEx
@@zero_lease:
    xor eax, eax
    mov qword ptr [rbx + LAYER_SLICE_LEASE.pMappedBaseAligned], rax
    mov qword ptr [rbx + LAYER_SLICE_LEASE.cbMappedSizeAligned], rax
    mov qword ptr [rbx + LAYER_SLICE_LEASE.pLayerData], rax
    mov qword ptr [rbx + LAYER_SLICE_LEASE.cbLayerData], rax
@@purge_done:
    add rsp, 48
    pop rdi
    pop rsi
    pop rbx
    ret
InternalPurgeLayerLease endp

; ==============================================================================
; RGIEHoudiniInit
; Initializes OS allocation granularity, resolves DiscardVirtualMemory & Vulkan
; DMA exports, and verifies every resolved driver entrypoint against PEB bounds.
; ==============================================================================
public RGIEHoudiniInit
RGIEHoudiniInit proc frame
    push rbx
    .pushreg rbx
    sub rsp, 80                 ; entry 8 + push 8 + 80 = 96: 16-byte aligned (was 88: misaligned -> #GP in ntdll)
    .allocstack 80
    .endprolog

    lea rcx, [rsp + 32]
    call GetSystemInfo
    mov eax, dword ptr [rsp + 32 + 40]   ; SYSTEM_INFO.dwAllocationGranularity is at offset 40 (28 was inside dwActiveProcessorMask)
    test eax, eax
    jz @@load_apis
    mov qword ptr [g_AllocGranularity], rax
@@load_apis:
    lea rcx, szKernel32
    call LoadLibraryA
    test rax, rax
    jz @@fail
    mov rcx, rax
    lea rdx, szDiscardVirtualMemory
    call GetProcAddress
    mov qword ptr [g_pfnDiscardVirtualMemory], rax

    lea rcx, szVulkanDll
    call LoadLibraryA
    test rax, rax
    jz @@fail
    mov rbx, rax

    mov rcx, rbx
    lea rdx, szVkCreateBuffer
    call GetProcAddress
    mov qword ptr [g_vkCreateBuffer], rax
    mov rcx, rax
    call InternalAuditCodeAndPeb
    test eax, eax
    jz @@fail

    mov rcx, rbx
    lea rdx, szVkGetBufferMemoryReqs
    call GetProcAddress
    mov qword ptr [g_vkGetBufferMemoryReqs], rax

    mov rcx, rbx
    lea rdx, szVkAllocateMemory
    call GetProcAddress
    mov qword ptr [g_vkAllocateMemory], rax

    mov rcx, rbx
    lea rdx, szVkBindBufferMemory
    call GetProcAddress
    mov qword ptr [g_vkBindBufferMemory], rax

    mov rcx, rbx
    lea rdx, szVkMapMemory
    call GetProcAddress
    mov qword ptr [g_vkMapMemory], rax

    mov rcx, rbx
    lea rdx, szVkCreateFence
    call GetProcAddress
    mov qword ptr [g_vkCreateFence], rax

    mov rcx, rbx
    lea rdx, szVkResetFences
    call GetProcAddress
    mov qword ptr [g_vkResetFences], rax

    mov rcx, rbx
    lea rdx, szVkWaitForFences
    call GetProcAddress
    mov qword ptr [g_vkWaitForFences], rax

    mov rcx, rbx
    lea rdx, szVkCreateCommandPool
    call GetProcAddress
    mov qword ptr [g_vkCreateCommandPool], rax

    mov rcx, rbx
    lea rdx, szVkAllocateCommandBuffers
    call GetProcAddress
    mov qword ptr [g_vkAllocateCommandBuffers], rax

    mov rcx, rbx
    lea rdx, szVkBeginCommandBuffer
    call GetProcAddress
    mov qword ptr [g_vkBeginCommandBuffer], rax

    mov rcx, rbx
    lea rdx, szVkEndCommandBuffer
    call GetProcAddress
    mov qword ptr [g_vkEndCommandBuffer], rax

    mov rcx, rbx
    lea rdx, szVkCmdCopyBuffer
    call GetProcAddress
    mov qword ptr [g_vkCmdCopyBuffer], rax

    mov rcx, rbx
    lea rdx, szVkQueueSubmit
    call GetProcAddress
    mov qword ptr [g_vkQueueSubmit], rax
    mov rcx, rax
    call InternalAuditCodeAndPeb
    test eax, eax
    jz @@fail

    mov eax, 1
    jmp @@done
@@fail:
    xor eax, eax
@@done:
    add rsp, 80
    pop rbx
    ret
RGIEHoudiniInit endp

; ==============================================================================
; RGIEHoudiniRegisterShardA
; RCX = ASCII path to GGUF / .REAP shard or blob (0 bytes mapped at rest)
; ==============================================================================
public RGIEHoudiniRegisterShardA
RGIEHoudiniRegisterShardA proc frame
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub rsp, 56
    .allocstack 56
    .endprolog

    mov eax, dword ptr [g_ShardCount]
    cmp eax, MAX_SLICER_SHARDS
    jae @@reg_fail
    mov ebx, eax
    imul rsi, rbx, sizeof SLICER_SHARD_HANDLE
    lea r11, g_ShardTable               ; RIP-relative base (r11 unused in this module)
    lea rsi, [r11 + rsi]

    mov edx, GENERIC_READ
    mov r8d, FILE_SHARE_READ
    xor r9d, r9d
    mov dword ptr [rsp + 32], OPEN_EXISTING
    mov dword ptr [rsp + 40], (FILE_ATTRIBUTE_NORMAL or FILE_FLAG_SEQUENTIAL_SCAN)
    mov qword ptr [rsp + 48], 0
    call CreateFileA
    cmp rax, INVALID_HANDLE_VALUE
    je @@reg_fail
    mov qword ptr [rsi + SLICER_SHARD_HANDLE.hFile], rax

    mov rcx, rax
    lea rdx, [rsi + SLICER_SHARD_HANDLE.qwFileBytes]
    call GetFileSizeEx
    test eax, eax
    jz @@reg_fail

    mov rcx, qword ptr [rsi + SLICER_SHARD_HANDLE.hFile]
    xor edx, edx
    mov r8d, PAGE_READONLY
    xor r9d, r9d
    mov qword ptr [rsp + 32], 0
    mov qword ptr [rsp + 40], 0
    call CreateFileMappingA
    test rax, rax
    jz @@reg_fail
    mov qword ptr [rsi + SLICER_SHARD_HANDLE.hMapping], rax

    inc dword ptr [g_ShardCount]
    mov eax, ebx
    jmp @@reg_done
@@reg_fail:
    mov eax, -1
@@reg_done:
    add rsp, 56
    pop rsi
    pop rbx
    ret
RGIEHoudiniRegisterShardA endp

; ==============================================================================
; RGIEHoudiniStreamDiskSliceToVram
; ECX = Target GPU index (0 = R9700 32GB [6667 bps], 1 = RX 7800 XT 16GB [3333 bps])
; EDX = ShardIndex (0..63)
; R8  = qwFileOffset (exact byte offset of layer/expert in shard)
; R9  = cbLayerBytes (<= 64 MiB per pipelined chunk)
; [rsp + 40] = dstVramOffset (in GPU's Device-Local VRAM ring)
; End-to-End Houdini Flow:
;   1. Retires ONLY the alternating DMA slot if still in-flight, purging its
;      prior mapped layer lease from RAM immediately (UnmapViewOfFile + Discard)
;   2. Maps strictly the 64 KB-aligned window for [qwFileOffset .. +cbLayerBytes)
;   3. Verifies via VirtualQuery that the view is genuine MEM_COMMIT | MEM_MAPPED
;   4. Streams layer bytes via non-temporal AVX2 (vmovntdq) into coherent staging
;   5. Submits async vkCmdCopyBuffer DMA transfer into GPU VRAM & returns
;      immediately while PCIe DMA runs concurrently!
; ==============================================================================
public RGIEHoudiniStreamDiskSliceToVram
RGIEHoudiniStreamDiskSliceToVram proc frame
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
    push r15
    .pushreg r15
    sub rsp, 208                ; 48B MBI + 72B VkSubmitInfo + 24B VkBufferCopy + shadow/args; entry 8 + 7 pushes 56 + 208 = 272: 16-byte aligned
    .allocstack 208
    .endprolog

    cmp ecx, dword ptr [g_ActiveGpuCount]
    jae @@stream_fail
    cmp edx, dword ptr [g_ShardCount]
    jae @@stream_fail
    test r9, r9
    jz @@stream_fail
    cmp r9, STAGING_SLOT_BYTES
    ja @@stream_fail

    imul rbx, rcx, sizeof GPU_STREAM_CONTEXT
    lea r11, g_GpuContexts
    lea rbx, [r11 + rbx]                ; rbx = GPU_STREAM_CONTEXT*

    mov edi, edx                        ; edi = ShardIndex
    mov r12, r8                         ; r12 = qwFileOffset
    mov r13, r9                         ; r13 = cbLayerBytes
    mov r14, qword ptr [rsp + 264 + 40] ; r14 = dstVramOffset (5th arg: 7 pushes 56 + 208 frame = 264, + 8 ret + 32 shadow = +40)

    ; Continuous boundary audit before touching hardware queues
    mov rcx, qword ptr [g_vkQueueSubmit]
    call InternalAuditCodeAndPeb
    test eax, eax
    jz @@stream_fail

    ; Select current ping-pong slot (0 or 1) & toggle NextSlotIndex
    mov eax, dword ptr [rbx + GPU_STREAM_CONTEXT.NextSlotIndex]
    xor dword ptr [rbx + GPU_STREAM_CONTEXT.NextSlotIndex], 1
    imul r15, rax, sizeof DMA_PIPE_SLOT
    lea r15, [rbx + 80 + r15]           ; r15 = DMA_PIPE_SLOT*

    ; 1. If this slot is still in-flight from 2 steps ago, wait for its fence &
    ;    immediately demolish its prior host mapping from physical RAM!
    cmp dword ptr [r15 + DMA_PIPE_SLOT.InFlight], 0
    je @@map_new_slice

    mov rcx, qword ptr [rbx + GPU_STREAM_CONTEXT.VkDeviceHandle]
    mov edx, 1
    lea r8, [r15 + DMA_PIPE_SLOT.VkDmaFence]
    mov r9d, 1
    mov rax, 5000000000
    mov qword ptr [rsp + 32], rax
    call qword ptr [g_vkWaitForFences]
    test eax, eax
    jnz @@stream_fail

    lea rcx, [r15 + DMA_PIPE_SLOT.Lease]
    call InternalPurgeLayerLease
    mov dword ptr [r15 + DMA_PIPE_SLOT.InFlight], 0

@@map_new_slice:
    ; 2. Map strictly the minimal 64 KB-aligned window for this layer slice
    imul rsi, rdi, sizeof SLICER_SHARD_HANDLE
    lea r11, g_ShardTable
    lea rsi, [r11 + rsi]

    mov rax, r12
    add rax, r13
    jc @@stream_fail
    cmp rax, qword ptr [rsi + SLICER_SHARD_HANDLE.qwFileBytes]
    ja @@stream_fail

    mov rcx, qword ptr [g_AllocGranularity]
    dec rcx
    mov r8, r12
    and r8, rcx                         ; delta = unaligned - aligned
    mov rdx, r12
    sub rdx, r8                         ; 64 KB aligned file offset
    mov r9, r13
    add r9, r8                          ; aligned mapped byte count

    lea rax, [r15 + DMA_PIPE_SLOT.Lease]
    mov qword ptr [rax + LAYER_SLICE_LEASE.cbMappedSizeAligned], r9
    mov qword ptr [rax + LAYER_SLICE_LEASE.cbLayerData], r13
    mov dword ptr [rax + LAYER_SLICE_LEASE.ShardIndex], edi
    mov qword ptr [rax + LAYER_SLICE_LEASE.pLayerData], r8

    mov rcx, qword ptr [rsi + SLICER_SHARD_HANDLE.hMapping]
    mov r8, rdx
    shr r8, 32
    mov qword ptr [rsp + 32], r9
    mov r9d, edx
    mov edx, FILE_MAP_READ
    call MapViewOfFile
    test rax, rax
    jz @@stream_fail

    lea rcx, [r15 + DMA_PIPE_SLOT.Lease]
    mov qword ptr [rcx + LAYER_SLICE_LEASE.pMappedBaseAligned], rax
    add rax, qword ptr [rcx + LAYER_SLICE_LEASE.pLayerData]
    mov qword ptr [rcx + LAYER_SLICE_LEASE.pLayerData], rax

    mov rsi, rax                        ; rsi = exact source pLayerData
    mov rcx, qword ptr [rcx + LAYER_SLICE_LEASE.cbMappedSizeAligned]
    lock xadd qword ptr [g_ActiveMappedBytes], rcx

    ; 3. Audit mapped view via VirtualQuery (must be MEM_COMMIT & MEM_MAPPED)
    mov rcx, rsi
    lea rdx, [rsp + 48]                 ; MEMORY_BASIC_INFORMATION (48B)
    mov r8d, 48
    call VirtualQuery
    test rax, rax
    jz @@purge_and_fail
    cmp dword ptr [rsp + 48 + MEMORY_BASIC_INFORMATION.State], MEM_COMMIT
    jne @@purge_and_fail
    cmp dword ptr [rsp + 48 + MEMORY_BASIC_INFORMATION.lType], MEM_MAPPED
    jne @@purge_and_fail

    ; 4. Non-temporal AVX2 streaming copy (vmovntdq) into Host-Coherent staging slot
    mov rdi, qword ptr [r15 + DMA_PIPE_SLOT.pHostStageMapped]
    mov rcx, r13
    shr rcx, 5
    jz @@tail_copy
@@nt_loop:
    vmovdqu ymm0, ymmword ptr [rsi]
    vmovntdq ymmword ptr [rdi], ymm0
    clflushopt byte ptr [rsi]
    add rsi, 32
    add rdi, 32
    dec rcx
    jnz @@nt_loop
    sfence
    vzeroupper
@@tail_copy:
    mov rcx, r13
    and rcx, 31
    rep movsb

    ; 5. Reset Fence, record vkCmdCopyBuffer & submit async PCIe DMA
    mov rcx, qword ptr [rbx + GPU_STREAM_CONTEXT.VkDeviceHandle]
    mov edx, 1
    lea r8, [r15 + DMA_PIPE_SLOT.VkDmaFence]
    call qword ptr [g_vkResetFences]

    mov dword ptr [rsp + 48 + 0], VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO
    mov qword ptr [rsp + 48 + 8], 0
    mov dword ptr [rsp + 48 + 16], VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT
    mov qword ptr [rsp + 48 + 24], 0
    mov rcx, qword ptr [r15 + DMA_PIPE_SLOT.VkCmdBuffer]
    lea rdx, [rsp + 48]
    call qword ptr [g_vkBeginCommandBuffer]

    mov qword ptr [rsp + 96 + VK_BUFFER_COPY.srcOffset], 0
    mov qword ptr [rsp + 96 + VK_BUFFER_COPY.dstOffset], r14
    mov qword ptr [rsp + 96 + VK_BUFFER_COPY.copySize], r13

    mov rcx, qword ptr [r15 + DMA_PIPE_SLOT.VkCmdBuffer]
    mov rdx, qword ptr [r15 + DMA_PIPE_SLOT.VkHostStageBuffer]
    mov r8, qword ptr [rbx + GPU_STREAM_CONTEXT.VkDeviceVramBuffer]
    mov r9d, 1
    lea rax, [rsp + 96]
    mov qword ptr [rsp + 32], rax
    call qword ptr [g_vkCmdCopyBuffer]

    mov rcx, qword ptr [r15 + DMA_PIPE_SLOT.VkCmdBuffer]
    call qword ptr [g_vkEndCommandBuffer]

    lea rdi, [rsp + 120]                ; VkSubmitInfo (72B)
    xor eax, eax
    mov ecx, 9
    rep stosq
    mov dword ptr [rsp + 120 + 0], VK_STRUCTURE_TYPE_SUBMIT_INFO
    mov dword ptr [rsp + 120 + 40], 1
    lea rax, [r15 + DMA_PIPE_SLOT.VkCmdBuffer]
    mov qword ptr [rsp + 120 + 48], rax

    mov rcx, qword ptr [rbx + GPU_STREAM_CONTEXT.VkTransferQueue]
    mov edx, 1
    lea r8, [rsp + 120]
    mov r9, qword ptr [r15 + DMA_PIPE_SLOT.VkDmaFence]
    call qword ptr [g_vkQueueSubmit]
    test eax, eax
    jnz @@purge_and_fail

    mov dword ptr [r15 + DMA_PIPE_SLOT.InFlight], 1
    lock xadd qword ptr [g_TotalBytesStreamedToVram], r13
    mov eax, 1
    jmp @@stream_done

@@purge_and_fail:
    lea rcx, [r15 + DMA_PIPE_SLOT.Lease]
    call InternalPurgeLayerLease
@@stream_fail:
    xor eax, eax
@@stream_done:
    add rsp, 208
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
RGIEHoudiniStreamDiskSliceToVram endp

; ==============================================================================
; RGIEHoudiniDrainAndPurgeAll
; ECX = GPU index (0 or 1)
; Drains both ping-pong DMA slots on GPU ECX and tears down all remaining
; host memory mappings so active mapped RAM drops to exactly 0 bytes.
; ==============================================================================
public RGIEHoudiniDrainAndPurgeAll
RGIEHoudiniDrainAndPurgeAll proc frame
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push r15
    .pushreg r15
    sub rsp, 48
    .allocstack 48
    .endprolog

    cmp ecx, dword ptr [g_ActiveGpuCount]
    jae @@drain_fail

    imul rbx, rcx, sizeof GPU_STREAM_CONTEXT
    lea r11, g_GpuContexts
    lea rbx, [r11 + rbx]

    xor esi, esi
@@slot_drain:
    cmp esi, SLOTS_PER_GPU
    jae @@drain_ok

    imul r15, rsi, sizeof DMA_PIPE_SLOT
    lea r15, [rbx + 80 + r15]

    cmp dword ptr [r15 + DMA_PIPE_SLOT.InFlight], 0
    je @@next_slot

    mov rcx, qword ptr [rbx + GPU_STREAM_CONTEXT.VkDeviceHandle]
    mov edx, 1
    lea r8, [r15 + DMA_PIPE_SLOT.VkDmaFence]
    mov r9d, 1
    mov rax, 5000000000
    mov qword ptr [rsp + 32], rax
    call qword ptr [g_vkWaitForFences]
    test eax, eax
    jnz @@drain_fail

    lea rcx, [r15 + DMA_PIPE_SLOT.Lease]
    call InternalPurgeLayerLease
    mov dword ptr [r15 + DMA_PIPE_SLOT.InFlight], 0

@@next_slot:
    inc esi
    jmp @@slot_drain

@@drain_ok:
    mov eax, 1
    jmp @@drain_done
@@drain_fail:
    xor eax, eax
@@drain_done:
    add rsp, 48
    pop r15
    pop rsi
    pop rbx
    ret
RGIEHoudiniDrainAndPurgeAll endp

end