; ==============================================================================
; File: src/asm/rgie/rgie_vulkan_streamer.asm
; Zero-CRT x64 MASM64 Drop-In: 2-Slot Pipelined Vulkan DMA Streamer + PEB Guard
; Dependencies: kernel32.lib only (dynamically resolves vulkan-1.dll)
; ==============================================================================

OPTION CASEMAP:NONE

EXTERN LoadLibraryA     : PROC
EXTERN GetProcAddress   : PROC
EXTERN FreeLibrary      : PROC

PUBLIC RGIEVerifyProcessIntegrity
PUBLIC RGIENonTemporalCopy
PUBLIC RGIEVulkanStreamerInit
PUBLIC RGIEVulkanStreamDoubleBuffered
PUBLIC RGIEVulkanStreamerShutdown

; ==============================================================================
; Constants & Vulkan ABI Structures
; ==============================================================================
VK_SUCCESS                      EQU 0
VK_STRUCTURE_TYPE_SUBMIT_INFO   EQU 4
VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO EQU 42
VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT EQU 00000001h

; VkBufferCopy (24 bytes): srcOffset(0), dstOffset(8), size(16)
SIZEOF_VK_BUFFER_COPY           EQU 24

; VkCommandBufferBeginInfo (32 bytes on x64):
; sType(0), pNext(8), flags(16), pInheritanceInfo(24)
SIZEOF_VK_CMD_BEGIN_INFO        EQU 32

; VkSubmitInfo (72 bytes on x64):
; sType(0), pNext(8), waitSemaphoreCount(16), pWaitSemaphores(24),
; pWaitDstStageMask(32), commandBufferCount(40), pCommandBuffers(48),
; signalSemaphoreCount(56), pSignalSemaphores(64)
SIZEOF_VK_SUBMIT_INFO           EQU 72

; RGIE_VK_STREAM_CONFIG (112 bytes, caller supplies valid Vulkan handles)
; uint64_t VkDevice             -> 0
; uint64_t VkQueue              -> 8
; uint64_t CmdBufSlot0          -> 16
; uint64_t CmdBufSlot1          -> 24
; uint64_t FenceSlot0           -> 32
; uint64_t FenceSlot1           -> 40
; uint64_t StagingBufSlot0      -> 48  (VkBuffer)
; uint64_t StagingBufSlot1      -> 56  (VkBuffer)
; uint64_t StagingMappedSlot0   -> 64  (Host-visible mapped void*, 32B aligned)
; uint64_t StagingMappedSlot1   -> 72  (Host-visible mapped void*, 32B aligned)
; uint64_t DeviceDstBuffer      -> 80  (VkBuffer in device-local VRAM)
; uint64_t SlotCapacityBytes    -> 88  (e.g. 16 MiB per slot)
; uint64_t PfnGetDeviceProcAddr -> 96  (Optional; resolved from vulkan-1.dll if 0)
; uint64_t Reserved             -> 104

CFG_OFF_DEVICE                  EQU 0
CFG_OFF_QUEUE                   EQU 8
CFG_OFF_CMD0                    EQU 16
CFG_OFF_CMD1                    EQU 24
CFG_OFF_FENCE0                  EQU 32
CFG_OFF_FENCE1                  EQU 40
CFG_OFF_STG_BUF0                EQU 48
CFG_OFF_STG_BUF1                EQU 56
CFG_OFF_STG_PTR0                EQU 64
CFG_OFF_STG_PTR1                EQU 72
CFG_OFF_DST_BUF                 EQU 80
CFG_OFF_SLOT_CAP                EQU 88
CFG_OFF_GDPA                    EQU 96

; ==============================================================================
; Data & Constants
; ==============================================================================
.DATA
ALIGN 16
g_hVulkan               DQ 0
g_VkDevice              DQ 0
g_VkQueue               DQ 0
g_CmdBufs               DQ 0, 0
g_Fences                DQ 0, 0
g_StagingBufs           DQ 0, 0
g_StagingPtrs           DQ 0, 0
g_DstBuffer             DQ 0
g_SlotCapacity          DQ 0
g_StreamerReady         DD 0
g_SlotInFlight          DD 0, 0

; Resolved Vulkan device function pointers
g_pfnBeginCommandBuffer DQ 0
g_pfnEndCommandBuffer   DQ 0
g_pfnResetCommandBuffer DQ 0
g_pfnCmdCopyBuffer      DQ 0
g_pfnQueueSubmit        DQ 0
g_pfnWaitForFences      DQ 0
g_pfnResetFences        DQ 0

.CONST
szVulkan1               DB "vulkan-1.dll", 0
szVkGetDeviceProcAddr   DB "vkGetDeviceProcAddr", 0
szVkBeginCommandBuffer  DB "vkBeginCommandBuffer", 0
szVkEndCommandBuffer    DB "vkEndCommandBuffer", 0
szVkResetCommandBuffer  DB "vkResetCommandBuffer", 0
szVkCmdCopyBuffer       DB "vkCmdCopyBuffer", 0
szVkQueueSubmit         DB "vkQueueSubmit", 0
szVkWaitForFences       DB "vkWaitForFences", 0
szVkResetFences         DB "vkResetFences", 0

; ==============================================================================
; Code Section
; ==============================================================================
.CODE

; ------------------------------------------------------------------------------
; uint32_t RGIEVerifyProcessIntegrity(void* pTargetCodeAddr)
; RCX = optional function pointer to check for inline JMP/INT3 hooks
; Checks PEB->BeingDebugged (GS:[60h]+2) and inspects first opcode byte of RCX
; Returns: EAX = 0 if clean, nonzero flags on tamper/debugger
; ------------------------------------------------------------------------------
RGIEVerifyProcessIntegrity PROC FRAME
    .ENDPROLOG
    xor     eax, eax

    ; Read TEB->ProcessEnvironmentBlock (GS:[60h])
    mov     rdx, QWORD PTR gs:[60h]
    test    rdx, rdx
    jz      @CheckTarget

    ; PEB.BeingDebugged is at offset +02h
    movzx   r8d, BYTE PTR [rdx + 2]
    test    r8d, r8d
    jz      @CheckTarget
    or      eax, 1                  ; Bit 0 = PEB BeingDebugged set

@CheckTarget:
    test    rcx, rcx
    jz      @IntegrityDone
    movzx   r8d, BYTE PTR [rcx]
    cmp     r8d, 0CCh               ; INT 3 software breakpoint
    je      @HookDetected
    cmp     r8d, 0E9h               ; Near JMP hook trampoline
    je      @HookDetected
    cmp     r8d, 0EBh               ; Short JMP hook trampoline
    je      @HookDetected
    jmp     @IntegrityDone

@HookDetected:
    or      eax, 2                  ; Bit 1 = Inline hook opcode detected

@IntegrityDone:
    ret
RGIEVerifyProcessIntegrity ENDP

; ------------------------------------------------------------------------------
; void RGIENonTemporalCopy(void* pDstAligned32, const void* pSrc, uint64_t byteCount)
; RCX = destination (must be 32-byte aligned for VMOVNTDQ)
; RDX = source
; R8  = byteCount
; Streams host RAM into WC/staged Vulkan buffer without polluting CPU L1/L2/L3 cache
; ------------------------------------------------------------------------------
RGIENonTemporalCopy PROC FRAME
    .ENDPROLOG
    test    rcx, rcx
    jz      @NtDone
    test    rdx, rdx
    jz      @NtDone
    test    r8, r8
    jz      @NtDone

    ; Align destination up to 32-byte boundary using scalar bytes if needed
@AlignLoop:
    test    rcx, 31
    jz      @AlignedReady
    test    r8, r8
    jz      @NtDone
    mov     al, BYTE PTR [rdx]
    mov     BYTE PTR [rcx], al
    inc     rcx
    inc     rdx
    dec     r8
    jmp     @AlignLoop

@AlignedReady:
    mov     rax, r8
    shr     rax, 7                  ; 128-byte (4 x YMM) blocks
    test    rax, rax
    jz      @NtTail

@NtBlock128:
    vmovdqu ymm0, YMMWORD PTR [rdx + 0]
    vmovdqu ymm1, YMMWORD PTR [rdx + 32]
    vmovdqu ymm2, YMMWORD PTR [rdx + 64]
    vmovdqu ymm3, YMMWORD PTR [rdx + 96]

    vmovntdq YMMWORD PTR [rcx + 0], ymm0
    vmovntdq YMMWORD PTR [rcx + 32], ymm1
    vmovntdq YMMWORD PTR [rcx + 64], ymm2
    vmovntdq YMMWORD PTR [rcx + 96], ymm3

    add     rcx, 128
    add     rdx, 128
    dec     rax
    jnz     @NtBlock128

@NtTail:
    and     r8, 127
    jz      @NtFence

@NtScalar:
    mov     al, BYTE PTR [rdx]
    mov     BYTE PTR [rcx], al
    inc     rcx
    inc     rdx
    dec     r8
    jnz     @NtScalar

@NtFence:
    sfence
    vzeroupper

@NtDone:
    ret
RGIENonTemporalCopy ENDP

; ------------------------------------------------------------------------------
; uint32_t RGIEVulkanStreamerInit(const RGIE_VK_STREAM_CONFIG* pCfg)
; RCX = pointer to 112-byte RGIE_VK_STREAM_CONFIG
; Resolves device-level Vulkan dispatch pointers and binds 2 DMA slots
; Returns: EAX = 0 on success, nonzero error code on failure
; ------------------------------------------------------------------------------
RGIEVulkanStreamerInit PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    sub     rsp, 40
    .allocstack 40
    .endprolog

    test    rcx, rcx
    jz      @VkInitErrArgs
    mov     rbx, rcx

    ; Validate essential handles
    mov     rax, QWORD PTR [rbx + CFG_OFF_DEVICE]
    test    rax, rax
    jz      @VkInitErrArgs
    mov     QWORD PTR [g_VkDevice], rax

    mov     rax, QWORD PTR [rbx + CFG_OFF_QUEUE]
    test    rax, rax
    jz      @VkInitErrArgs
    mov     QWORD PTR [g_VkQueue], rax

    mov     rax, QWORD PTR [rbx + CFG_OFF_CMD0]
    mov     QWORD PTR [g_CmdBufs], rax
    mov     rax, QWORD PTR [rbx + CFG_OFF_CMD1]
    mov     QWORD PTR [g_CmdBufs + 8], rax

    mov     rax, QWORD PTR [rbx + CFG_OFF_FENCE0]
    mov     QWORD PTR [g_Fences], rax
    mov     rax, QWORD PTR [rbx + CFG_OFF_FENCE1]
    mov     QWORD PTR [g_Fences + 8], rax

    mov     rax, QWORD PTR [rbx + CFG_OFF_STG_BUF0]
    mov     QWORD PTR [g_StagingBufs], rax
    mov     rax, QWORD PTR [rbx + CFG_OFF_STG_BUF1]
    mov     QWORD PTR [g_StagingBufs + 8], rax

    mov     rax, QWORD PTR [rbx + CFG_OFF_STG_PTR0]
    mov     QWORD PTR [g_StagingPtrs], rax
    mov     rax, QWORD PTR [rbx + CFG_OFF_STG_PTR1]
    mov     QWORD PTR [g_StagingPtrs + 8], rax

    mov     rax, QWORD PTR [rbx + CFG_OFF_DST_BUF]
    mov     QWORD PTR [g_DstBuffer], rax
    mov     rax, QWORD PTR [rbx + CFG_OFF_SLOT_CAP]
    test    rax, rax
    jz      @VkInitErrArgs
    mov     QWORD PTR [g_SlotCapacity], rax

    ; Resolve vkGetDeviceProcAddr
    mov     rsi, QWORD PTR [rbx + CFG_OFF_GDPA]
    test    rsi, rsi
    jnz     @ResolveDeviceProcs

    lea     rcx, szVulkan1
    call    LoadLibraryA
    test    rax, rax
    jz      @VkInitErrDll
    mov     QWORD PTR [g_hVulkan], rax

    mov     rcx, rax
    lea     rdx, szVkGetDeviceProcAddr
    call    GetProcAddress
    test    rax, rax
    jz      @VkInitErrProc
    mov     rsi, rax

@ResolveDeviceProcs:
    ; Helper macro pattern: vkGetDeviceProcAddr(g_VkDevice, name)
    mov     rcx, QWORD PTR [g_VkDevice]
    lea     rdx, szVkBeginCommandBuffer
    call    rsi
    test    rax, rax
    jz      @VkInitErrProc
    mov     QWORD PTR [g_pfnBeginCommandBuffer], rax
    mov     rcx, QWORD PTR [g_VkDevice]
    lea     rdx, szVkEndCommandBuffer
    call    rsi
    test    rax, rax
    jz      @VkInitErrProc
    mov     QWORD PTR [g_pfnEndCommandBuffer], rax
    mov     rcx, QWORD PTR [g_VkDevice]
    lea     rdx, szVkResetCommandBuffer
    call    rsi
    test    rax, rax
    jz      @VkInitErrProc
    mov     QWORD PTR [g_pfnResetCommandBuffer], rax
    mov     rcx, QWORD PTR [g_VkDevice]
    lea     rdx, szVkCmdCopyBuffer
    call    rsi
    test    rax, rax
    jz      @VkInitErrProc
    mov     QWORD PTR [g_pfnCmdCopyBuffer], rax
    mov     rcx, QWORD PTR [g_VkDevice]
    lea     rdx, szVkQueueSubmit
    call    rsi
    test    rax, rax
    jz      @VkInitErrProc
    mov     QWORD PTR [g_pfnQueueSubmit], rax
    mov     rcx, QWORD PTR [g_VkDevice]
    lea     rdx, szVkWaitForFences
    call    rsi
    test    rax, rax
    jz      @VkInitErrProc
    mov     QWORD PTR [g_pfnWaitForFences], rax
    mov     rcx, QWORD PTR [g_VkDevice]
    lea     rdx, szVkResetFences
    call    rsi
    test    rax, rax
    jz      @VkInitErrProc
    mov     QWORD PTR [g_pfnResetFences], rax
    mov     DWORD PTR [g_SlotInFlight], 0
    mov     DWORD PTR [g_SlotInFlight + 4], 0
    mov     DWORD PTR [g_StreamerReady], 1
    xor     eax, eax
    jmp     @VkInitDone
@VkInitErrArgs:
    mov     eax, 1
    jmp     @VkInitDone
@VkInitErrDll:
    mov     eax, 2
    jmp     @VkInitDone
@VkInitErrProc:
    mov     eax, 3
@VkInitDone:
    add     rsp, 40
    pop     rsi
    pop     rbx
    ret
RGIEVulkanStreamerInit ENDP

; ------------------------------------------------------------------------------
; uint32_t RGIEVulkanStreamDoubleBuffered(const void* pHostSrc, uint64_t dstVramOffset,
;                                         uint64_t totalBytes)
; RCX = pHostSrc, RDX = dstVramOffset, R8 = totalBytes
; Overlaps CPU non-temporal staging into Slot (N^1) while GPU DMA copies Slot N
; Returns: EAX = 0 on success, nonzero VkResult or validation error on failure
; ------------------------------------------------------------------------------
RGIEVulkanStreamDoubleBuffered PROC FRAME
push    rbx
.pushreg rbx
push    rbp
.pushreg rbp
push    rsi
.pushreg rsi
push    rdi
.pushreg rdi
push    r12
.pushreg r12
push    r13
.pushreg r13
push    r14
.pushreg r14
push    r15
.pushreg r15
sub     rsp, 200                ; Shadow (32) + 5th arg (8) + Vulkan structs (128) + align
.allocstack 200
.endprolog
; Local stack layout:
; [rsp + 32]  : 5th stack arg for vkWaitForFences (timeout = UINT64_MAX)
; [rsp + 48]  : VkBufferCopy (24 bytes: +48 srcOffset, +56 dstOffset, +64 size)
; [rsp + 80]  : VkCommandBufferBeginInfo (32 bytes: +80 sType, +88 pNext, +96 flags, +104 pInh)
; [rsp + 112] : VkSubmitInfo (72 bytes)
cmp     DWORD PTR [g_StreamerReady], 1
jne     @StreamErrNotReady
test    rcx, rcx
jz      @StreamErrArgs
test    r8, r8
jz      @StreamOk
mov     r12, rcx                ; R12 = current host source pointer
mov     r13, rdx                ; R13 = current device destination offset
mov     r14, r8                 ; R14 = remaining bytes
xor     r15d, r15d              ; R15D = active slot index (0 or 1)
; Zero-initialize local Vulkan descriptors
lea     rdi, [rsp + 48]
xor     eax, eax
mov     ecx, 18                 ; 144 bytes
rep     stosq
mov     DWORD PTR [rsp + 80], VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO
mov     DWORD PTR [rsp + 96], VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT
mov     DWORD PTR [rsp + 112], VK_STRUCTURE_TYPE_SUBMIT_INFO
mov     DWORD PTR [rsp + 152], 1 ; commandBufferCount = 1

; Load global addresses via RIP-relative LEA (REL32 relocations, large-address safe)
lea     rax, [g_SlotCapacity]
lea     r10, [g_SlotInFlight]
lea     r11, [g_Fences]

@ChunkLoop:
test    r14, r14
jz      @DrainBothSlots
; Compute chunk size = min(r14, g_SlotCapacity)
mov     rbx, QWORD PTR [rax]
cmp     r14, rbx
cmovb   rbx, r14                ; RBX = chunkBytes
; If current slot R15D has a previous DMA in flight, wait & reset its fence
cmp     DWORD PTR [r10 + r15*4], 0
je      @StageIntoSlot
mov     rcx, QWORD PTR [g_VkDevice]
mov     edx, 1
lea     rax, [g_Fences]
lea     r8, [rax + r15*8]
mov     r9d, 1                  ; VK_TRUE
mov     rax, -1
mov     QWORD PTR [rsp + 32], rax
call    QWORD PTR [g_pfnWaitForFences]
test    eax, eax
jnz     @StreamVkError
mov     rcx, QWORD PTR [g_VkDevice]
mov     edx, 1
lea     rax, [g_Fences]
lea     r8, [rax + r15*8]
call    QWORD PTR [g_pfnResetFences]
test    eax, eax
jnz     @StreamVkError
mov     DWORD PTR [r10 + r15*4], 0
@StageIntoSlot:
; Non-temporal copy from host source (R12) into slot staging buffer (g_StagingPtrs[r15])
lea     rax, [g_StagingPtrs]
mov     rcx, QWORD PTR [rax + r15*8]
mov     rdx, r12
mov     r8, rbx
call    RGIENonTemporalCopy
; Reset & begin command buffer for slot R15D
lea     rax, [g_CmdBufs]
mov     rcx, QWORD PTR [rax + r15*8]
xor     edx, edx
call    QWORD PTR [g_pfnResetCommandBuffer]
test    eax, eax
jnz     @StreamVkError
lea     rax, [g_CmdBufs]
mov     rcx, QWORD PTR [rax + r15*8]
lea     rdx, [rsp + 80]         ; &VkCommandBufferBeginInfo
call    QWORD PTR [g_pfnBeginCommandBuffer]
test    eax, eax
jnz     @StreamVkError
; Record vkCmdCopyBuffer(cmdBuf, srcStagingBuf, dstDeviceBuf, 1, &region)
mov     QWORD PTR [rsp + 48], 0     ; srcOffset = 0
mov     QWORD PTR [rsp + 56], r13   ; dstOffset = current VRAM offset
mov     QWORD PTR [rsp + 64], rbx   ; size = chunkBytes
lea     rax, [g_CmdBufs]
mov     rcx, QWORD PTR [rax + r15*8]
lea     rax, [g_StagingBufs]
mov     rdx, QWORD PTR [rax + r15*8]
lea     rax, [g_DstBuffer]
mov     r8, QWORD PTR [rax]
mov     r9d, 1
lea     rax, [rsp + 48]
mov     QWORD PTR [rsp + 32], rax
call    QWORD PTR [g_pfnCmdCopyBuffer]
lea     rax, [g_CmdBufs]
mov     rcx, QWORD PTR [rax + r15*8]
call    QWORD PTR [g_pfnEndCommandBuffer]
test    eax, eax
jnz     @StreamVkError
; Submit command buffer with slot fence
lea     rax, [g_CmdBufs]
lea     rax, [rax + r15*8]
mov     QWORD PTR [rsp + 160], rax  ; VkSubmitInfo.pCommandBuffers
mov     rcx, QWORD PTR [g_VkQueue]
mov     edx, 1
lea     r8, [rsp + 112]             ; &VkSubmitInfo
mov     r9, QWORD PTR [r11 + r15*8]
call    QWORD PTR [g_pfnQueueSubmit]
test    eax, eax
jnz     @StreamVkError
mov     DWORD PTR [r10 + r15*4], 1
; Advance pointers and flip slot (0 <-> 1)
add     r12, rbx
add     r13, rbx
sub     r14, rbx
xor     r15d, 1
jmp     @ChunkLoop
@DrainBothSlots:
xor     r15d, r15d
@DrainLoop:
cmp     r15d, 2
jae     @StreamOk
cmp     DWORD PTR [r10 + r15*4], 0
je      @NextDrainSlot
mov     rcx, QWORD PTR [g_VkDevice]
mov     edx, 1
lea     rax, [g_Fences]
lea     r8, [rax + r15*8]
mov     r9d, 1
mov     rax, -1
mov     QWORD PTR [rsp + 32], rax
call    QWORD PTR [g_pfnWaitForFences]
test    eax, eax
jnz     @StreamVkError
mov     rcx, QWORD PTR [g_VkDevice]
mov     edx, 1
lea     rax, [g_Fences]
lea     r8, [rax + r15*8]
call    QWORD PTR [g_pfnResetFences]
mov     DWORD PTR [r10 + r15*4], 0
@NextDrainSlot:
inc     r15d
jmp     @DrainLoop
@StreamOk:
xor     eax, eax
jmp     @StreamDone
@StreamErrNotReady:
mov     eax, 2001
jmp     @StreamDone
@StreamErrArgs:
mov     eax, 2002
jmp     @StreamDone
@StreamVkError:
; EAX carries negative VkResult
@StreamDone:
add     rsp, 200
pop     r15
pop     r14
pop     r13
pop     r12
pop     rdi
pop     rsi
pop     rbp
pop     rbx
ret
RGIEVulkanStreamDoubleBuffered ENDP

; ------------------------------------------------------------------------------
; void RGIEVulkanStreamerShutdown(void)
; ------------------------------------------------------------------------------
RGIEVulkanStreamerShutdown PROC FRAME
sub     rsp, 40
.allocstack 40
.endprolog
mov     DWORD PTR [g_StreamerReady], 0
mov     rcx, QWORD PTR [g_hVulkan]
test    rcx, rcx
jz      @ShutdownDone
call    FreeLibrary
mov     QWORD PTR [g_hVulkan], 0
@ShutdownDone:
add     rsp, 40
ret
RGIEVulkanStreamerShutdown ENDP
END