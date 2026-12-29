; fabric_rtl.asm - Runtime library stubs for Fabric x64
; Provides InterlockedCompareExchange and _memcpy symbols
; referenced by fabric_paging.asm and fabric_gpu.asm.

PUBLIC InterlockedCompareExchange
PUBLIC _memcpy

EXTERN memcpy:PROC

.code

; InterlockedCompareExchange(volatile long *Destination, long Exchange, long Comparand) -> long
; x64 calling convention: rcx=Destination, rdx=Exchange, r8=Comparand, return in eax
InterlockedCompareExchange PROC
    mov rax, r8                      ; rax = Comparand (initial exchange value)
    lock cmpxchg [rcx], edx          ; atomic compare-and-swap (32-bit)
    ret
InterlockedCompareExchange ENDP

; _memcpy(void *dst, const void *src, size_t n) -> void*
; x64 calling convention: rcx=dst, rdx=src, r8=n, return rax
; Tail-call to CRT memcpy - same calling convention, return value in rax preserved
_memcpy PROC
    jmp memcpy
_memcpy ENDP

END
