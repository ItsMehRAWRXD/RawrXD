; RCX=positive count, RDX=negative count. Returns double in XMM0, 0.5 if both zero. Counts must be <= INT64_MAX.
option casemap:none
.code
PUBLIC G3_Confidence
G3_Confidence PROC
 cvtsi2sd xmm0,rcx
 cvtsi2sd xmm1,rdx
 addsd xmm1,xmm0
 pxor xmm2,xmm2
 ucomisd xmm1,xmm2
 jne ratio
 mov rax,3FE0000000000000h
 movq xmm0,rax
 jmp done
ratio:
 divsd xmm0,xmm1
done:
 ret
G3_Confidence ENDP
END
