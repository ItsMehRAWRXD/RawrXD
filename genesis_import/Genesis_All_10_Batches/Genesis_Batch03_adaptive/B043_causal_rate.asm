; RCX=treated successes, RDX=treated total, R8=control successes, R9=control total. Signed nonnegative counts. Returns difference in XMM0, NaN for invalid totals/counts. Descriptive, not causal identification.
option casemap:none
.code
PUBLIC G3_RateDifference
G3_RateDifference PROC
 test rdx,rdx
 jle invalid
 test r9,r9
 jle invalid
 test rcx,rcx
 js invalid
 test r8,r8
 js invalid
 cmp rcx,rdx
 ja invalid
 cmp r8,r9
 ja invalid
 cvtsi2sd xmm0,rcx
 cvtsi2sd xmm1,rdx
 divsd xmm0,xmm1
 cvtsi2sd xmm2,r8
 cvtsi2sd xmm3,r9
 divsd xmm2,xmm3
 subsd xmm0,xmm2
 jmp done
invalid:
 mov rax,7FF8000000000000h
 movq xmm0,rax
done:
 ret
G3_RateDifference ENDP
END
