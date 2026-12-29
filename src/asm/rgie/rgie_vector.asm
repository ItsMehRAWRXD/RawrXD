option casemap:none
.code
; RCX = float* a, RDX = float* b, R8 = element count (multiple of 8)
; Returns XMM0 = AVX2+FMA dot product sum(a[i] * b[i])
public rgie_vec_dot_f32_avx2
rgie_vec_dot_f32_avx2 proc
vxorps ymm0, ymm0, ymm0
shr r8, 3
jz @@reduce
@@loop:
vmovups ymm1, ymmword ptr [rcx]
vfmadd231ps ymm0, ymm1, ymmword ptr [rdx]
add rcx, 32
add rdx, 32
dec r8
jnz @@loop
@@reduce:
vextractf128 xmm1, ymm0, 1
vaddps xmm0, xmm0, xmm1
vhaddps xmm0, xmm0, xmm0
vhaddps xmm0, xmm0, xmm0
vzeroupper
ret
rgie_vec_dot_f32_avx2 endp
end











