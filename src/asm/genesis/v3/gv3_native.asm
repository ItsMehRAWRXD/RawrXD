option casemap:none
; Native overlap and checksum helpers for the Genesis intelligence core.
PUBLIC gv3_overlap_bytes, gv3_crc32_masm, gv3_copy_bytes, gv3_zero_bytes, gv3_len_cstr, gv3_eq_cstr, gv3_ieq_cstr, gv3_starts_cstr, gv3_isspace_ch, gv3_isid0_ch, gv3_isid_ch, gv3_u64_cstr, gv3_gcd_u64, gv3_isqrt_u64, gv3_popcnt_u64, gv3_abs_i64, gv3_min_i64, gv3_max_i64, gv3_sign_i64, gv3_clamp_i64, gv3_lcm_u64, gv3_digits_u64, gv3_bitrev_u64
.code
gv3_overlap_bytes PROC
    push rsi
    push rdi
    xor eax, eax
    mov rsi, rcx
    mov rdi, rdx
    test r8, r8
    jz done
next:
    mov r9b, BYTE PTR [rsi]
    cmp r9b, BYTE PTR [rdi]
    jne skip
    inc eax
skip:
    inc rsi
    inc rdi
    dec r8
    jnz next
done:
    pop rdi
    pop rsi
    ret
gv3_overlap_bytes ENDP

gv3_crc32_masm PROC
    mov eax, 0FFFFFFFFh
    test rdx, rdx
    jz fin
byte_loop:
    movzx r8d, BYTE PTR [rcx]
    xor eax, r8d
    mov r9d, 8
bit_loop:
    mov r10d, eax
    and r10d, 1
    shr eax, 1
    test r10d, r10d
    jz noxor
    xor eax, 0EDB88320h
noxor:
    dec r9d
    jnz bit_loop
    inc rcx
    dec rdx
    jnz byte_loop
fin:
    xor eax, 0FFFFFFFFh
    ret
gv3_crc32_masm ENDP

; RCX dest, RDX src, R8 count
gv3_copy_bytes PROC
    push rsi
    push rdi
    mov rdi, rcx
    mov rsi, rdx
    mov rcx, r8
    rep movsb
    pop rdi
    pop rsi
    ret
gv3_copy_bytes ENDP

; RCX dest, RDX count
gv3_zero_bytes PROC
    push rdi
    mov rdi, rcx
    mov rcx, rdx
    xor eax, eax
    rep stosb
    pop rdi
    ret
gv3_zero_bytes ENDP

; RCX cstr -> length in EAX
gv3_len_cstr PROC
    xor eax, eax
    test rcx, rcx
    jz len_done
len_next:
    cmp BYTE PTR [rcx+rax], 0
    je len_done
    inc eax
    jmp len_next
len_done:
    ret
gv3_len_cstr ENDP

; RCX a, RDX b -> 1 if equal C strings
gv3_eq_cstr PROC
    test rcx, rcx
    jz eq_no
    test rdx, rdx
    jz eq_no
eq_next:
    mov al, BYTE PTR [rcx]
    cmp al, BYTE PTR [rdx]
    jne eq_no
    test al, al
    jz eq_yes
    inc rcx
    inc rdx
    jmp eq_next
eq_yes:
    mov eax, 1
    ret
eq_no:
    xor eax, eax
    ret
gv3_eq_cstr ENDP

; RCX a, RDX b -> 1 if equal ignoring ASCII case
gv3_ieq_cstr PROC
    test rcx, rcx
    jz ieq_no
    test rdx, rdx
    jz ieq_no
ieq_next:
    movzx eax, BYTE PTR [rcx]
    movzx r8d, BYTE PTR [rdx]
    cmp eax, 'A'
    jb ieq_a
    cmp eax, 'Z'
    ja ieq_a
    add eax, 32
ieq_a:
    cmp r8d, 'A'
    jb ieq_b
    cmp r8d, 'Z'
    ja ieq_b
    add r8d, 32
ieq_b:
    cmp eax, r8d
    jne ieq_no
    test eax, eax
    jz ieq_yes
    inc rcx
    inc rdx
    jmp ieq_next
ieq_yes:
    mov eax, 1
    ret
ieq_no:
    xor eax, eax
    ret
gv3_ieq_cstr ENDP

; RCX s, RDX prefix -> 1 if s starts with prefix
gv3_starts_cstr PROC
    test rcx, rcx
    jz st_no
    test rdx, rdx
    jz st_no
st_next:
    mov al, BYTE PTR [rdx]
    test al, al
    jz st_yes
    cmp al, BYTE PTR [rcx]
    jne st_no
    inc rcx
    inc rdx
    jmp st_next
st_yes:
    mov eax, 1
    ret
st_no:
    xor eax, eax
    ret
gv3_starts_cstr ENDP

; ECX ch -> 1 if space/tab/cr/lf
gv3_isspace_ch PROC
    xor eax, eax
    cmp ecx, 32
    je is_yes
    cmp ecx, 9
    je is_yes
    cmp ecx, 10
    je is_yes
    cmp ecx, 13
    je is_yes
    ret
is_yes:
    mov eax, 1
    ret
gv3_isspace_ch ENDP

; ECX ch -> 1 if letter or underscore
gv3_isid0_ch PROC
    xor eax, eax
    cmp ecx, '_'
    je id0_yes
    cmp ecx, 'A'
    jb id0_lo
    cmp ecx, 'Z'
    jbe id0_yes
id0_lo:
    cmp ecx, 'a'
    jb id0_no
    cmp ecx, 'z'
    ja id0_no
id0_yes:
    mov eax, 1
id0_no:
    ret
gv3_isid0_ch ENDP

; ECX ch -> 1 if identifier character
gv3_isid_ch PROC
    xor eax, eax
    cmp ecx, '_'
    je id_yes
    cmp ecx, '0'
    jb id_alpha
    cmp ecx, '9'
    jbe id_yes
id_alpha:
    cmp ecx, 'A'
    jb id_lo
    cmp ecx, 'Z'
    jbe id_yes
id_lo:
    cmp ecx, 'a'
    jb id_no
    cmp ecx, 'z'
    ja id_no
id_yes:
    mov eax, 1
id_no:
    ret
gv3_isid_ch ENDP

; RCX s, RDX out -> 1 if the whole string is an unsigned 64-bit integer
gv3_u64_cstr PROC
    xor r8, r8
    xor r9d, r9d
    mov r10d, 10
    test rcx, rcx
    jz u64_fail
    test rdx, rdx
    jz u64_fail
    push rdx
    cmp BYTE PTR [rcx], '0'
    jne u64_loop
    movzx eax, BYTE PTR [rcx+1]
    cmp eax, 'x'
    je u64_hex
    cmp eax, 'X'
    jne u64_loop
u64_hex:
    mov r10d, 16
    add rcx, 2
u64_loop:
    movzx eax, BYTE PTR [rcx]
    test eax, eax
    jz u64_end
    cmp eax, '0'
    jb u64_hexdig
    cmp eax, '9'
    ja u64_hexdig
    sub eax, '0'
    jmp u64_got
u64_hexdig:
    cmp r10d, 16
    jne u64_failp
    cmp eax, 'A'
    jb u64_lo
    cmp eax, 'F'
    ja u64_lo
    add eax, 32
u64_lo:
    cmp eax, 'a'
    jb u64_failp
    cmp eax, 'f'
    ja u64_failp
    sub eax, 'a'
    add eax, 10
u64_got:
    cmp eax, r10d
    jae u64_failp
    mov r11, rax
    mov rax, r8
    mul r10
    test rdx, rdx
    jnz u64_failp
    add rax, r11
    jc u64_failp
    mov r8, rax
    inc r9d
    inc rcx
    jmp u64_loop
u64_end:
    test r9d, r9d
    jz u64_failp
    pop rdx
    mov QWORD PTR [rdx], r8
    mov eax, 1
    ret
u64_failp:
    pop rdx
u64_fail:
    xor eax, eax
    ret
gv3_u64_cstr ENDP

; RCX a, RDX b -> RAX gcd
gv3_gcd_u64 PROC
    mov rax, rcx
    mov r9, rdx
gcd_loop:
    test r9, r9
    jz gcd_done
    xor rdx, rdx
    div r9
    mov rax, r9
    mov r9, rdx
    jmp gcd_loop
gcd_done:
    ret
gv3_gcd_u64 ENDP

; RCX n -> RAX floor(sqrt(n))
gv3_isqrt_u64 PROC
    mov r8, rcx
    xor r9, r9
    mov r10, 0FFFFFFFFh
isqrt_loop:
    cmp r9, r10
    jae isqrt_done
    mov r11, r9
    add r11, r10
    inc r11
    shr r11, 1
    mov rax, r11
    mul r11
    cmp rax, r8
    ja isqrt_hi
    mov r9, r11
    jmp isqrt_loop
isqrt_hi:
    mov r10, r11
    dec r10
    jmp isqrt_loop
isqrt_done:
    mov rax, r9
    ret
gv3_isqrt_u64 ENDP

; RCX n -> RAX population count
gv3_popcnt_u64 PROC
    xor eax, eax
    test rcx, rcx
    jz pop_done
pop_loop:
    mov rdx, rcx
    dec rdx
    and rcx, rdx
    inc eax
    test rcx, rcx
    jnz pop_loop
pop_done:
    ret
gv3_popcnt_u64 ENDP

; RCX n -> RAX absolute value
gv3_abs_i64 PROC
    mov rax, rcx
    test rax, rax
    jns abs_done
    neg rax
abs_done:
    ret
gv3_abs_i64 ENDP

; RCX a, RDX b -> RAX min
gv3_min_i64 PROC
    mov rax, rcx
    cmp rcx, rdx
    jle min_done
    mov rax, rdx
min_done:
    ret
gv3_min_i64 ENDP

; RCX a, RDX b -> RAX max
gv3_max_i64 PROC
    mov rax, rcx
    cmp rcx, rdx
    jge max_done
    mov rax, rdx
max_done:
    ret
gv3_max_i64 ENDP

; RCX n -> RAX sign in {-1,0,1}
gv3_sign_i64 PROC
    xor eax, eax
    test rcx, rcx
    jz sign_done
    mov rax, 1
    jns sign_done
    or rax, -1
sign_done:
    ret
gv3_sign_i64 ENDP

; RCX x, RDX lo, R8 hi -> RAX clamped
gv3_clamp_i64 PROC
    mov rax, rcx
    cmp rax, rdx
    jge clamp_hi
    mov rax, rdx
clamp_hi:
    cmp rax, r8
    jle clamp_done
    mov rax, r8
clamp_done:
    ret
gv3_clamp_i64 ENDP

; RCX a, RDX b -> RAX lcm, 0 if either input is 0
gv3_lcm_u64 PROC
    test rcx, rcx
    jz lcm_zero
    test rdx, rdx
    jz lcm_zero
    push rbx
    push rsi
    mov rbx, rcx
    mov rsi, rdx
    call gv3_gcd_u64
    mov rcx, rax
    mov rax, rbx
    xor rdx, rdx
    div rcx
    mul rsi
    pop rsi
    pop rbx
    ret
lcm_zero:
    xor eax, eax
    ret
gv3_lcm_u64 ENDP

; RCX n -> EAX decimal digit count
gv3_digits_u64 PROC
    mov r9, 1
    mov r8, rcx
    cmp r8, 10
    jb digits_done
digits_loop:
    mov rax, r8
    xor rdx, rdx
    mov rcx, 10
    div rcx
    mov r8, rax
    inc r9
    cmp r8, 10
    jae digits_loop
digits_done:
    mov rax, r9
    ret
gv3_digits_u64 ENDP

; RCX n -> RAX bit-reversed n
gv3_bitrev_u64 PROC
    mov r8, rcx
    xor r9, r9
    mov ecx, 64
bitrev_loop:
    shl r9, 1
    mov rax, r8
    and rax, 1
    or r9, rax
    shr r8, 1
    dec ecx
    jnz bitrev_loop
    mov rax, r9
    ret
gv3_bitrev_u64 ENDP
END

