OPTION CASEMAP:NONE
.code
PUBLIC Pyre_QueryCpuCaps
Pyre_QueryCpuCaps PROC
    push rbx
    push rsi
    push rdi
    xor esi, esi
    xor eax, eax
    cpuid
    mov edi, eax
    cmp edi, 1
    jb short done
    mov eax, 1
    cpuid
    bt edx, 26
    jnc short avx_check
    or esi, 1
avx_check:
    mov r8d, ecx
    bt ecx, 27
    jnc short done
    bt ecx, 28
    jnc short done
    xor ecx, ecx
    xgetbv
    mov r9d, eax
    and eax, 6
    cmp eax, 6
    jne short done
    or esi, 2
    bt r8d, 12
    jnc short extended
    or esi, 8
extended:
    cmp edi, 7
    jb short done
    mov eax, 7
    xor ecx, ecx
    cpuid
    bt ebx, 5
    jnc short avx512_check
    or esi, 4
avx512_check:
    bt ebx, 16
    jnc short done
    mov eax, r9d
    and eax, 0E6h
    cmp eax, 0E6h
    jne short done
    or esi, 16
done:
    mov eax, esi
    pop rdi
    pop rsi
    pop rbx
    ret
Pyre_QueryCpuCaps ENDP
END
