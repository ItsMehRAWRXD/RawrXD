OPTION CASEMAP:NONE
; SHA-256 context: state[8] @0, byte count @32, used @40,
; phase @44 (0 active, 1 finalized), block[64] @48. 112 bytes.
; Status: 0 OK, 1 null argument, 2 invalid state, 3 length overflow.
PUBLIC Genesis_Sha256Init, Genesis_Sha256Update, Genesis_Sha256Transform
PUBLIC Genesis_Sha256Final, Genesis_RamfSha256Native
.CONST
ALIGN 4
sha_k DWORD 0428a2f98h,071374491h,0b5c0fbcfh,0e9b5dba5h,03956c25bh,059f111f1h,0923f82a4h,0ab1c5ed5h
      DWORD 0d807aa98h,012835b01h,0243185beh,0550c7dc3h,072be5d74h,080deb1feh,09bdc06a7h,0c19bf174h
      DWORD 0e49b69c1h,0efbe4786h,00fc19dc6h,0240ca1cch,02de92c6fh,04a7484aah,05cb0a9dch,076f988dah
      DWORD 0983e5152h,0a831c66dh,0b00327c8h,0bf597fc7h,0c6e00bf3h,0d5a79147h,006ca6351h,014292967h
      DWORD 027b70a85h,02e1b2138h,04d2c6dfch,053380d13h,0650a7354h,0766a0abbh,081c2c92eh,092722c85h
      DWORD 0a2bfe8a1h,0a81a664bh,0c24b8b70h,0c76c51a3h,0d192e819h,0d6990624h,0f40e3585h,0106aa070h
      DWORD 019a4c116h,01e376c08h,02748774ch,034b0bcb5h,0391c0cb3h,04ed8aa4ah,05b9cca4fh,0682e6ff3h
      DWORD 0748f82eeh,078a5636fh,084c87814h,08cc70208h,090befffah,0a4506cebh,0bef9a3f7h,0c67178f2h
.CODE
Genesis_Sha256Init PROC
    test rcx,rcx
    jz si_null
    mov DWORD PTR [rcx],06a09e667h
    mov DWORD PTR [rcx+4],0bb67ae85h
    mov DWORD PTR [rcx+8],03c6ef372h
    mov DWORD PTR [rcx+12],0a54ff53ah
    mov DWORD PTR [rcx+16],0510e527fh
    mov DWORD PTR [rcx+20],09b05688ch
    mov DWORD PTR [rcx+24],01f83d9abh
    mov DWORD PTR [rcx+28],05be0cd19h
    xor eax,eax
    mov QWORD PTR [rcx+32],rax
    mov QWORD PTR [rcx+40],rax
    mov edx,48
si_clear:
    mov QWORD PTR [rcx+rdx],rax
    add edx,8
    cmp edx,112
    jb si_clear
    ret
si_null:
    mov eax,1
    ret
Genesis_Sha256Init ENDP

; Internal compression primitive: RCX=context, RDX=64 readable bytes.
; Does not update byte count or buffered length. No external calls.
Genesis_Sha256Transform PROC FRAME
    sub rsp,296
    .allocstack 296
    .endprolog
    mov r8,rcx
    mov r9,rdx
    xor r10d,r10d
st_load:
    mov eax,DWORD PTR [r9+r10*4]
    bswap eax
    mov DWORD PTR [rsp+r10*4],eax
    inc r10d
    cmp r10d,16
    jb st_load
st_expand:
    ; sigma0(W[i-15])
    mov eax,DWORD PTR [rsp+r10*4-60]
    mov edx,eax
    mov ecx,eax
    ror eax,7
    ror edx,18
    shr ecx,3
    xor eax,edx
    xor eax,ecx
    mov r9d,eax
    ; sigma1(W[i-2])
    mov eax,DWORD PTR [rsp+r10*4-8]
    mov edx,eax
    mov ecx,eax
    ror eax,17
    ror edx,19
    shr ecx,10
    xor eax,edx
    xor eax,ecx
    add eax,r9d
    add eax,DWORD PTR [rsp+r10*4-64]
    add eax,DWORD PTR [rsp+r10*4-28]
    mov DWORD PTR [rsp+r10*4],eax
    inc r10d
    cmp r10d,64
    jb st_expand
    xor r10d,r10d
st_state:
    mov eax,DWORD PTR [r8+r10*4]
    mov DWORD PTR [rsp+r10*4+256],eax
    inc r10d
    cmp r10d,8
    jb st_state
    lea r11,sha_k
    xor r10d,r10d
st_round:
    ; a..h at 256,260,264,268,272,276,280,284.
    ; T1 = h + Sigma1(e) + Ch(e,f,g) + K[i] + W[i]
    mov eax,DWORD PTR [rsp+272]
    mov edx,eax
    mov ecx,eax
    ror eax,6
    ror edx,11
    ror ecx,25
    xor eax,edx
    xor eax,ecx
    mov r9d,eax
    mov eax,DWORD PTR [rsp+276]
    xor eax,DWORD PTR [rsp+280]
    and eax,DWORD PTR [rsp+272]
    xor eax,DWORD PTR [rsp+280]
    add eax,r9d
    add eax,DWORD PTR [rsp+284]
    add eax,DWORD PTR [r11+r10*4]
    add eax,DWORD PTR [rsp+r10*4]
    mov DWORD PTR [rsp+288],eax
    ; T2 = Sigma0(a) + Maj(a,b,c)
    mov eax,DWORD PTR [rsp+256]
    mov edx,eax
    mov ecx,eax
    ror eax,2
    ror edx,13
    ror ecx,22
    xor eax,edx
    xor eax,ecx
    mov r9d,eax
    mov eax,DWORD PTR [rsp+256]
    mov edx,DWORD PTR [rsp+260]
    mov ecx,eax
    and eax,edx
    xor ecx,edx
    and ecx,DWORD PTR [rsp+264]
    xor eax,ecx
    add r9d,eax
    ; Shift state and add temporaries, all modulo 2^32.
    mov eax,DWORD PTR [rsp+280]
    mov DWORD PTR [rsp+284],eax
    mov eax,DWORD PTR [rsp+276]
    mov DWORD PTR [rsp+280],eax
    mov eax,DWORD PTR [rsp+272]
    mov DWORD PTR [rsp+276],eax
    mov eax,DWORD PTR [rsp+268]
    add eax,DWORD PTR [rsp+288]
    mov DWORD PTR [rsp+272],eax
    mov eax,DWORD PTR [rsp+264]
    mov DWORD PTR [rsp+268],eax
    mov eax,DWORD PTR [rsp+260]
    mov DWORD PTR [rsp+264],eax
    mov eax,DWORD PTR [rsp+256]
    mov DWORD PTR [rsp+260],eax
    add r9d,DWORD PTR [rsp+288]
    mov DWORD PTR [rsp+256],r9d
    inc r10d
    cmp r10d,64
    jb st_round
    xor r10d,r10d
st_accumulate:
    mov eax,DWORD PTR [rsp+r10*4+256]
    add DWORD PTR [r8+r10*4],eax
    inc r10d
    cmp r10d,8
    jb st_accumulate
    add rsp,296
    ret
Genesis_Sha256Transform ENDP

Genesis_Sha256Update PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub rsp,32
    .allocstack 32
    .endprolog
    mov rbx,rcx
    mov rsi,rdx
    mov rdi,r8
    test rbx,rbx
    jz su_null
    cmp DWORD PTR [rbx+44],0
    jne su_state
    cmp DWORD PTR [rbx+40],64
    jae su_state
    test rdi,rdi
    jz su_ok
    test rsi,rsi
    jz su_null
    mov rax,QWORD PTR [rbx+32]
    add rax,rdi
    jc su_length
    mov rdx,01FFFFFFFFFFFFFFFh
    cmp rax,rdx
    ja su_length
    mov QWORD PTR [rbx+32],rax
su_loop:
    test rdi,rdi
    jz su_ok
    mov eax,DWORD PTR [rbx+40]
    test eax,eax
    jnz su_buffer
    cmp rdi,64
    jb su_buffer
    mov rcx,rbx
    mov rdx,rsi
    call Genesis_Sha256Transform
    add rsi,64
    sub rdi,64
    jmp su_loop
su_buffer:
    mov dl,BYTE PTR [rsi]
    mov BYTE PTR [rbx+rax+48],dl
    inc rsi
    dec rdi
    inc eax
    mov DWORD PTR [rbx+40],eax
    cmp eax,64
    jne su_loop
    mov rcx,rbx
    lea rdx,[rbx+48]
    call Genesis_Sha256Transform
    mov DWORD PTR [rbx+40],0
    jmp su_loop
su_ok:
    xor eax,eax
    jmp su_done
su_null:
    mov eax,1
    jmp su_done
su_state:
    mov eax,2
    jmp su_done
su_length:
    mov eax,3
su_done:
    add rsp,32
    pop rdi
    pop rsi
    pop rbx
    ret
Genesis_Sha256Update ENDP

Genesis_Sha256Final PROC FRAME
    push rbx
    .pushreg rbx
    push rdi
    .pushreg rdi
    sub rsp,40
    .allocstack 40
    .endprolog
    mov rbx,rcx
    mov rdi,rdx
    test rbx,rbx
    jz sf_null
    test rdi,rdi
    jz sf_null
    cmp DWORD PTR [rbx+44],0
    jne sf_state
    mov eax,DWORD PTR [rbx+40]
    cmp eax,64
    jae sf_state
    mov rdx,QWORD PTR [rbx+32]
    mov rcx,01FFFFFFFFFFFFFFFh
    cmp rdx,rcx
    ja sf_length
    mov BYTE PTR [rbx+rax+48],80h
    inc eax
    cmp eax,56
    jbe sf_zero_last
sf_zero_first:
    cmp eax,64
    jae sf_first_transform
    mov BYTE PTR [rbx+rax+48],0
    inc eax
    jmp sf_zero_first
sf_first_transform:
    mov rcx,rbx
    lea rdx,[rbx+48]
    call Genesis_Sha256Transform
    xor eax,eax
sf_zero_last:
    cmp eax,56
    jae sf_length_field
    mov BYTE PTR [rbx+rax+48],0
    inc eax
    jmp sf_zero_last
sf_length_field:
    mov rax,QWORD PTR [rbx+32]
    shl rax,3
    bswap rax
    mov QWORD PTR [rbx+104],rax
    mov rcx,rbx
    lea rdx,[rbx+48]
    call Genesis_Sha256Transform
    xor ecx,ecx
sf_output:
    mov eax,DWORD PTR [rbx+rcx*4]
    bswap eax
    mov DWORD PTR [rdi+rcx*4],eax
    inc ecx
    cmp ecx,8
    jb sf_output
    mov DWORD PTR [rbx+40],0
    mov DWORD PTR [rbx+44],1
    xor eax,eax
    jmp sf_done
sf_null:
    mov eax,1
    jmp sf_done
sf_state:
    mov eax,2
    jmp sf_done
sf_length:
    mov eax,3
sf_done:
    add rsp,40
    pop rdi
    pop rbx
    ret
Genesis_Sha256Final ENDP

; RCX=input, RDX=length, R8=32-byte digest output.
Genesis_RamfSha256Native PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub rsp,144
    .allocstack 144
    .endprolog
    mov rbx,rcx
    mov rsi,rdx
    mov rdi,r8
    test rdi,rdi
    jz sh_null
    lea rcx,[rsp+32]
    call Genesis_Sha256Init
    lea rcx,[rsp+32]
    mov rdx,rbx
    mov r8,rsi
    call Genesis_Sha256Update
    test eax,eax
    jnz sh_done
    lea rcx,[rsp+32]
    mov rdx,rdi
    call Genesis_Sha256Final
    jmp sh_done
sh_null:
    mov eax,1
sh_done:
    add rsp,144
    pop rdi
    pop rsi
    pop rbx
    ret
Genesis_RamfSha256Native ENDP
END
