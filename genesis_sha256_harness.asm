EXTERN ComputeSha256:PROC
EXTERN GenesisVeh_Install:PROC
EXTERN GenesisVeh_SetBoundary:PROC
EXTERN ExitProcess:PROC
EXTERN sha_round_trace:BYTE
EXTERN sha_block_diag:BYTE
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN CreateFileW:PROC
EXTERN CloseHandle:PROC
EXTERN VirtualAlloc:PROC
EXTERN VirtualFree:PROC

.DATA
empty DB 0
abc DB 'a','b','c'
one_a DB 'a'
a55 DB 55 DUP('a')
a56 DB 56 DUP('a')
a57 DB 57 DUP('a')
a63 DB 63 DUP('a')
a64 DB 64 DUP('a')
a65 DB 65 DUP('a')
a119 DB 119 DUP('a')
a120 DB 120 DUP('a')
a121 DB 121 DUP('a')
a127 DB 127 DUP('a')
a128 DB 128 DUP('a')
a129 DB 129 DUP('a')
nist_input DB "abcdbcdecdefdefgefghfghighijhijk"
           DB "ijkljklmklmnlmnomnopnopq"
want_empty DB 0E3h,0B0h,0C4h,042h,098h,0FCh,01Ch,014h,09Ah,0FBh,0F4h,0C8h,099h,06Fh,0B9h,024h,027h,0AEh,041h,0E4h,064h,09Bh,093h,04Ch,0A4h,095h,099h,01Bh,078h,052h,0B8h,055h
want_abc DB 0BAh,078h,016h,0BFh,08Fh,001h,0CFh,0EAh,041h,041h,040h,0DEh,05Dh,0AEh,022h,023h,0B0h,036h,01Ah,039h,061h,077h,09Ah,09Ch,0B4h,010h,0FFh,061h,0F2h,000h,015h,0ADh
want_one_a DB 0CAh,097h,081h,012h,0CAh,01Bh,0BDh,0CAh,0FAh,0C2h,031h,0B3h,09Ah,023h,0DCh,04Dh,0A7h,086h,0EFh,0F8h,014h,07Ch,04Eh,072h,0B9h,080h,077h,085h,0AFh,0EEh,048h,0BBh
want_55 DB 09Fh,043h,090h,0F8h,0D3h,00Ch,02Dh,0D9h,02Eh,0C9h,0F0h,095h,0B6h,05Eh,02Bh,09Ah,0E9h,0B0h,0A9h,025h,0A5h,025h,08Eh,024h,01Ch,09Fh,01Eh,091h,00Fh,073h,043h,018h
want_56 DB 0B3h,054h,039h,0A4h,0ACh,06Fh,009h,048h,0B6h,0D6h,0F9h,0E3h,0C6h,0AFh,00Fh,05Fh,059h,00Ch,0E2h,00Fh,01Bh,0DEh,070h,090h,0EFh,079h,070h,068h,06Eh,0C6h,073h,08Ah
want_57 DB 0F1h,03Bh,02Dh,072h,046h,059h,0EBh,03Bh,0F4h,07Fh,02Dh,0D6h,0AFh,01Ah,0CCh,0C8h,07Bh,081h,0F0h,09Fh,059h,0F2h,0B7h,05Eh,05Ch,00Bh,0EDh,065h,089h,0DFh,0E8h,0C6h
want_63 DB 07Dh,03Eh,074h,0A0h,05Dh,07Dh,0B1h,05Bh,0CEh,04Ah,0D9h,0ECh,006h,058h,0EAh,098h,0E3h,0F0h,06Eh,0EEh,0CFh,016h,0B4h,0C6h,0FFh,0F2h,0DAh,045h,07Dh,0DCh,02Fh,034h
want_64 DB 0FFh,0E0h,054h,0FEh,07Ah,0E0h,0CBh,06Dh,0C6h,05Ch,03Ah,0F9h,0B6h,01Dh,052h,009h,0F4h,039h,085h,01Dh,0B4h,03Dh,00Bh,0A5h,099h,073h,037h,0DFh,015h,046h,068h,0EBh
want_65 DB 063h,053h,061h,0C4h,08Bh,0B9h,0EAh,0B1h,041h,098h,0E7h,06Eh,0A8h,0ABh,07Fh,01Ah,041h,068h,05Dh,06Ah,0D6h,02Ah,0A9h,014h,06Dh,030h,01Dh,04Fh,017h,0EBh,00Ah,0E0h
want_119 DB 031h,0EBh,0A5h,01Ch,031h,03Ah,05Ch,008h,022h,06Ah,0DFh,018h,0D4h,0A3h,059h,0CFh,0DFh,0D8h,0D2h,0E8h,016h,0B1h,03Fh,04Ah,0F9h,052h,0F7h,0EAh,065h,084h,0DCh,0FBh
want_120 DB 02Fh,03Dh,033h,054h,032h,0C7h,00Bh,058h,00Ah,0F0h,0E8h,0E1h,0B3h,067h,04Ah,07Ch,002h,00Dh,068h,03Ah,0A5h,0F7h,03Ah,0AAh,0EDh,0FDh,0C5h,05Ah,0F9h,004h,0C2h,01Ch
want_121 DB 0E9h,061h,053h,020h,012h,08Ch,0C7h,0A3h,0D6h,007h,08Eh,09Ah,0F0h,056h,003h,018h,08Eh,05Ch,0CBh,0F0h,0D0h,07Dh,08Bh,073h,05Dh,03Dh,0F5h,0E8h,0E0h,0C1h,028h,01Fh
want_127 DB 0C5h,07Eh,092h,078h,0AFh,078h,0FAh,03Ch,0ABh,038h,066h,07Bh,0EFh,04Ch,0E2h,09Dh,078h,037h,087h,0A2h,0F7h,031h,0D4h,0E1h,022h,000h,027h,00Fh,00Ch,032h,032h,00Ah
want_128 DB 068h,036h,0CFh,013h,0BAh,0C4h,000h,0E9h,010h,050h,071h,0CDh,06Ah,0F4h,070h,084h,0DFh,0ACh,0ADh,04Eh,05Eh,030h,02Ch,094h,0BFh,0EDh,024h,0E0h,013h,0AFh,0B7h,03Eh
want_129 DB 0C1h,02Ch,0B0h,024h,0A2h,0E5h,055h,01Ch,0CAh,00Eh,008h,0FCh,0E8h,0F1h,0C5h,0E3h,014h,055h,05Ch,0C3h,0FEh,0F6h,032h,09Eh,0E9h,094h,0A3h,0DBh,075h,021h,066h,0AEh
want_nist DB 024h,08Dh,06Ah,061h,0D2h,006h,038h,0B8h,0E5h,0C0h,026h,093h,00Ch,03Eh,060h,039h,0A3h,03Ch,0E4h,059h,064h,0FFh,021h,067h,0F6h,0ECh,0EDh,0D4h,019h,0DBh,006h,0C1h
want_million DB 0CDh,0C7h,06Eh,05Ch,099h,014h,0FBh,092h,081h,0A1h,0C7h,0E2h,084h,0D7h,03Eh,067h,0F1h,080h,09Ah,048h,0A4h,097h,020h,00Eh,004h,06Dh,039h,0CCh,0C7h,011h,02Ch,0D0h
ALIGN 16
integrity_input DB 32 DUP(0A5h),129 DUP('a'),32 DUP(05Ah)
integrity_output DB 32 DUP(0C3h),32 DUP(00h),32 DUP(03Ch)

ALIGN 16
abi_xmm_sentinels DB 16 DUP(011h),16 DUP(022h),16 DUP(033h),16 DUP(044h)
                  DB 16 DUP(055h),16 DUP(066h),16 DUP(077h),16 DUP(088h)
                  DB 16 DUP(099h),16 DUP(0AAh)
digest_buf DB 32 DUP(0)
digest_path DW 's','h','a','_','d','i','g','e','s','t','.','b','i','n',0
probe_path DW 's','h','a','_','p','r','o','b','e','.','b','i','n',0
trace_path DW 's','h','a','_','r','o','u','n','d','_','t','r','a','c','e','.','b','i','n',0
block_path DW 's','h','a','_','b','l','o','c','k','.','b','i','n',0

.CODE
DumpDigest PROC
    sub rsp,48h
    mov QWORD PTR [rsp+38h],rcx
    lea rcx,digest_path
    mov edx,40000000h
    xor r8d,r8d
    xor r9d,r9d
    mov QWORD PTR [rsp+20h],2
    mov QWORD PTR [rsp+28h],80h
    mov QWORD PTR [rsp+30h],0
    call CreateFileW
    cmp rax,-1
    je dump_done
    mov QWORD PTR [rsp+30h],rax
    mov rcx,rax
    mov rdx,QWORD PTR [rsp+38h]
    mov r8d,32
    lea r9,[rsp+20h]
    mov QWORD PTR [rsp+20h],0
    mov QWORD PTR [rsp+28h],0
    call WriteFile
    mov rcx,QWORD PTR [rsp+30h]
    call CloseHandle
dump_done:
    add rsp,48h
    ret
DumpDigest ENDP

DumpTrace PROC
    sub rsp,48h
    lea rcx,trace_path
    mov edx,40000000h
    xor r8d,r8d
    xor r9d,r9d
    mov QWORD PTR [rsp+20h],2
    mov QWORD PTR [rsp+28h],80h
    mov QWORD PTR [rsp+30h],0
    call CreateFileW
    cmp rax,-1
    je trace_done
    mov QWORD PTR [rsp+30h],rax
    mov rcx,rax
    lea rdx,sha_round_trace
    mov r8d,3328
    lea r9,[rsp+20h]
    mov QWORD PTR [rsp+20h],0
    mov QWORD PTR [rsp+28h],0
    call WriteFile
    mov rcx,QWORD PTR [rsp+30h]
    call CloseHandle
trace_done:
    add rsp,48h
    ret
DumpTrace ENDP

DumpBlock PROC
    sub rsp,48h
    lea rcx,block_path
    mov edx,40000000h
    xor r8d,r8d
    xor r9d,r9d
    mov QWORD PTR [rsp+20h],2
    mov QWORD PTR [rsp+28h],80h
    mov QWORD PTR [rsp+30h],0
    call CreateFileW
    cmp rax,-1
    je block_done
    mov QWORD PTR [rsp+30h],rax
    mov rcx,rax
    lea rdx,sha_block_diag
    mov r8d,64
    lea r9,[rsp+20h]
    mov QWORD PTR [rsp+20h],0
    mov QWORD PTR [rsp+28h],0
    call WriteFile
    mov rcx,QWORD PTR [rsp+30h]
    call CloseHandle
block_done:
    add rsp,48h
    ret
DumpBlock ENDP

RunVector PROC
    sub rsp,48h
    mov QWORD PTR [rsp+40h],r8
    lea r8,digest_buf
    call ComputeSha256
    test eax,eax
    jnz rv_fail
    mov r8,QWORD PTR [rsp+40h]
    lea rsi,digest_buf
    mov rdi,r8
    mov ecx,32
    cld
    repe cmpsb
    jne rv_fail
    xor eax,eax
    add rsp,48h
    ret
rv_fail:
    lea rcx,digest_buf
    call DumpDigest
    mov eax,1
    add rsp,48h
    ret
RunVector ENDP

RunIntegrity PROC
    sub rsp,48h
    lea rcx,integrity_input+20h
    mov edx,129
    lea r8,integrity_output+20h
    call ComputeSha256
    test eax,eax
    jnz ri_fail
    lea rsi,integrity_input
    mov ecx,32
    mov al,0A5h
ri_in_pre:
    cmp BYTE PTR [rsi],al
    jne ri_fail
    inc rsi
    loop ri_in_pre
    lea rsi,integrity_input+0A1h
    mov ecx,32
    mov al,05Ah
ri_in_post:
    cmp BYTE PTR [rsi],al
    jne ri_fail
    inc rsi
    loop ri_in_post
    lea rsi,integrity_output
    mov ecx,32
    mov al,0C3h
ri_out_pre:
    cmp BYTE PTR [rsi],al
    jne ri_fail
    inc rsi
    loop ri_out_pre
    lea rsi,integrity_output+40h
    mov ecx,32
    mov al,03Ch
ri_out_post:
    cmp BYTE PTR [rsi],al
    jne ri_fail
    inc rsi
    loop ri_out_post
    mov r10,QWORD PTR [integrity_output+20h]
    mov r11,01C55E5A224B02CC1h
    cmp r10,r11
    jne ri_fail
    mov r10,QWORD PTR [integrity_output+28h]
    mov r11,0E3C5F1E8FC080ECAh
    cmp r10,r11
    jne ri_fail
    mov r10,QWORD PTR [integrity_output+30h]
    mov r11,09E32F6FEC35C5514h
    cmp r10,r11
    jne ri_fail
    mov r10,QWORD PTR [integrity_output+38h]
    mov r11,0AE662175DBA394E9h
    cmp r10,r11
    jne ri_fail
    mov DWORD PTR [rsp+40h],1024
ri_repeat:
    lea rcx,integrity_input+20h
    mov edx,129
    lea r8,integrity_output+20h
    call ComputeSha256
    test eax,eax
    jnz ri_fail
    dec DWORD PTR [rsp+40h]
    jnz ri_repeat
    xor eax,eax
    add rsp,48h
    ret
ri_fail:
    mov eax,1
    add rsp,48h
    ret
RunIntegrity ENDP

; VerifySha256ABI: validates nonvolatile GPR/XMM preservation and RSP.
; Returns EAX=0 on success, otherwise a distinct failure code.
VerifySha256ABI PROC FRAME
    sub rsp,1B8h
    .ALLOCSTACK 1B8h
    .ENDPROLOG
    mov QWORD PTR [rsp+020h],rbx
    mov QWORD PTR [rsp+028h],rbp
    mov QWORD PTR [rsp+030h],rsi
    mov QWORD PTR [rsp+038h],rdi
    mov QWORD PTR [rsp+040h],r12
    mov QWORD PTR [rsp+048h],r13
    mov QWORD PTR [rsp+050h],r14
    mov QWORD PTR [rsp+058h],r15
    movdqu XMMWORD PTR [rsp+060h],xmm6
    movdqu XMMWORD PTR [rsp+070h],xmm7
    movdqu XMMWORD PTR [rsp+080h],xmm8
    movdqu XMMWORD PTR [rsp+090h],xmm9
    movdqu XMMWORD PTR [rsp+0A0h],xmm10
    movdqu XMMWORD PTR [rsp+0B0h],xmm11
    movdqu XMMWORD PTR [rsp+0C0h],xmm12
    movdqu XMMWORD PTR [rsp+0D0h],xmm13
    movdqu XMMWORD PTR [rsp+0E0h],xmm14
    movdqu XMMWORD PTR [rsp+0F0h],xmm15
    mov QWORD PTR [rsp+100h],rsp
    mov QWORD PTR [rsp+108h],rcx
    mov QWORD PTR [rsp+110h],rdx
    mov QWORD PTR [rsp+118h],r8

    mov rbx,01111111111111111h
    mov rbp,02222222222222222h
    mov rsi,03333333333333333h
    mov rdi,04444444444444444h
    mov r12,05555555555555555h
    mov r13,06666666666666666h
    mov r14,07777777777777777h
    mov r15,08888888888888888h
    movdqu xmm6,XMMWORD PTR [abi_xmm_sentinels+000h]
    movdqu xmm7,XMMWORD PTR [abi_xmm_sentinels+010h]
    movdqu xmm8,XMMWORD PTR [abi_xmm_sentinels+020h]
    movdqu xmm9,XMMWORD PTR [abi_xmm_sentinels+030h]
    movdqu xmm10,XMMWORD PTR [abi_xmm_sentinels+040h]
    movdqu xmm11,XMMWORD PTR [abi_xmm_sentinels+050h]
    movdqu xmm12,XMMWORD PTR [abi_xmm_sentinels+060h]
    movdqu xmm13,XMMWORD PTR [abi_xmm_sentinels+070h]
    movdqu xmm14,XMMWORD PTR [abi_xmm_sentinels+080h]
    movdqu xmm15,XMMWORD PTR [abi_xmm_sentinels+090h]

    mov rcx,QWORD PTR [rsp+108h]
    mov rdx,QWORD PTR [rsp+110h]
    mov r8,QWORD PTR [rsp+118h]
    call ComputeSha256
    test eax,eax
    jnz abi_fail_api
    mov r10,01111111111111111h
    cmp rbx,r10
    jne abi_fail_rbx
    mov r10,02222222222222222h
    cmp rbp,r10
    jne abi_fail_rbp
    mov r10,03333333333333333h
    cmp rsi,r10
    jne abi_fail_rsi
    mov r10,04444444444444444h
    cmp rdi,r10
    jne abi_fail_rdi
    mov r10,05555555555555555h
    cmp r12,r10
    jne abi_fail_r12
    mov r10,06666666666666666h
    cmp r13,r10
    jne abi_fail_r13
    mov r10,07777777777777777h
    cmp r14,r10
    jne abi_fail_r14
    mov r10,08888888888888888h
    cmp r15,r10
    jne abi_fail_r15
    cmp rsp,QWORD PTR [rsp+100h]
    jne abi_fail_rsp

    movdqu xmm0,XMMWORD PTR [abi_xmm_sentinels+000h]
    pcmpeqb xmm0,xmm6
    pmovmskb eax,xmm0
    cmp eax,0FFFFh
    jne abi_fail_xmm
    movdqu xmm0,XMMWORD PTR [abi_xmm_sentinels+010h]
    pcmpeqb xmm0,xmm7
    pmovmskb eax,xmm0
    cmp eax,0FFFFh
    jne abi_fail_xmm
    movdqu xmm0,XMMWORD PTR [abi_xmm_sentinels+020h]
    pcmpeqb xmm0,xmm8
    pmovmskb eax,xmm0
    cmp eax,0FFFFh
    jne abi_fail_xmm
    movdqu xmm0,XMMWORD PTR [abi_xmm_sentinels+030h]
    pcmpeqb xmm0,xmm9
    pmovmskb eax,xmm0
    cmp eax,0FFFFh
    jne abi_fail_xmm
    movdqu xmm0,XMMWORD PTR [abi_xmm_sentinels+040h]
    pcmpeqb xmm0,xmm10
    pmovmskb eax,xmm0
    cmp eax,0FFFFh
    jne abi_fail_xmm
    movdqu xmm0,XMMWORD PTR [abi_xmm_sentinels+050h]
    pcmpeqb xmm0,xmm11
    pmovmskb eax,xmm0
    cmp eax,0FFFFh
    jne abi_fail_xmm
    movdqu xmm0,XMMWORD PTR [abi_xmm_sentinels+060h]
    pcmpeqb xmm0,xmm12
    pmovmskb eax,xmm0
    cmp eax,0FFFFh
    jne abi_fail_xmm
    movdqu xmm0,XMMWORD PTR [abi_xmm_sentinels+070h]
    pcmpeqb xmm0,xmm13
    pmovmskb eax,xmm0
    cmp eax,0FFFFh
    jne abi_fail_xmm
    movdqu xmm0,XMMWORD PTR [abi_xmm_sentinels+080h]
    pcmpeqb xmm0,xmm14
    pmovmskb eax,xmm0
    cmp eax,0FFFFh
    jne abi_fail_xmm
    movdqu xmm0,XMMWORD PTR [abi_xmm_sentinels+090h]
    pcmpeqb xmm0,xmm15
    pmovmskb eax,xmm0
    cmp eax,0FFFFh
    jne abi_fail_xmm
    xor r11d,r11d
    jmp abi_restore
abi_fail_api: mov r11d,201
    jmp abi_restore
abi_fail_rbx: mov r11d,202
    jmp abi_restore
abi_fail_rbp: mov r11d,203
    jmp abi_restore
abi_fail_rsi: mov r11d,204
    jmp abi_restore
abi_fail_rdi: mov r11d,205
    jmp abi_restore
abi_fail_r12: mov r11d,206
    jmp abi_restore
abi_fail_r13: mov r11d,207
    jmp abi_restore
abi_fail_r14: mov r11d,208
    jmp abi_restore
abi_fail_r15: mov r11d,209
    jmp abi_restore
abi_fail_xmm: mov r11d,210
    jmp abi_restore
abi_fail_rsp: mov r11d,211
abi_restore:
    mov rax,r11
    mov rbx,QWORD PTR [rsp+020h]
    mov rbp,QWORD PTR [rsp+028h]
    mov rsi,QWORD PTR [rsp+030h]
    mov rdi,QWORD PTR [rsp+038h]
    mov r12,QWORD PTR [rsp+040h]
    mov r13,QWORD PTR [rsp+048h]
    mov r14,QWORD PTR [rsp+050h]
    mov r15,QWORD PTR [rsp+058h]
    movdqu xmm6,XMMWORD PTR [rsp+060h]
    movdqu xmm7,XMMWORD PTR [rsp+070h]
    movdqu xmm8,XMMWORD PTR [rsp+080h]
    movdqu xmm9,XMMWORD PTR [rsp+090h]
    movdqu xmm10,XMMWORD PTR [rsp+0A0h]
    movdqu xmm11,XMMWORD PTR [rsp+0B0h]
    movdqu xmm12,XMMWORD PTR [rsp+0C0h]
    movdqu xmm13,XMMWORD PTR [rsp+0D0h]
    movdqu xmm14,XMMWORD PTR [rsp+0E0h]
    movdqu xmm15,XMMWORD PTR [rsp+0F0h]
    add rsp,1B8h
    ret
VerifySha256ABI ENDP

PUBLIC sha256HarnessCRTStartup
sha256HarnessCRTStartup PROC FRAME
    sub rsp,48h
    .ALLOCSTACK 48h
    .ENDPROLOG
    call GenesisVeh_Install
    test eax,eax
    jnz fail_veh
    lea rcx,empty
    xor edx,edx
    lea r8,digest_buf
    call ComputeSha256
    test eax,eax
    jnz fail_empty_api
    call DumpBlock
    call DumpTrace
    lea rsi,digest_buf
    lea rdi,want_empty
    mov rax,QWORD PTR [digest_buf+00h]
    cmp rax,QWORD PTR [want_empty+00h]
    jne fail_empty_cmp
    mov rax,QWORD PTR [digest_buf+08h]
    cmp rax,QWORD PTR [want_empty+08h]
    jne fail_empty_cmp
    mov rax,QWORD PTR [digest_buf+10h]
    cmp rax,QWORD PTR [want_empty+10h]
    jne fail_empty_cmp
    mov rax,QWORD PTR [digest_buf+18h]
    cmp rax,QWORD PTR [want_empty+18h]
    jne fail_empty_cmp
    lea rcx,one_a
    mov edx,1
    lea r8,digest_buf
    call ComputeSha256
    test eax,eax
    jnz fail_one_api
    mov r10,QWORD PTR [digest_buf]
    mov r11,0CABD1BCA128197CAh
    cmp r10,r11
    jne fail_one_cmp
    mov r10,QWORD PTR [digest_buf+8]
    mov r11,04DDC239AB331C2FAh
    cmp r10,r11
    jne fail_one_cmp
    mov r10,QWORD PTR [digest_buf+16]
    mov r11,724E7C14F8EF86A7h
    cmp r10,r11
    jne fail_one_cmp
    mov r10,QWORD PTR [digest_buf+24]
    mov r11,0BB48EEAF857780B9h
    cmp r10,r11
    jne fail_one_cmp
    lea rcx,a55
    mov edx,55
    lea r8,digest_buf
    call ComputeSha256
    test eax,eax
    jnz fail_55_api
    mov r10,QWORD PTR [digest_buf]
    mov r11,0D92D0CD3F890439Fh
    cmp r10,r11
    jne fail_55_cmp
    mov r10,QWORD PTR [digest_buf+8]
    mov r11,9A2B5EB695F0C92Eh
    cmp r10,r11
    jne fail_55_cmp
    mov r10,QWORD PTR [digest_buf+16]
    mov r11,248E25A525A9B0E9h
    cmp r10,r11
    jne fail_55_cmp
    mov r10,QWORD PTR [digest_buf+24]
    mov r11,1843730F911E9F1Ch
    cmp r10,r11
    jne fail_55_cmp
    lea rcx,a56
    mov edx,56
    lea r8,digest_buf
    call ComputeSha256
    test eax,eax
    jnz fail_56_api
    mov r10,QWORD PTR [digest_buf]
    mov r11,48096FACA43954B3h
    cmp r10,r11
    jne fail_56_cmp
    mov r10,QWORD PTR [digest_buf+8]
    mov r11,5F0FAFC6E3F9D6B6h
    cmp r10,r11
    jne fail_56_cmp
    mov r10,QWORD PTR [digest_buf+16]
    mov r11,9070DE1B0FE20C59h
    cmp r10,r11
    jne fail_56_cmp
    mov r10,QWORD PTR [digest_buf+24]
    mov r11,8A73C66E687079EFh
    cmp r10,r11
    jne fail_56_cmp
    lea rcx,a57
    mov edx,57
    lea r8,digest_buf
    call ComputeSha256
    test eax,eax
    jnz fail_57_api
    mov r10,QWORD PTR [digest_buf]
    mov r11,3BEB5946722D3BF1h
    cmp r10,r11
    jne fail_57_cmp
    mov r10,QWORD PTR [digest_buf+8]
    mov r11,0C8CC1AAFD62D7FF4h
    cmp r10,r11
    jne fail_57_cmp
    mov r10,QWORD PTR [digest_buf+16]
    mov r11,5EB7F2599FF0817Bh
    cmp r10,r11
    jne fail_57_cmp
    mov r10,QWORD PTR [digest_buf+24]
    mov r11,0C6E8DF8965ED0B5Ch
    cmp r10,r11
    jne fail_57_cmp
    lea rcx,a63
    mov edx,63
    lea r8,digest_buf
    call ComputeSha256
    test eax,eax
    jnz fail_63_api
    mov r10,QWORD PTR [digest_buf]
    mov r11,5BB17D5DA0743E7Dh
    cmp r10,r11
    jne fail_63_cmp
    mov r10,QWORD PTR [digest_buf+8]
    mov r11,98EA5806ECD94ACEh
    cmp r10,r11
    jne fail_63_cmp
    mov r10,QWORD PTR [digest_buf+16]
    mov r11,0C6B416CFEE6EF0E3h
    cmp r10,r11
    jne fail_63_cmp
    mov r10,QWORD PTR [digest_buf+24]
    mov r11,342FDC7D45DAF2FFh
    cmp r10,r11
    jne fail_63_cmp
    lea rcx,a64
    mov edx,64
    lea r8,digest_buf
    call ComputeSha256
    test eax,eax
    jnz fail_64_api
    mov r10,QWORD PTR [digest_buf]
    mov r11,6DCBE07AFE54E0FFh
    cmp r10,r11
    jne fail_64_cmp
    mov r10,QWORD PTR [digest_buf+8]
    mov r11,09521DB6F93A5CC6h
    cmp r10,r11
    jne fail_64_cmp
    mov r10,QWORD PTR [digest_buf+16]
    mov r11,0A50B3DB41D8539F4h
    cmp r10,r11
    jne fail_64_cmp
    mov r10,QWORD PTR [digest_buf+24]
    mov r11,0EB684615DF377399h
    cmp r10,r11
    jne fail_64_cmp
    lea rcx,a65
    mov edx,65
    lea r8,digest_buf
    call ComputeSha256
    test eax,eax
    jnz fail_65_api
    mov r10,QWORD PTR [digest_buf]
    mov r11,0B1EAB98BC4615363h
    cmp r10,r11
    jne fail_65_cmp
    mov r10,QWORD PTR [digest_buf+8]
    mov r11,1A7FABA86EE79841h
    cmp r10,r11
    jne fail_65_cmp
    mov r10,QWORD PTR [digest_buf+16]
    mov r11,14A92AD66A5D6841h
    cmp r10,r11
    jne fail_65_cmp
    mov r10,QWORD PTR [digest_buf+24]
    mov r11,0E00AEB174F1D306Dh
    cmp r10,r11
    jne fail_65_cmp
    lea rcx,a119
    mov edx,119
    lea r8,want_119
    call RunVector
    test eax,eax
    jnz fail_119
    lea rcx,a120
    mov edx,120
    lea r8,want_120
    call RunVector
    test eax,eax
    jnz fail_120
    lea rcx,a121
    mov edx,121
    lea r8,want_121
    call RunVector
    test eax,eax
    jnz fail_121
    lea rcx,a127
    mov edx,127
    lea r8,want_127
    call RunVector
    test eax,eax
    jnz fail_127
    lea rcx,a128
    mov edx,128
    lea r8,want_128
    call RunVector
    test eax,eax
    jnz fail_128
    lea rcx,a129
    mov edx,129
    lea r8,want_129
    call RunVector
    test eax,eax
    jnz fail_129
    lea rcx,nist_input
    mov edx,56
    lea r8,want_nist
    call RunVector
    test eax,eax
    jnz fail_nist
    xor ecx,ecx
    mov edx,0F4240h
    mov r8d,3000h
    mov r9d,4
    call VirtualAlloc
    test rax,rax
    jz fail_million_alloc
    mov QWORD PTR [rsp+40h],rax
    mov rdi,rax
    mov ecx,0F4240h
    mov eax,61h
    rep stosb
    mov rcx,QWORD PTR [rsp+40h]
    mov edx,0F4240h
    lea r8,want_million
    call RunVector
    mov r10d,eax
    mov rcx,QWORD PTR [rsp+40h]
    mov edx,0F4240h
    lea r8,digest_buf
    call VerifySha256ABI
    test eax,eax
    jnz fail_abi
    mov rcx,QWORD PTR [rsp+40h]
    xor edx,edx
    mov r8d,8000h
    call VirtualFree
    test r10d,r10d
    jnz fail_million
    lea rcx,abc
    mov edx,3
    lea r8,digest_buf
    call ComputeSha256
    test eax,eax
    jnz fail_abc_api
    mov r10,QWORD PTR [digest_buf]
    mov r11,0EACF018FBF1678BAh
    cmp r10,r11
    jne fail_abc_cmp
    mov r10,QWORD PTR [digest_buf+8]
    mov r11,2322AE5DDE404141h
    cmp r10,r11
    jne fail_abc_cmp
    mov r10,QWORD PTR [digest_buf+16]
    mov r11,9C7A1796A36103B0h
    cmp r10,r11
    jne fail_abc_cmp
    mov r10,QWORD PTR [digest_buf+24]
    mov r11,0AD1500F261FF10B4h
    cmp r10,r11
    jne fail_abc_cmp
    lea rcx,VerifySha256ABI
    call GenesisVeh_SetBoundary
    call RunIntegrity
    test eax,eax
    jnz fail_integrity
    lea rcx,empty
    xor edx,edx
    lea r8,digest_buf
    call VerifySha256ABI
    test eax,eax
    jnz fail_abi
    lea rcx,empty
    xor edx,edx
    lea r8,digest_buf
    call VerifySha256ABI
    test eax,eax
    jnz fail_abi
    lea rcx,a65
    mov edx,65
    lea r8,digest_buf
    call VerifySha256ABI
    test eax,eax
    jnz fail_abi
    lea rcx,a129
    mov edx,129
    lea r8,digest_buf
    call VerifySha256ABI
    test eax,eax
    jnz fail_abi
    xor ecx,ecx
    call ExitProcess
fail_empty:
    lea rcx,digest_buf
    call DumpDigest
    mov ecx,2
    call ExitProcess
fail_empty_api:
    mov ecx,31
    call ExitProcess
fail_empty_cmp:
    lea rcx,digest_buf
    call DumpDigest
    mov ecx,32
    call ExitProcess
fail_one_api:
    mov ecx,41
    call ExitProcess
fail_one_cmp:
    mov ecx,42
    call ExitProcess
fail_55_api:
    mov ecx,55
    call ExitProcess
fail_55_cmp:
    mov ecx,56
    call ExitProcess
fail_56_api:
    mov ecx,57
    call ExitProcess
fail_56_cmp:
    mov ecx,58
    call ExitProcess
fail_57_api:
    mov ecx,59
    call ExitProcess
fail_57_cmp:
    mov ecx,60
    call ExitProcess
fail_63_api:
    mov ecx,61
    call ExitProcess
fail_63_cmp:
    mov ecx,62
    call ExitProcess
fail_64_api:
    mov ecx,63
    call ExitProcess
fail_64_cmp:
    mov ecx,64
    call ExitProcess
fail_65_api:
    mov ecx,65
    call ExitProcess
fail_65_cmp:
    mov ecx,66
    call ExitProcess
fail_119:
    mov ecx,119
    call ExitProcess
fail_120:
    mov ecx,120
    call ExitProcess
fail_121:
    mov ecx,121
    call ExitProcess
fail_127:
    mov ecx,127
    call ExitProcess
fail_128:
    mov ecx,128
    call ExitProcess
fail_129:
    mov ecx,129
    call ExitProcess
fail_nist:
    mov ecx,130
    call ExitProcess
fail_million_alloc:
    mov ecx,131
    call ExitProcess
fail_million:
    mov ecx,132
    call ExitProcess
fail_integrity:
    mov ecx,140
    call ExitProcess
fail_abi:
    mov ecx,eax
    call ExitProcess
fail_veh:
    mov ecx,150
    call ExitProcess
fail_abc_api:
    mov ecx,33
    call ExitProcess
fail_abc_cmp:
    lea rcx,digest_buf
    call DumpDigest
    mov ecx,34
    call ExitProcess
fail:
    mov ecx,1
    call ExitProcess
sha256HarnessCRTStartup ENDP
END
