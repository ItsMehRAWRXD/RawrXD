OPTION CASEMAP:NONE
EXTERN CreateFileW:PROC
EXTERN GetFileSizeEx:PROC
EXTERN ReadFile:PROC
EXTERN CloseHandle:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC
PUBLIC mainCRTStartup

GENERIC_READ EQU 80000000h
FILE_SHARE_READ EQU 1
OPEN_EXISTING EQU 3
FILE_ATTRIBUTE_NORMAL EQU 80h
STD_OUTPUT_HANDLE EQU -11
INVALID_HANDLE_VALUE EQU -1

.data
modelName WORD 'F',':',92,'r','a','w','r','x','d',92,'m','o','d','e','l','s',92,'t','i','n','y','l','l','a','m','a','.','g','g','u','f',0
header BYTE 24 DUP(0)
fileHandle QWORD ?
fileSize QWORD ?
bytesRead DWORD ?
stdout QWORD ?
hexbuf BYTE 16 DUP(0)
newline BYTE 13,10
lab_magic BYTE 'GGUF_MAGIC=0x'
lab_version BYTE 'GGUF_VERSION=0x'
lab_tensors BYTE 'TENSOR_COUNT=0x'
lab_meta BYTE 'METADATA_COUNT=0x'
lab_size BYTE 'FILE_BYTES=0x'
len_magic EQU 13
len_version EQU 15
len_tensors EQU 15
len_meta EQU 17
len_size EQU 13

.code
mainCRTStartup PROC
    sub rsp,28h
    mov ecx,STD_OUTPUT_HANDLE
    call GetStdHandle
    mov stdout,rax
    lea rcx,modelName
    mov edx,GENERIC_READ
    mov r8d,FILE_SHARE_READ
    xor r9d,r9d
    mov qword ptr [rsp+20h],OPEN_EXISTING
    ; CreateFileW fifth and sixth arguments use stack after shadow space.
    mov qword ptr [rsp+28h],FILE_ATTRIBUTE_NORMAL
    mov qword ptr [rsp+30h],0
    call CreateFileW
    cmp rax,INVALID_HANDLE_VALUE
    je fail
    mov fileHandle,rax
    mov rcx,rax
    lea rdx,fileSize
    call GetFileSizeEx
    test eax,eax
    jz close_fail
    mov rcx,fileHandle
    lea rdx,header
    mov r8d,24
    lea r9,bytesRead
    mov qword ptr [rsp+20h],0
    call ReadFile
    test eax,eax
    jz close_fail
    cmp bytesRead,24
    jne close_fail
    cmp dword ptr [header],46554747h
    jne close_fail
    cmp dword ptr [header+4],3
    jne close_fail
    mov rcx,offset lab_magic
    mov edx,len_magic
    call write_buf
    mov ecx,dword ptr [header]
    lea rdx,hexbuf
    call hex64
    lea rcx,hexbuf
    mov edx,16
    call write_buf
    call write_nl
    mov rcx,offset lab_version
    mov edx,len_version
    call write_buf
    mov ecx,dword ptr [header+4]
    lea rdx,hexbuf
    call hex64
    lea rcx,hexbuf
    mov edx,16
    call write_buf
    call write_nl
    mov rcx,offset lab_tensors
    mov edx,len_tensors
    call write_buf
    mov rcx,qword ptr [header+8]
    lea rdx,hexbuf
    call hex64
    lea rcx,hexbuf
    mov edx,16
    call write_buf
    call write_nl
    mov rcx,offset lab_meta
    mov edx,len_meta
    call write_buf
    mov rcx,qword ptr [header+16]
    lea rdx,hexbuf
    call hex64
    lea rcx,hexbuf
    mov edx,16
    call write_buf
    call write_nl
    mov rcx,offset lab_size
    mov edx,len_size
    call write_buf
    mov rcx,fileSize
    lea rdx,hexbuf
    call hex64
    lea rcx,hexbuf
    mov edx,16
    call write_buf
    call write_nl
    mov rcx,fileHandle
    call CloseHandle
    add rsp,28h
    xor ecx,ecx
    jmp ExitProcess
close_fail:
    mov rcx,fileHandle
    call CloseHandle
fail:
    add rsp,28h
    mov ecx,1
    jmp ExitProcess
mainCRTStartup ENDP

write_buf PROC
    sub rsp,28h
    mov r8,rdx
    mov rdx,rcx
    mov rcx,stdout
    lea r9,[rsp+20h]
    mov qword ptr [rsp+20h],0
    call WriteFile
    add rsp,28h
    ret
write_buf ENDP

write_nl PROC
    lea rcx,newline
    mov edx,2
    jmp write_buf
write_nl ENDP

; RCX=value, RDX=16-byte destination. Hex output is big-endian text.
hex64 PROC
    mov r8,rdx
    mov r9,rcx
    mov r10d,16
hx:
    mov rax,r9
    shr rax,60
    and eax,0fh
    cmp al,9
    jbe short digit
    add al,37h
    jmp short store
digit: add al,30h
store:
    mov byte ptr [r8],al
    inc r8
    shl r9,4
    dec r10d
    jnz hx
    ret
hex64 ENDP
END
