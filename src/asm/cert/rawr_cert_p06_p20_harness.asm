; ==============================================================================
; rawr_cert_p06_p20_harness.asm
; Canonical P01/P02/P03 Native COFF/PE Builder + P08-P09 Host Smoke Harness
; Pure x64 MASM | Zero CRT | Zero External Dependencies | Win64 ABI (/W3 /WX)
; ==============================================================================

OPTION CASEMAP:NONE

; ------------------------------------------------------------------------------
; Win32 Kernel32 Imports (kernel32.lib)
; ------------------------------------------------------------------------------
EXTERNDEF GetProcessHeap:PROC
EXTERNDEF HeapAlloc:PROC
EXTERNDEF HeapFree:PROC
EXTERNDEF CreateFileW:PROC
EXTERNDEF WriteFile:PROC
EXTERNDEF CloseHandle:PROC
EXTERNDEF CreateProcessW:PROC
EXTERNDEF WaitForSingleObject:PROC
EXTERNDEF GetExitCodeProcess:PROC
EXTERNDEF ExitProcess:PROC

; ------------------------------------------------------------------------------
; Public Exports (Single Canonical Definitions per P03)
; ------------------------------------------------------------------------------
PUBLIC RawrCoff_BuildMinimalObject
PUBLIC B288_AssembleAndBuildPe64
PUBLIC RawrCert_WriteArtifactW
PUBLIC RawrCert_VerifyPeExecutionW
PUBLIC RawrCert_RunNativeToolchainSmoke
PUBLIC RawrCert_Main

; ------------------------------------------------------------------------------
; Win32 & PE/COFF Constants
; ------------------------------------------------------------------------------
HEAP_ZERO_MEMORY        EQU 00000008h
GENERIC_WRITE           EQU 40000000h
FILE_SHARE_READ         EQU 00000001h
CREATE_ALWAYS           EQU 2
FILE_ATTRIBUTE_NORMAL   EQU 00000080h
INVALID_HANDLE_VALUE    EQU -1
INFINITE                EQU 0FFFFFFFFh

IMAGE_FILE_MACHINE_AMD64        EQU 8664h
IMAGE_FILE_EXECUTABLE_IMAGE     EQU 0002h
IMAGE_FILE_LARGE_ADDRESS_AWARE  EQU 0020h
IMAGE_NT_OPTIONAL_HDR64_MAGIC   EQU 020Bh
IMAGE_SUBSYSTEM_WINDOWS_CUI     EQU 3

IMAGE_SCN_CNT_CODE              EQU 00000020h
IMAGE_SCN_MEM_EXECUTE           EQU 20000000h
IMAGE_SCN_MEM_READ              EQU 40000000h

; Minimal COFF layout: 20B FileHdr + 40B SecHdr + 6B Code + 18B Sym + 4B StrTbl = 88B
COFF_TOTAL_SIZE         EQU 88

; Minimal PE32+ layout: 512B Headers (FileAlignment) + 512B .text = 1024B
PE_TOTAL_SIZE           EQU 1024

; ------------------------------------------------------------------------------
; Win32 Process Structures (ABI-locked)
; ------------------------------------------------------------------------------
STARTUPINFOW STRUCT 8
    cb                  DWORD   ?
    _pad0               DWORD   ?
    lpReserved          QWORD   ?
    lpDesktop           QWORD   ?
    lpTitle             QWORD   ?
    dwX                 DWORD   ?
    dwY                 DWORD   ?
    dwXSize             DWORD   ?
    dwYSize             DWORD   ?
    dwXCountChars       DWORD   ?
    dwYCountChars       DWORD   ?
    dwFillAttribute     DWORD   ?
    dwFlags             DWORD   ?
    wShowWindow         WORD    ?
    cbReserved2         WORD    ?
    _pad1               DWORD   ?
    lpReserved2         QWORD   ?
    hStdInput           QWORD   ?
    hStdOutput          QWORD   ?
    hStdError           QWORD   ?
STARTUPINFOW ENDS
.ERRNZ (SIZEOF STARTUPINFOW - 104)

PROCESS_INFORMATION STRUCT 8
    hProcess            QWORD   ?
    hThread             QWORD   ?
    dwProcessId         DWORD   ?
    dwThreadId          DWORD   ?
PROCESS_INFORMATION ENDS
.ERRNZ (SIZEOF PROCESS_INFORMATION - 24)

.CONST
ALIGN 16
wszOutCoffPath  DW 'F',':','\','r','a','w','r','x','d','\','b','u','i','l','d','\','p','0','8','_','s','m','o','k','e','.','o','b','j',0
ALIGN 16
wszOutPePath    DW 'F',':','\','r','a','w','r','x','d','\','b','u','i','l','d','\','p','0','9','_','s','m','o','k','e','.','e','x','e',0

.CODE

; ==============================================================================
; RawrCoff_BuildMinimalObject (P02 Fixed: R12 preserved before rep stosb)
; Builds a valid 88-byte x64 COFF object containing `.text` (`mov eax, 42; ret`)
; and public symbol `RawrMain`.
; RCX = uint8_t* pOutBuf
; RDX = uint64_t cbOutCap
; Returns: RAX = bytes written (88) on success, 0 on invalid buffer/capacity
; ==============================================================================
ALIGN 16
RawrCoff_BuildMinimalObject PROC FRAME
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    sub     rsp, 28h
    .allocstack 28h
    .endprolog

    test    rcx, rcx
    jz      @@fail
    cmp     rdx, COFF_TOTAL_SIZE
    jb      @@fail

    ; P02 FIX: Capture base pointer in nonvolatile R12 BEFORE rep stosb zeroes RCX/RDI
    mov     r12, rcx

    ; Zero-fill 88 bytes
    mov     rdi, r12
    xor     eax, eax
    mov     ecx, COFF_TOTAL_SIZE
    rep     stosb

    ; Restore RDI = base buffer pointer
    mov     rdi, r12

    ; --- IMAGE_FILE_HEADER (offset 0x00, 20 bytes) ---
    mov     word ptr [rdi + 00h], IMAGE_FILE_MACHINE_AMD64
    mov     word ptr [rdi + 02h], 1                     ; NumberOfSections = 1
    mov     dword ptr [rdi + 04h], 69378000h            ; TimeDateStamp
    mov     dword ptr [rdi + 08h], 42h                  ; PointerToSymbolTable (66)
    mov     dword ptr [rdi + 0Ch], 1                    ; NumberOfSymbols = 1
    mov     word ptr [rdi + 10h], 0                     ; SizeOfOptionalHeader = 0
    mov     word ptr [rdi + 12h], 0                     ; Characteristics = 0

    ; --- IMAGE_SECTION_HEADER ".text" (offset 0x14, 40 bytes) ---
    mov     dword ptr [rdi + 14h], 7865742Eh            ; ".tex"
    mov     byte ptr  [rdi + 18h], 't'                  ; "t\0\0\0"
    mov     dword ptr [rdi + 24h], 6                    ; SizeOfRawData = 6
    mov     dword ptr [rdi + 28h], 3Ch                  ; PointerToRawData = 60
    mov     dword ptr [rdi + 38h], IMAGE_SCN_CNT_CODE OR IMAGE_SCN_MEM_EXECUTE OR IMAGE_SCN_MEM_READ

    ; --- .text Machine Code (offset 0x3C, 6 bytes): mov eax, 42; ret ---
    mov     byte ptr  [rdi + 3Ch], 0B8h                 ; mov eax, imm32
    mov     dword ptr [rdi + 3Dh], 2Ah                  ; 42
    mov     byte ptr  [rdi + 41h], 0C3h                 ; ret

    ; --- IMAGE_SYMBOL "RawrMain" (offset 0x42, 18 bytes) ---
    mov     dword ptr [rdi + 42h], 72776152h            ; "Rawr"
    mov     dword ptr [rdi + 46h], 6E69614Dh            ; "Main"
    mov     dword ptr [rdi + 4Ah], 0                    ; Value = 0
    mov     word ptr  [rdi + 4Eh], 1                    ; SectionNumber = 1 (.text)
    mov     word ptr  [rdi + 50h], 20h                  ; Type = DT_FUNCTION (0x20)
    mov     byte ptr  [rdi + 52h], 2                    ; StorageClass = IMAGE_SYM_CLASS_EXTERNAL
    mov     byte ptr  [rdi + 53h], 0                    ; NumberOfAuxSymbols = 0

    ; --- COFF String Table Size (offset 0x54, 4 bytes) ---
    mov     dword ptr [rdi + 54h], 4

    mov     rax, COFF_TOTAL_SIZE
    jmp     @@exit

@@fail:
    xor     eax, eax

@@exit:
    add     rsp, 28h
    pop     r12
    pop     rdi
    ret
RawrCoff_BuildMinimalObject ENDP

; ==============================================================================
; B288_AssembleAndBuildPe64 (P01 Fixed: Balanced 32B frame + RAX preserved)
; Builds a valid 1024-byte x64 Windows PE32+ executable that returns 42 (0x2A).
; RCX = uint8_t* pOutPeBuf
; RDX = uint64_t cbOutPeCap
; Returns: RAX = PE byte count (1024) on success, 0 on failure
; ==============================================================================
ALIGN 16
B288_AssembleAndBuildPe64 PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    sub     rsp, 20h                          ; P01 FIX: 3 pushes → RSP ≡ 0 mod 16; 32B shadow
    .allocstack 20h
    .endprolog

    test    rcx, rcx
    jz      @@fail_zero
    cmp     rdx, PE_TOTAL_SIZE
    jb      @@fail_zero

    mov     rbx, rcx                          ; RBX = pOutPeBuf

    ; Allocate 512-byte scratch staging buffer via ProcessHeap
    call    GetProcessHeap
    test    rax, rax
    jz      @@fail_zero
    mov     rsi, rax                          ; RSI = hHeap

    mov     rcx, rsi
    mov     edx, HEAP_ZERO_MEMORY
    mov     r8d, 200h
    call    HeapAlloc
    test    rax, rax
    jz      @@fail_zero
    mov     r10, rax                          ; R10 = pScratch

    ; Zero-fill 1024-byte output PE buffer
    mov     rdi, rbx
    xor     eax, eax
    mov     ecx, PE_TOTAL_SIZE
    rep     stosb

    ; --- DOS Header (offset 0x00) ---
    mov     word ptr  [rbx + 00h], 5A4Dh                ; 'MZ'
    mov     dword ptr [rbx + 3Ch], 80h                  ; e_lfanew = 0x80

    ; --- PE Signature + COFF File Header (offset 0x80) ---
    mov     dword ptr [rbx + 80h], 00004550h            ; "PE\0\0"
    mov     word ptr  [rbx + 84h], IMAGE_FILE_MACHINE_AMD64
    mov     word ptr  [rbx + 86h], 1                    ; NumberOfSections = 1
    mov     dword ptr [rbx + 88h], 69378000h            ; TimeDateStamp
    mov     word ptr  [rbx + 94h], 0F0h                 ; SizeOfOptionalHeader = 240
    mov     word ptr  [rbx + 96h], IMAGE_FILE_EXECUTABLE_IMAGE OR IMAGE_FILE_LARGE_ADDRESS_AWARE

    ; --- Optional Header PE32+ (offset 0x98, 240 bytes) ---
    mov     word ptr  [rbx + 98h], IMAGE_NT_OPTIONAL_HDR64_MAGIC
    mov     byte ptr  [rbx + 9Ah], 14                   ; MajorLinkerVersion
    mov     dword ptr [rbx + 9Ch], 200h                 ; SizeOfCode = 512
    mov     dword ptr [rbx + 0A8h], 1000h               ; AddressOfEntryPoint = 0x1000
    mov     dword ptr [rbx + 0ACh], 1000h               ; BaseOfCode = 0x1000
    mov     rax, 0000000140000000h
    mov     qword ptr [rbx + 0B0h], rax                 ; ImageBase = 0x140000000
    mov     dword ptr [rbx + 0B8h], 1000h               ; SectionAlignment = 0x1000
    mov     dword ptr [rbx + 0BCh], 200h                ; FileAlignment = 0x200
    mov     word ptr  [rbx + 0C0h], 6                   ; MajorOperatingSystemVersion = 6
    mov     word ptr  [rbx + 0C8h], 6                   ; MajorSubsystemVersion = 6
    mov     dword ptr [rbx + 0D0h], 2000h               ; SizeOfImage = 0x2000
    mov     dword ptr [rbx + 0D4h], 200h                ; SizeOfHeaders = 0x200
    mov     word ptr  [rbx + 0DCh], IMAGE_SUBSYSTEM_WINDOWS_CUI
    mov     qword ptr [rbx + 0E0h], 100000h             ; SizeOfStackReserve = 1MB
    mov     qword ptr [rbx + 0E8h], 1000h               ; SizeOfStackCommit = 4KB
    mov     qword ptr [rbx + 0F0h], 100000h             ; SizeOfHeapReserve = 1MB
    mov     qword ptr [rbx + 0F8h], 1000h               ; SizeOfHeapCommit = 4KB
    mov     dword ptr [rbx + 104h], 16                  ; NumberOfRvaAndSizes = 16

    ; --- Section Table ".text" (offset 0x188, 40 bytes) ---
    mov     dword ptr [rbx + 188h], 7865742Eh           ; ".tex"
    mov     byte ptr  [rbx + 18Ch], 't'                 ; "t\0\0\0"
    mov     dword ptr [rbx + 190h], 6                   ; VirtualSize = 6
    mov     dword ptr [rbx + 194h], 1000h               ; VirtualAddress = 0x1000
    mov     dword ptr [rbx + 198h], 200h                ; SizeOfRawData = 512
    mov     dword ptr [rbx + 19Ch], 200h                ; PointerToRawData = 0x200
    mov     dword ptr [rbx + 1ACh], IMAGE_SCN_CNT_CODE OR IMAGE_SCN_MEM_EXECUTE OR IMAGE_SCN_MEM_READ

    ; --- .text Payload at file offset 0x200: mov eax, 42; ret ---
    mov     byte ptr  [rbx + 200h], 0B8h                ; mov eax, imm32
    mov     dword ptr [rbx + 201h], 2Ah                 ; 42
    mov     byte ptr  [rbx + 205h], 0C3h                ; ret

    ; P01 FIX: Store final PE byte count in RDI before HeapFree clobbers RAX
    mov     rdi, PE_TOTAL_SIZE

    ; Free scratch buffer
    mov     rcx, rsi
    xor     edx, edx
    mov     r8, r10
    call    HeapFree

    ; P01 FIX: Restore preserved PE byte count into RAX
    mov     rax, rdi
    jmp     @@B288_ret

@@fail_zero:
    xor     eax, eax

@@B288_ret:
    add     rsp, 20h                          ; P01 FIX: Exact match with prologue sub rsp, 20h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
B288_AssembleAndBuildPe64 ENDP

; ==============================================================================
; RawrCert_WriteArtifactW
; Writes memory buffer to a Win32 file path.
; RCX = const wchar_t* wszPath
; RDX = const uint8_t* pData
; R8D = uint32_t cbData
; Returns: EAX = 1 on full write, 0 on error
; ==============================================================================
ALIGN 16
RawrCert_WriteArtifactW PROC FRAME
push    rbx
.pushreg rbx
push    rsi
.pushreg rsi
push    rdi
.pushreg rdi
sub     rsp, 48h
.allocstack 48h
.endprolog
mov     rsi, rdx                          ; RSI = pData
mov     edi, r8d                          ; EDI = cbData
; CreateFileW(wszPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL)
mov     edx, GENERIC_WRITE
xor     r8d, r8d
xor     r9d, r9d
mov     dword ptr [rsp + 20h], CREATE_ALWAYS
mov     dword ptr [rsp + 28h], FILE_ATTRIBUTE_NORMAL
mov     qword ptr [rsp + 30h], 0
call    CreateFileW
cmp     rax, INVALID_HANDLE_VALUE
je      @@fail
test    rax, rax
jz      @@fail
mov     rbx, rax                          ; RBX = hFile
; WriteFile(hFile, pData, cbData, &dwWritten, NULL)
mov     dword ptr [rsp + 38h], 0
mov     rcx, rbx
mov     rdx, rsi
mov     r8d, edi
lea     r9, [rsp + 38h]
mov     qword ptr [rsp + 20h], 0
call    WriteFile
mov     esi, eax                          ; ESI = WriteFile BOOL
mov     rcx, rbx
call    CloseHandle
test    esi, esi
jz      @@fail
cmp     dword ptr [rsp + 38h], edi
jne     @@fail
mov     eax, 1
jmp     @@exit
@@fail:
xor     eax, eax
@@exit:
add     rsp, 48h
pop     rdi
pop     rsi
pop     rbx
ret
RawrCert_WriteArtifactW ENDP

; ==============================================================================
; RawrCert_VerifyPeExecutionW
; Launches the generated PE32+ executable and verifies exit code == 42 (0x2A).
; RCX = const wchar_t* wszExePath
; Returns: EAX = 1 if process exited with 42, 0 otherwise
; ==============================================================================
ALIGN 16
RawrCert_VerifyPeExecutionW PROC FRAME
push    rbx
.pushreg rbx
push    rdi
.pushreg rdi
sub     rsp, 0D8h                         ; 32B shadow + 6 stack args + STARTUPINFOW(104) + PI(24)
.allocstack 0D8h
.endprolog
mov     rbx, rcx                          ; RBX = wszExePath
; Zero STARTUPINFOW ([rsp + 50h], 104B) and PROCESS_INFORMATION ([rsp + 0B8h], 24B)
lea     rdi, [rsp + 50h]
xor     eax, eax
mov     ecx, 128
rep     stosb
mov     dword ptr [rsp + 50h], SIZEOF STARTUPINFOW
; CreateProcessW(wszExePath, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, π)
mov     rcx, rbx
xor     edx, edx
xor     r8d, r8d
xor     r9d, r9d
mov     dword ptr [rsp + 20h], 0
mov     dword ptr [rsp + 28h], 0
mov     qword ptr [rsp + 30h], 0
mov     qword ptr [rsp + 38h], 0
lea     rax, [rsp + 50h]
mov     [rsp + 40h], rax
lea     rax, [rsp + 0B8h]
mov     [rsp + 48h], rax
call    CreateProcessW
test    eax, eax
jz      @@fail
; WaitForSingleObject(pi.hProcess, INFINITE)
mov     rcx, [rsp + 0B8h]
mov     edx, INFINITE
call    WaitForSingleObject
; GetExitCodeProcess(pi.hProcess, &dwExitCode)
mov     dword ptr [rsp + 38h], 0
mov     rcx, [rsp + 0B8h]
lea     rdx, [rsp + 38h]
call    GetExitCodeProcess
mov     ebx, eax
; Close handles
mov     rcx, [rsp + 0C0h]                 ; pi.hThread
call    CloseHandle
mov     rcx, [rsp + 0B8h]                 ; pi.hProcess
call    CloseHandle
test    ebx, ebx
jz      @@fail
cmp     dword ptr [rsp + 38h], 2Ah        ; Expect return 42
jne     @@fail
mov     eax, 1
jmp     @@exit
@@fail:
xor     eax, eax
@@exit:
add     rsp, 0D8h
pop     rdi
pop     rbx
ret
RawrCert_VerifyPeExecutionW ENDP

; ==============================================================================
; RawrCert_RunNativeToolchainSmoke (Gates P08 & P09)
; Builds COFF + PE32+ in heap memory, validates headers, writes artifacts to
; F:\rawrxd\build, and executes the PE to confirm exit code 42.
; Returns: EAX = 0 on PASS, non-zero gate failure code on error
; ==============================================================================
ALIGN 16
RawrCert_RunNativeToolchainSmoke PROC FRAME
push    rbx
.pushreg rbx
push    rsi
.pushreg rsi
push    rdi
.pushreg rdi
sub     rsp, 40h                          ; 64B stack: covers [rsp+0..3F] for shadow + stack args
.allocstack 40h
.endprolog
call    GetProcessHeap
test    rax, rax
jz      @@err_heap
mov     rbx, rax
mov     rcx, rbx
mov     edx, HEAP_ZERO_MEMORY
mov     r8d, 2048
call    HeapAlloc
test    rax, rax
jz      @@err_heap
mov     rsi, rax                          ; RSI = pWorkspace
; --- Boundary B: RawrCoff_BuildMinimalObject ---
mov     rcx, rsi
mov     edx, 512                          ; cbOutCap = 512
call    RawrCoff_BuildMinimalObject
cmp     rax, COFF_TOTAL_SIZE              ; expect 88
jne     @@err_p08
cmp     word ptr [rsi], IMAGE_FILE_MACHINE_AMD64 ; verify COFF magic
jne     @@err_p08
; --- Boundary D: B288_AssembleAndBuildPe64 ---
lea     rdi, [rsi + 512]                          ; PE buffer after COFF
mov     rcx, rdi
mov     edx, 1536                                 ; cbOutPeCap
call    B288_AssembleAndBuildPe64
cmp     rax, PE_TOTAL_SIZE                        ; expect 1024
jne     @@err_p09
cmp     word ptr [rdi], 5A4Dh                     ; verify 'MZ'
jne     @@err_p09
cmp     dword ptr [rdi + 80h], 00004550h          ; verify "PE\0\0"
jne     @@err_p09
; --- Boundary E1: CreateFileW (COFF) ---
lea     rcx, wszOutCoffPath
mov     edx, GENERIC_WRITE
mov     r8d, FILE_SHARE_READ
xor     r9d, r9d
mov     dword ptr [rsp + 20h], CREATE_ALWAYS
mov     dword ptr [rsp + 28h], FILE_ATTRIBUTE_NORMAL
mov     qword ptr [rsp + 30h], 0
call    CreateFileW
cmp     rax, INVALID_HANDLE_VALUE
je      @@err_p08_createfile
test    rax, rax
jz      @@err_p08_createfile
mov     rbx, rax                          ; RBX = hFile

; --- Boundary E2: WriteFile (COFF) minimal params ---
mov     rcx, rbx                    ; hFile
mov     rdx, rsi                    ; lpBuffer = pWorkspace
mov     r8d, COFF_TOTAL_SIZE        ; nNumberOfBytesToWrite = 88
xor     r9d, r9d                    ; lpNumberOfBytesWritten = NULL
xor     rax, rax
mov     qword ptr [rsp + 20h], rax  ; lpOverlapped = NULL
call    WriteFile
test    eax, eax
jz      @@err_p08_writefile

; --- Boundary E3: CloseHandle (COFF) ---
mov     rcx, rbx
call    CloseHandle

; --- Boundary F: CreateFileW + WriteFile PE ---
lea     rcx, wszOutPePath
mov     edx, GENERIC_WRITE
mov     r8d, FILE_SHARE_READ
xor     r9d, r9d
mov     dword ptr [rsp + 20h], CREATE_ALWAYS
mov     dword ptr [rsp + 28h], FILE_ATTRIBUTE_NORMAL
mov     qword ptr [rsp + 30h], 0
call    CreateFileW
cmp     rax, INVALID_HANDLE_VALUE
je      @@err_p09_createfile
test    rax, rax
jz      @@err_p09_createfile
mov     rbx, rax                          ; RBX = hFile (PE)

mov     rcx, rbx                    ; hFile
mov     rdx, rdi                    ; lpBuffer = PE buffer (rdi = rsi+512)
mov     r8d, PE_TOTAL_SIZE          ; nNumberOfBytesToWrite = 1024
xor     r9d, r9d                    ; lpNumberOfBytesWritten = NULL
xor     rax, rax
mov     qword ptr [rsp + 20h], rax  ; lpOverlapped = NULL
call    WriteFile
test    eax, eax
jz      @@err_p09_writefile
mov     rcx, rbx
call    CloseHandle

; --- Boundary G+I: CreateProcessW + WaitForSingleObject + GetExitCodeProcess
; Delegated to RawrCert_VerifyPeExecutionW which allocates sub rsp,0D8h
; correctly for STARTUPINFOW + PROCESS_INFORMATION.
lea     rcx, wszOutPePath           ; lpApplicationName = PE path
call    RawrCert_VerifyPeExecutionW
test    eax, eax
jz      @@err_p09_exec

xor     eax, eax                    ; PASS = 0 (PE executed, exit code 42)
jmp     @@ret
@@err_heap:
mov     eax, 1
jmp     @@ret
@@err_p08:
mov     eax, 801
jmp     @@ret
@@err_p08_createfile:
mov     eax, 803
jmp     @@ret
@@err_p08_writefile:
mov     eax, 804
jmp     @@ret
@@err_p09:
mov     eax, 901
jmp     @@ret
@@err_p09_createfile:
mov     eax, 903
jmp     @@ret
@@err_p09_writefile:
mov     eax, 904
jmp     @@ret
@@err_p09_exec:
mov     eax, 905
@@ret:
add     rsp, 40h                          ; match prologue sub rsp, 40h
pop     rdi
pop     rsi
pop     rbx
ret
RawrCert_RunNativeToolchainSmoke ENDP

; ==============================================================================
; RawrCert_Main (Standalone /ENTRY:RawrCert_Main entry point)
; ==============================================================================
ALIGN 16
RawrCert_Main PROC FRAME
sub     rsp, 28h
.allocstack 28h
.endprolog
call    RawrCert_RunNativeToolchainSmoke
mov     ecx, eax
call    ExitProcess
RawrCert_Main ENDP
END
