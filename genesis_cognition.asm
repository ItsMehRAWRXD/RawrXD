; ============================================================================
; GENESIS NATIVE COGNITION
; Conversational reasoning + bounded autonomous source repair
;
; Architecture : Windows x64 MASM
; Runtime      : Kernel32 only
; CRT          : None
; Transformers : None
; Neural model : None
;
; Implements:
;   - Interactive conversation
;   - Context-aware diagnostic responses
;   - Source ingestion and instruction normalization
;   - Native source inspection
;   - Deterministic defect recognition
;   - Evidence-based reasoning
;   - Automatic candidate source repair
;   - Original source preservation
;   - Byte-exact candidate verification
;   - Real build and test process execution
;   - Persistent successful-execution receipts
;   - Cross-process evidence recall
;   - Explicit evidence forgetting
;
; Automatic repair domain:
;   ramf_save / GetFullPathNameA / volatile R8 pointer preservation
;
; This engine refuses unsupported automatic repairs.
; ============================================================================

OPTION CASEMAP:NONE

EXTERN GetStdHandle:PROC
EXTERN GetLastError:PROC
EXTERN GetFullPathNameA:PROC
EXTERN CreateFileA:PROC
EXTERN ReadFile:PROC
EXTERN WriteFile:PROC
EXTERN FlushFileBuffers:PROC
EXTERN GetFileSizeEx:PROC
EXTERN SetFilePointerEx:PROC
EXTERN CloseHandle:PROC
EXTERN DeleteFileA:PROC
EXTERN CreateProcessA:PROC
EXTERN WaitForSingleObject:PROC
EXTERN GetExitCodeProcess:PROC
EXTERN TerminateProcess:PROC
EXTERN ExitProcess:PROC

INCLUDELIB kernel32.lib

PUBLIC main
PUBLIC CopyZ
PUBLIC PrintU32
PUBLIC hOutput

; ============================================================================
; CONSTANTS
; ============================================================================

STD_INPUT_HANDLE        EQU -10
STD_OUTPUT_HANDLE       EQU -11

GENERIC_READ            EQU 80000000h
GENERIC_WRITE           EQU 40000000h

FILE_SHARE_READ         EQU 1
CREATE_NEW              EQU 1
OPEN_EXISTING           EQU 3
OPEN_ALWAYS             EQU 4
FILE_ATTRIBUTE_NORMAL   EQU 80h
FILE_END                EQU 2

INVALID_HANDLE_VALUE    EQU -1

WAIT_OBJECT_0           EQU 0
WAIT_TIMEOUT            EQU 258

SOURCE_CAPACITY         EQU 1048576
INPUT_CAPACITY          EQU 1024
PATH_CAPACITY           EQU 260
ARGS_CAPACITY           EQU 768
COMMAND_CAPACITY        EQU 2048

STATE_EMPTY             EQU 0
STATE_CLEAN             EQU 1
STATE_REPAIRABLE        EQU 2
STATE_UNSUPPORTED       EQU 3
STATE_CANDIDATE         EQU 4
STATE_EXECUTED          EQU 5

BUILD_TIMEOUT_MS        EQU 300000

; ============================================================================
; MACROS
; ============================================================================

NATIVE_FRAME MACRO
    sub rsp,58h
    .allocstack 58h
    .endprolog
ENDM

NATIVE_RETURN MACRO
    add rsp,58h
    ret
ENDM

SAY MACRO message
    lea rcx,message
    call PrintZ
ENDM

MATCH_NORMAL MACRO pattern,target
    lea rcx,normalized
    lea rdx,pattern
    call EqualZ
    test eax,eax
    jnz target
ENDM

MATCH_INPUT MACRO pattern,target
    lea rcx,inputLower
    lea rdx,pattern
    call EqualZ
    test eax,eax
    jnz target
ENDM

PREFIX_INPUT MACRO pattern,target
    lea rcx,inputLower
    lea rdx,pattern
    call StartsZ
    test eax,eax
    jnz target
ENDM

APPEND_TEXT MACRO item
    mov rcx,rax
    lea rdx,item
    call CopyZ
ENDM

; ============================================================================
; READ-ONLY DATA
; ============================================================================

.const

banner db 13,10
       db "GENESIS NATIVE COGNITION",13,10
       db "Conversational reasoning and autonomous repair",13,10
       db "Type help for available operations.",13,10,0

prompt db 13,10,"Genesis> ",0
newline db 13,10,0

helpText db 13,10
    db "source <absolute source path>",13,10
    db "inspect",13,10
    db "why",13,10
    db "what about r8",13,10
    db "what about stack",13,10
    db "fix it",13,10
    db "build <absolute exe>|<arguments>",13,10
    db "test <absolute exe>|<arguments>",13,10
    db "run",13,10
    db "status",13,10
    db "recall",13,10
    db "forget",13,10
    db "quit",13,10,13,10
    db "The build executable receives the candidate path",13,10
    db "as its final quoted argument.",13,10
    db "The original source is never overwritten.",13,10,0

msgUnknown db "I cannot establish that request from my current knowledge.",13,10
    db "Ask about the inspected source, R8, stack safety,",13,10
    db "repair, execution, or previous evidence.",13,10,0

msgInputLong db "Input exceeds the supported bound.",13,10,0

msgSourceSet db "Source selected: ",0
msgCandidatePath db "Candidate path: ",0
msgBadSource db "Invalid or excessively long source path.",13,10,0
msgNoSource db "Select a source file first.",13,10,0
msgReadFailure db "Source could not be read within the configured bound.",13,10,0

msgInspection db "Inspecting native source instructions.",13,10,0
msgProcMissing db "No recognized ramf_save procedure was found.",13,10,0
msgProcMultiple db "Multiple matching procedures were found.",13,10,0
msgClean db "The supported volatile-pointer defect was not found.",13,10
         db "This does not establish general source correctness.",13,10,0

msgDefect db "Observed defect at source line ",0
msgRepairable db "GetFullPathNameA is followed by recovery of R13 from volatile R8.",13,10
    db "The recognized argument setup permits a bounded repair.",13,10,0

msgUnsupported db "A volatile-pointer pattern exists, but its surrounding",13,10
    db "instruction or stack layout is not supported for automatic repair.",13,10,0

msgWhyEmpty db "There is no current source inspection to explain.",13,10,0

msgWhyClean db "The exact instruction sequence I recognize was absent.",13,10
    db "Other defects may still exist.",13,10,0

msgWhyDefect db "The Windows x64 ABI defines R8 as volatile.",13,10
    db "GetFullPathNameA may modify R8.",13,10
    db "Recovering R13 from R8 after that call may preserve garbage.",13,10
    db "Preserving the pointer before the call removes that dependency.",13,10,0

msgWhyCandidate db "The candidate moves pointer preservation before the API call.",13,10
    db "Its bytes were independently reopened and compared.",13,10
    db "The original source remains unchanged by this engine.",13,10,0

msgWhyExecuted db "The configured build and test processes both returned zero.",13,10
    db "The candidate was also reverified after execution.",13,10
    db "This does not independently prove binary-to-source provenance.",13,10,0

msgR8 db "R8 is a volatile argument register under Win64.",13,10
    db "A value needed after a call belongs in preserved storage.",13,10
    db "R13 is nonvolatile when its ABI save/restore contract is honored.",13,10,0

msgStack db "The first 32 bytes of outgoing call space are shadow space.",13,10
    db "Persistent local buffers must not overlap outgoing arguments.",13,10
    db "The repair rule accepts an explicit 40h buffer offset.",13,10
    db "Full frame geometry still requires separate verification.",13,10,0

msgPatchRefused db "No uniquely supported repair is available.",13,10,0

msgPatchInternal db "Candidate construction or internal pattern verification failed.",13,10,0

msgPatchWrite db "Candidate publication failed. An existing candidate is never replaced.",13,10,0

msgPatchVerify db "Candidate read-back verification failed.",13,10,0

msgPatched db "Candidate created and byte-exact verification passed.",13,10
    db "Candidate: ",0

msgConfigured db "Process configuration accepted.",13,10,0

msgConfigError db "Use an absolute executable path followed by | and arguments.",13,10
    db "Do not quote the executable path itself.",13,10,0

msgNeedProcesses db "Configure both the build and test executables before running.",13,10,0

msgSourceChanged db "The original source has changed since inspection.",13,10
    db "Execution refused.",13,10,0

msgCandidateChanged db "The candidate changed or became unreadable.",13,10
    db "Execution refused.",13,10,0

msgBuilding db "Executing configured build process.",13,10,0
msgTesting db "Executing configured test process.",13,10,0

msgBuildExit db "Build exit code: ",0
msgTestExit db "Test exit code: ",0
msgProcessError db "Process launch/wait error: ",0

msgBuildFailed db "Build did not pass. Test execution is held.",13,10,0
msgTestFailed db "Test did not pass. Certification is held.",13,10,0

msgExecutionPassed db "Configured build and test execution passed.",13,10
    db "Candidate source verification passed.",13,10,0

msgPersisted db "Execution evidence appended to persistent memory.",13,10,0

msgPersistFailed db "Execution passed, but evidence could not be persisted.",13,10,0

msgRecallEmpty db "No readable evidence is available within the memory bound.",13,10,0

msgForgotten db "Persistent execution evidence removed.",13,10,0

msgForgetFailed db "Evidence removal failed or the evidence file does not exist.",13,10,0

msgState db "Current state: ",0
msgEvidenceState db "Evidence persisted this execution: ",0
msgYes db "YES",13,10,0
msgNo db "NO",13,10,0

stateEmptyText db "No completed inspection.",13,10,0
stateCleanText db "Supported defect absent.",13,10,0
stateRepairText db "Supported repair identified.",13,10,0
stateUnsupportedText db "Automatic repair unsupported.",13,10,0
stateCandidateText db "Verified candidate available.",13,10,0
stateExecutedText db "Configured build/test execution passed.",13,10,0

msgBye db "Genesis session ended.",13,10,0

; Conversation vocabulary

cmdHelp db "help",0
cmdSource db "source ",0
cmdInspect db "inspect",0
cmdInspectIt db "inspect it",0
cmdWhy db "why",0
cmdWhyPrefix db "why ",0
cmdR8 db "what about r8",0
cmdStack db "what about stack",0
cmdFix db "fix",0
cmdFixIt db "fix it",0
cmdRepair db "repair",0
cmdBuild db "build ",0
cmdTest db "test ",0
cmdRun db "run",0
cmdDoIt db "do it",0
cmdStatus db "status",0
cmdRecall db "recall",0
cmdForget db "forget",0
cmdQuit db "quit",0
cmdExit db "exit",0

; Normalized MASM patterns

patProc db "ramf_saveproc",0
patProcFrame db "ramf_saveprocframe",0
patEndProc db "ramf_saveendp",0

patLeaSafe1 db "lear8,[rsp+40h]",0
patLeaSafe2 db "lear8,[rsp+040h]",0
patLeaUnsafe1 db "lear8,[rsp]",0
patLeaUnsafe2 db "lear8,[rsp+0]",0
patLeaUnsafe3 db "lear8,[rsp+00h]",0

patArgLength db "movedx,260",0
patArgNull db "xorr9d,r9d",0
patArgSource db "movrcx,rbx",0
patCall db "callgetfullpathnamea",0
patRecover db "movr13,r8",0

candidateSuffix db ".genesis.asm",0
evidencePath db "genesis.evidence.log",0

quoteText db 34,0
spaceText db " ",0
spaceQuoteText db " ",34,0

recordStart db 13,10,"GENESIS EXECUTION EVIDENCE",13,10,0
recordSource db "SOURCE=",0
recordCandidate db 13,10,"CANDIDATE=",0
recordBuild db 13,10,"BUILD_EXECUTABLE=",0
recordTest db 13,10,"TEST_EXECUTABLE=",0

recordEnd db 13,10
    db "CANDIDATE_READBACK=PASS",13,10
    db "BUILD_PROCESS_EXIT=0",13,10
    db "TEST_PROCESS_EXIT=0",13,10
    db "FINAL_SOURCE_CHECK=PASS",13,10
    db "FINAL_CANDIDATE_CHECK=PASS",13,10
    db "BINARY_PROVENANCE=NOT_INDEPENDENTLY_ESTABLISHED",13,10
    db "END_EVIDENCE",13,10,0

; ============================================================================
; GLOBAL STATE
; Single-threaded execution intentionally avoids shared-state races.
; ============================================================================

.data

ALIGN 8

hInput          dq 0
hOutput         dq 0

ioCount         dd 0
writeCount      dd 0

inputByte       db 0

ALIGN 8

diskSize        dq 0

sourceLength    dd 0
candidateLength dd 0

engineState     dd STATE_EMPTY
evidenceSaved   dd 0

sourcePath      db PATH_CAPACITY dup(0)
candidatePath   db PATH_CAPACITY dup(0)
pathScratch     db PATH_CAPACITY dup(0)

buildExe        db PATH_CAPACITY dup(0)
testExe         db PATH_CAPACITY dup(0)

buildArgs       db ARGS_CAPACITY dup(0)
testArgs        db ARGS_CAPACITY dup(0)

inputBuffer     db INPUT_CAPACITY dup(0)
inputLower      db INPUT_CAPACITY dup(0)
normalized      db 256 dup(0)

numberBuffer    db 16 dup(0)

commandBuffer   db COMMAND_CAPACITY dup(0)
evidenceBuffer  db 4096 dup(0)

ALIGN 8

scanPosition    dq 0
scanEnd         dq 0
lineStart       dq 0

callPosition    dq 0
movePosition    dq 0
moveEndPosition dq 0

lineNumber      dd 0
callLine        dd 0
defectLine      dd 0

procedureCount  dd 0
insideProcedure dd 0

scanStage       dd 0
safeAddress     dd 0
argumentMask    dd 0
repairEligible  dd 0

defectCount     dd 0
repairCount     dd 0

ALIGN 8

configInput     dq 0
configExe       dq 0
configArgs      dq 0
configSeparator dq 0

configExeLength dd 0
configArgLength dd 0

ALIGN 8

processExe      dq 0

processExit     dd 0
processError    dd 0

; STARTUPINFOA is 104 bytes on Windows x64.

ALIGN 8

startupInfo LABEL BYTE
    dd 104
    db 100 dup(0)

; PROCESS_INFORMATION:
; HANDLE hProcess
; HANDLE hThread
; DWORD  dwProcessId
; DWORD  dwThreadId

ALIGN 8

processInfo LABEL BYTE
processHandle dq 0
threadHandle  dq 0
processId     dd 0
threadId      dd 0

.data?

ALIGN 16

sourceBuffer    db SOURCE_CAPACITY dup(?)
candidateBuffer db SOURCE_CAPACITY dup(?)
verifyBuffer    db SOURCE_CAPACITY dup(?)

; ============================================================================
; CODE
; ============================================================================

.code

; ----------------------------------------------------------------------------
; LenZ
; RCX = null-terminated string
; RAX = byte length
; ----------------------------------------------------------------------------

LenZ PROC

    xor eax,eax

lz_loop:
    cmp byte ptr [rcx+rax],0
    je lz_done

    inc rax
    jmp lz_loop

lz_done:
    ret

LenZ ENDP

; ----------------------------------------------------------------------------
; CopyZ
; RCX = destination
; RDX = source
; RAX = destination cursor at terminating zero
; ----------------------------------------------------------------------------

CopyZ PROC

    mov rax,rcx

cz_loop:
    mov r8b,[rdx]
    mov [rax],r8b

    test r8b,r8b
    jz cz_done

    inc rdx
    inc rax
    jmp cz_loop

cz_done:
    ret

CopyZ ENDP

; ----------------------------------------------------------------------------
; CopyN
; RCX = destination
; RDX = source
; R8  = byte count
; RAX = advanced destination
; ----------------------------------------------------------------------------

CopyN PROC

    mov rax,rcx

    test r8,r8
    jz cn_done

cn_loop:
    mov r9b,[rdx]
    mov [rax],r9b

    inc rdx
    inc rax

    dec r8
    jnz cn_loop

cn_done:
    ret

CopyN ENDP

; ----------------------------------------------------------------------------
; EqualZ
; EAX = 1 when strings are equal
; ----------------------------------------------------------------------------

EqualZ PROC

ez_loop:
    mov al,[rcx]
    cmp al,[rdx]
    jne ez_false

    test al,al
    jz ez_true

    inc rcx
    inc rdx
    jmp ez_loop

ez_true:
    mov eax,1
    ret

ez_false:
    xor eax,eax
    ret

EqualZ ENDP

; ----------------------------------------------------------------------------
; StartsZ
; RCX = input
; RDX = prefix
; ----------------------------------------------------------------------------

StartsZ PROC

sz_loop:
    mov al,[rdx]
    test al,al
    jz sz_true

    cmp al,[rcx]
    jne sz_false

    inc rcx
    inc rdx
    jmp sz_loop

sz_true:
    mov eax,1
    ret

sz_false:
    xor eax,eax
    ret

StartsZ ENDP

; ----------------------------------------------------------------------------
; BytesEqual
; RCX = first image
; RDX = second image
; R8D = exact length
; ----------------------------------------------------------------------------

BytesEqual PROC

    test r8d,r8d
    jz be_equal

be_loop:
    mov al,[rcx]
    cmp al,[rdx]
    jne be_different

    inc rcx
    inc rdx

    dec r8d
    jnz be_loop

be_equal:
    mov eax,1
    ret

be_different:
    xor eax,eax
    ret

BytesEqual ENDP

; ----------------------------------------------------------------------------
; LowerCopy
; ASCII normalization for commands, preserving original input separately.
; ----------------------------------------------------------------------------

LowerCopy PROC

lc_loop:
    mov al,[rdx]

    cmp al,'A'
    jb lc_store

    cmp al,'Z'
    ja lc_store

    add al,32

lc_store:
    mov [rcx],al

    test al,al
    jz lc_done

    inc rcx
    inc rdx
    jmp lc_loop

lc_done:
    ret

LowerCopy ENDP

; ----------------------------------------------------------------------------
; WriteAll
; RCX = handle
; RDX = buffer
; R8D = byte count
; EAX = success
; ----------------------------------------------------------------------------

WriteAll PROC FRAME

    NATIVE_FRAME

    mov [rsp+40h],rcx
    mov [rsp+48h],rdx
    mov [rsp+50h],r8d

wa_loop:
    cmp dword ptr [rsp+50h],0
    je wa_success

    mov rcx,[rsp+40h]
    mov rdx,[rsp+48h]
    mov r8d,[rsp+50h]

    lea r9,writeCount
    mov qword ptr [rsp+20h],0

    call WriteFile

    test eax,eax
    jz wa_failure

    mov eax,writeCount

    test eax,eax
    jz wa_failure

    cmp eax,[rsp+50h]
    ja wa_failure

    add [rsp+48h],rax
    sub [rsp+50h],eax

    jmp wa_loop

wa_success:
    mov eax,1
    NATIVE_RETURN

wa_failure:
    xor eax,eax
    NATIVE_RETURN

WriteAll ENDP

; ----------------------------------------------------------------------------
; PrintZ
; ----------------------------------------------------------------------------

PrintZ PROC FRAME

    NATIVE_FRAME

    mov [rsp+50h],rcx
    call LenZ

    mov r8d,eax
    mov rdx,[rsp+50h]
    mov rcx,hOutput

    call WriteAll

    NATIVE_RETURN

PrintZ ENDP

; ----------------------------------------------------------------------------
; PrintU32
; EAX = unsigned number
; ----------------------------------------------------------------------------

PrintU32 PROC FRAME

    NATIVE_FRAME

    lea r10,numberBuffer+15
    mov byte ptr [r10],0

    mov r9d,10

pu_loop:
    xor edx,edx
    div r9d

    add dl,'0'

    dec r10
    mov [r10],dl

    test eax,eax
    jnz pu_loop

    mov rcx,r10
    call PrintZ

    NATIVE_RETURN

PrintU32 ENDP

; ----------------------------------------------------------------------------
; ReadLine
; Return:
;   0 = end of input/error
;   1 = complete bounded input
;   2 = excessive input, drained
; ----------------------------------------------------------------------------

ReadLine PROC FRAME

    NATIVE_FRAME

    mov dword ptr [rsp+50h],0
    mov dword ptr [rsp+54h],0

rl_loop:
    mov rcx,hInput
    lea rdx,inputByte
    mov r8d,1
    lea r9,ioCount

    mov qword ptr [rsp+20h],0

    call ReadFile

    test eax,eax
    jz rl_end

    cmp ioCount,0
    je rl_end

    mov al,inputByte

    cmp al,10
    je rl_complete

    cmp al,13
    je rl_loop

    mov ecx,[rsp+50h]

    cmp ecx,INPUT_CAPACITY-1
    jae rl_overflow

    lea rdx,inputBuffer
    mov [rdx+rcx],al

    inc ecx
    mov [rsp+50h],ecx

    jmp rl_loop

rl_overflow:
    mov dword ptr [rsp+54h],1
    jmp rl_loop

rl_end:
    cmp dword ptr [rsp+50h],0
    jne rl_complete

    xor eax,eax
    NATIVE_RETURN

rl_complete:
    mov ecx,[rsp+50h]

    lea rdx,inputBuffer
    mov byte ptr [rdx+rcx],0

    cmp dword ptr [rsp+54h],0
    jne rl_too_long

    mov eax,1
    NATIVE_RETURN

rl_too_long:
    mov eax,2
    NATIVE_RETURN

ReadLine ENDP

; ============================================================================
; NATIVE FILE OPERATIONS
; ============================================================================

; ----------------------------------------------------------------------------
; ReadPath
; RCX = path
; RDX = destination
; R8D = capacity
; EAX = exact byte count, or -1 on failure
; ----------------------------------------------------------------------------

ReadPath PROC FRAME

    NATIVE_FRAME

    mov [rsp+40h],rdx
    mov [rsp+48h],r8d

    mov edx,GENERIC_READ
    mov r8d,FILE_SHARE_READ
    xor r9d,r9d

    mov qword ptr [rsp+20h],OPEN_EXISTING
    mov qword ptr [rsp+28h],FILE_ATTRIBUTE_NORMAL
    mov qword ptr [rsp+30h],0

    call CreateFileA

    cmp rax,INVALID_HANDLE_VALUE
    je rp_failure

    mov [rsp+50h],rax

    mov rcx,rax
    lea rdx,diskSize

    call GetFileSizeEx

    test eax,eax
    jz rp_close_failure

    mov rax,diskSize

    mov ecx,[rsp+48h]
    cmp rax,rcx
    ja rp_close_failure

    mov [rsp+4Ch],eax

    mov rcx,[rsp+50h]
    mov rdx,[rsp+40h]
    mov r8d,[rsp+4Ch]
    lea r9,ioCount

    mov qword ptr [rsp+20h],0

    call ReadFile

    test eax,eax
    jz rp_close_failure

    mov eax,ioCount
    cmp eax,[rsp+4Ch]
    jne rp_close_failure

    mov rcx,[rsp+50h]
    call CloseHandle

    test eax,eax
    jz rp_failure

    mov eax,[rsp+4Ch]
    NATIVE_RETURN

rp_close_failure:
    mov rcx,[rsp+50h]
    call CloseHandle

rp_failure:
    mov eax,-1
    NATIVE_RETURN

ReadPath ENDP

; ----------------------------------------------------------------------------
; WriteNew
; Creates a new file exclusively.
; Never opens or truncates a pre-existing destination.
; ----------------------------------------------------------------------------

WriteNew PROC FRAME

    NATIVE_FRAME

    mov [rsp+38h],rcx
    mov [rsp+40h],rdx
    mov [rsp+48h],r8d

    mov edx,GENERIC_WRITE
    xor r8d,r8d
    xor r9d,r9d

    mov qword ptr [rsp+20h],CREATE_NEW
    mov qword ptr [rsp+28h],FILE_ATTRIBUTE_NORMAL
    mov qword ptr [rsp+30h],0

    call CreateFileA

    cmp rax,INVALID_HANDLE_VALUE
    je wn_failure

    mov [rsp+50h],rax

    mov rcx,rax
    mov rdx,[rsp+40h]
    mov r8d,[rsp+48h]

    call WriteAll

    test eax,eax
    jz wn_cleanup

    mov rcx,[rsp+50h]
    call FlushFileBuffers

    test eax,eax
    jz wn_cleanup

    mov rcx,[rsp+50h]
    call CloseHandle

    test eax,eax
    jz wn_delete

    mov eax,1
    NATIVE_RETURN

wn_cleanup:
    mov rcx,[rsp+50h]
    call CloseHandle

wn_delete:
    mov rcx,[rsp+38h]
    call DeleteFileA

wn_failure:
    xor eax,eax
    NATIVE_RETURN

WriteNew ENDP

; ============================================================================
; SOURCE CONFIGURATION
; ============================================================================

SetSource PROC FRAME

    NATIVE_FRAME

    mov edx,PATH_CAPACITY
    lea r8,pathScratch
    xor r9d,r9d

    call GetFullPathNameA

    test eax,eax
    jz ss_failure

    ; ".genesis.asm" consumes 12 bytes.
    ; Leave one byte for the final terminator.

    cmp eax,247
    ja ss_failure

    lea rcx,sourcePath
    lea rdx,pathScratch

    call CopyZ

    lea rcx,candidatePath
    lea rdx,sourcePath

    call CopyZ

    mov rcx,rax
    lea rdx,candidateSuffix

    call CopyZ

    mov engineState,STATE_EMPTY
    mov evidenceSaved,0

    SAY msgSourceSet
    SAY sourcePath
    SAY newline

    SAY msgCandidatePath
    SAY candidatePath
    SAY newline

    mov eax,1
    NATIVE_RETURN

ss_failure:
    SAY msgBadSource

    xor eax,eax
    NATIVE_RETURN

SetSource ENDP

; ============================================================================
; INSTRUCTION NORMALIZATION
; ============================================================================

; ----------------------------------------------------------------------------
; NormalizeLine
; RCX = starting position
; RDX = end of source image
; RAX = next physical line
;
; Removes:
;   ASCII whitespace
;   MASM semicolon comments
;   ASCII case distinctions
;
; Excessively long normalized instructions are marked unsupported.
; ----------------------------------------------------------------------------

NormalizeLine PROC

    mov rax,rcx

    lea r8,normalized
    xor r9d,r9d

nl_loop:
    cmp rax,rdx
    jae nl_done

    mov r10b,[rax]
    inc rax

    cmp r10b,10
    je nl_done

    cmp r10b,13
    je nl_loop

    cmp r10b,32
    je nl_loop

    cmp r10b,9
    je nl_loop

    cmp r10b,';'
    je nl_comment

    cmp r9d,255
    jae nl_overflow

    cmp r10b,'A'
    jb nl_store

    cmp r10b,'Z'
    ja nl_store

    add r10b,32

nl_store:
    mov [r8],r10b
    inc r8
    inc r9d

    jmp nl_loop

nl_comment:
    cmp rax,rdx
    jae nl_done

    cmp byte ptr [rax],10
    je nl_consume_newline

    inc rax
    jmp nl_comment

nl_consume_newline:
    inc rax

nl_done:
    mov byte ptr [r8],0
    ret

nl_overflow:
    lea r8,normalized
    mov byte ptr [r8],'!'
    inc r8

    jmp nl_comment

NormalizeLine ENDP

; ============================================================================
; NATIVE SOURCE REASONER
; ============================================================================

; ----------------------------------------------------------------------------
; ScanSource
; RCX = immutable source image
; EDX = exact source length
;
; Recognized causal chain:
;
;   LEA R8,[RSP+40h]
;   argument preparation
;   CALL GetFullPathNameA
;   MOV R13,R8
;
; Any unrecognized intervening instruction invalidates the automatic rule.
; ----------------------------------------------------------------------------

ScanSource PROC FRAME

    NATIVE_FRAME

    mov scanPosition,rcx

    mov eax,edx
    add rax,rcx
    mov scanEnd,rax

    mov lineNumber,0
    mov procedureCount,0
    mov insideProcedure,0
    mov scanStage,0
    mov safeAddress,0
    mov argumentMask,0
    mov repairEligible,0
    mov defectCount,0
    mov repairCount,0
    mov defectLine,0

sc_next_line:
    mov rcx,scanPosition
    cmp rcx,scanEnd
    jae sc_done

    mov lineStart,rcx
    inc lineNumber

    mov rdx,scanEnd
    call NormalizeLine

    mov scanPosition,rax

    cmp byte ptr normalized,0
    je sc_next_line

    MATCH_NORMAL patProc,sc_begin_proc
    MATCH_NORMAL patProcFrame,sc_begin_proc
    MATCH_NORMAL patEndProc,sc_end_proc

    cmp insideProcedure,1
    jne sc_next_line

    cmp scanStage,2
    jne sc_recognize

    MATCH_NORMAL patRecover,sc_found_defect

    mov scanStage,0

sc_recognize:

    MATCH_NORMAL patLeaSafe1,sc_safe_lea
    MATCH_NORMAL patLeaSafe2,sc_safe_lea
    MATCH_NORMAL patLeaUnsafe1,sc_unsafe_lea
    MATCH_NORMAL patLeaUnsafe2,sc_unsafe_lea
    MATCH_NORMAL patLeaUnsafe3,sc_unsafe_lea

    MATCH_NORMAL patCall,sc_api_call

    cmp scanStage,1
    jne sc_next_line

    MATCH_NORMAL patArgLength,sc_length
    MATCH_NORMAL patArgNull,sc_null
    MATCH_NORMAL patArgSource,sc_source

    mov scanStage,0
    jmp sc_next_line

sc_begin_proc:
    inc procedureCount

    mov insideProcedure,1
    mov scanStage,0

    jmp sc_next_line

sc_end_proc:
    mov insideProcedure,0
    mov scanStage,0

    jmp sc_next_line

sc_safe_lea:
    mov safeAddress,1
    mov argumentMask,0
    mov scanStage,1

    jmp sc_next_line

sc_unsafe_lea:
    mov safeAddress,0
    mov argumentMask,0
    mov scanStage,1

    jmp sc_next_line

sc_length:
    or argumentMask,1
    jmp sc_next_line

sc_null:
    or argumentMask,2
    jmp sc_next_line

sc_source:
    or argumentMask,4
    jmp sc_next_line

sc_api_call:

    mov repairEligible,0

    cmp scanStage,1
    jne sc_save_call

    cmp safeAddress,1
    jne sc_save_call

    cmp argumentMask,7
    jne sc_save_call

    mov repairEligible,1

sc_save_call:

    mov rax,lineStart
    mov callPosition,rax

    mov eax,lineNumber
    mov callLine,eax

    mov scanStage,2

    jmp sc_next_line

sc_found_defect:

    inc defectCount

    mov eax,lineNumber
    mov defectLine,eax

    cmp repairEligible,1
    jne sc_reset

    ; Require a complete physical instruction line.
    ; This prevents concatenating lines during the transformation.

    mov rax,scanPosition
    cmp byte ptr [rax-1],10
    jne sc_reset

    inc repairCount

    mov rax,lineStart
    mov movePosition,rax

    mov rax,scanPosition
    mov moveEndPosition,rax

sc_reset:
    mov scanStage,0
    jmp sc_next_line

sc_done:
    mov eax,defectCount

    NATIVE_RETURN

ScanSource ENDP

; ============================================================================
; INSPECTION AND CONTEXTUAL EXPLANATION
; ============================================================================

InspectSource PROC FRAME

    NATIVE_FRAME

    mov engineState,STATE_EMPTY
    mov evidenceSaved,0

    cmp byte ptr sourcePath,0
    je is_missing

    SAY msgInspection

    lea rcx,sourcePath
    lea rdx,sourceBuffer

    mov r8d,SOURCE_CAPACITY
    call ReadPath

    cmp eax,-1
    je is_read_failure

    mov sourceLength,eax

    lea rcx,sourceBuffer
    mov edx,sourceLength

    call ScanSource

    cmp procedureCount,0
    je is_no_proc

    cmp procedureCount,1
    jne is_multiple

    cmp defectCount,0
    je is_clean

    SAY msgDefect

    mov eax,defectLine
    call PrintU32

    SAY newline

    cmp defectCount,1
    jne is_unsupported

    cmp repairCount,1
    jne is_unsupported

    mov engineState,STATE_REPAIRABLE

    SAY msgRepairable

    mov eax,1
    NATIVE_RETURN

is_clean:
    mov engineState,STATE_CLEAN

    SAY msgClean

    xor eax,eax
    NATIVE_RETURN

is_no_proc:
    SAY msgProcMissing
    jmp is_unsupported_state

is_multiple:
    SAY msgProcMultiple
    jmp is_unsupported_state

is_unsupported:
    SAY msgUnsupported

is_unsupported_state:
    mov engineState,STATE_UNSUPPORTED

    xor eax,eax
    NATIVE_RETURN

is_missing:
    SAY msgNoSource

    xor eax,eax
    NATIVE_RETURN

is_read_failure:
    SAY msgReadFailure

    xor eax,eax
    NATIVE_RETURN

InspectSource ENDP

; ----------------------------------------------------------------------------
; ExplainContext
; Answers a follow-up using the current execution/inspection state.
; ----------------------------------------------------------------------------

ExplainContext PROC FRAME

    NATIVE_FRAME

    mov eax,engineState

    cmp eax,STATE_CLEAN
    je ec_clean

    cmp eax,STATE_REPAIRABLE
    je ec_defect

    cmp eax,STATE_UNSUPPORTED
    je ec_unsupported

    cmp eax,STATE_CANDIDATE
    je ec_candidate

    cmp eax,STATE_EXECUTED
    je ec_executed

    SAY msgWhyEmpty

    NATIVE_RETURN

ec_clean:
    SAY msgWhyClean
    NATIVE_RETURN

ec_defect:
    SAY msgWhyDefect
    NATIVE_RETURN

ec_unsupported:
    SAY msgUnsupported

    cmp defectCount,0
    je ec_unsupported_done

    SAY msgWhyDefect

ec_unsupported_done:
    NATIVE_RETURN

ec_candidate:
    SAY msgWhyDefect
    SAY msgWhyCandidate

    NATIVE_RETURN

ec_executed:
    SAY msgWhyCandidate
    SAY msgWhyExecuted

    NATIVE_RETURN

ExplainContext ENDP

; ============================================================================
; AUTONOMOUS CANDIDATE CONSTRUCTION
; ============================================================================

; ----------------------------------------------------------------------------
; VerifyCandidate
; Reopens the actual filesystem artifact and compares every byte.
; ----------------------------------------------------------------------------

VerifyCandidate PROC FRAME

    NATIVE_FRAME

    lea rcx,candidatePath
    lea rdx,verifyBuffer
    mov r8d,SOURCE_CAPACITY

    call ReadPath

    cmp eax,candidateLength
    jne vc_failure

    lea rcx,candidateBuffer
    lea rdx,verifyBuffer
    mov r8d,candidateLength

    call BytesEqual

    NATIVE_RETURN

vc_failure:
    xor eax,eax
    NATIVE_RETURN

VerifyCandidate ENDP

; ----------------------------------------------------------------------------
; VerifyOriginal
; Confirms the source still matches the originally inspected image.
; ----------------------------------------------------------------------------

VerifyOriginal PROC FRAME

    NATIVE_FRAME

    lea rcx,sourcePath
    lea rdx,verifyBuffer
    mov r8d,SOURCE_CAPACITY

    call ReadPath

    cmp eax,sourceLength
    jne vo_failure

    lea rcx,sourceBuffer
    lea rdx,verifyBuffer
    mov r8d,sourceLength

    call BytesEqual

    NATIVE_RETURN

vo_failure:
    xor eax,eax
    NATIVE_RETURN

VerifyOriginal ENDP

; ----------------------------------------------------------------------------
; ConstructRepair
;
; Produces:
;
;   ORIGINAL PREFIX
;   MOV R13,R8
;   CALL GetFullPathNameA
;   ORIGINAL SUFFIX
;
; The actual physical instruction lines are relocated.
; Comments and original byte count are preserved.
; ----------------------------------------------------------------------------

ConstructRepair PROC FRAME

    NATIVE_FRAME

    call InspectSource

    cmp engineState,STATE_REPAIRABLE
    jne cr_refused

    ; Verify source-relative positions before copying.

    lea rax,sourceBuffer

    mov rcx,callPosition
    cmp rcx,rax
    jb cr_internal_failure

    mov rdx,movePosition
    cmp rdx,rcx
    jbe cr_internal_failure

    mov r8,moveEndPosition
    cmp r8,rdx
    jbe cr_internal_failure

    mov eax,sourceLength

    lea r9,sourceBuffer
    add r9,rax

    cmp r8,r9
    ja cr_internal_failure

    ; Copy original prefix.

    lea rcx,candidateBuffer
    lea rdx,sourceBuffer

    mov r8,callPosition
    sub r8,rdx

    call CopyN

    ; Move pointer-preservation instruction before API call.

    mov rcx,rax
    mov rdx,movePosition

    mov r8,moveEndPosition
    sub r8,rdx

    call CopyN

    ; Copy the original API call block.

    mov rcx,rax
    mov rdx,callPosition

    mov r8,movePosition
    sub r8,rdx

    call CopyN

    ; Copy unchanged suffix.

    mov rcx,rax
    mov rdx,moveEndPosition

    mov r8d,sourceLength

    lea r9,sourceBuffer
    add r8,r9
    sub r8,rdx

    call CopyN

    ; Confirm exact image geometry.

    lea rcx,candidateBuffer
    sub rax,rcx

    cmp eax,sourceLength
    jne cr_internal_failure

    mov candidateLength,eax

    ; Reinspect the modified image.
    ; The supported defect must no longer be present.

    lea rcx,candidateBuffer
    mov edx,candidateLength

    call ScanSource

    cmp procedureCount,1
    jne cr_internal_failure

    cmp defectCount,0
    jne cr_internal_failure

    ; Confirm original did not change during construction.

    call VerifyOriginal

    test eax,eax
    jz cr_original_changed

    ; Publish only a previously nonexistent candidate.

    lea rcx,candidatePath
    lea rdx,candidateBuffer
    mov r8d,candidateLength

    call WriteNew

    test eax,eax
    jz cr_write_failure

    call VerifyCandidate

    test eax,eax
    jz cr_verify_failure

    mov engineState,STATE_CANDIDATE

    SAY msgPatched
    SAY candidatePath
    SAY newline

    mov eax,1
    NATIVE_RETURN

cr_refused:
    SAY msgPatchRefused

    xor eax,eax
    NATIVE_RETURN

cr_internal_failure:
    mov engineState,STATE_UNSUPPORTED

    SAY msgPatchInternal

    xor eax,eax
    NATIVE_RETURN

cr_original_changed:
    mov engineState,STATE_EMPTY

    SAY msgSourceChanged

    xor eax,eax
    NATIVE_RETURN

cr_write_failure:
    mov engineState,STATE_EMPTY

    SAY msgPatchWrite

    xor eax,eax
    NATIVE_RETURN

cr_verify_failure:
    mov engineState,STATE_EMPTY

    SAY msgPatchVerify

    xor eax,eax
    NATIVE_RETURN

ConstructRepair ENDP

; ============================================================================
; PROCESS CONFIGURATION
; ============================================================================

; ----------------------------------------------------------------------------
; ConfigureProcess
; RCX = "absolute executable path|arguments"
; RDX = executable destination
; R8  = argument destination
;
; Requires explicit drive-qualified executable paths.
; No command-shell parsing is performed by Genesis.
; ----------------------------------------------------------------------------

ConfigureProcess PROC FRAME

    NATIVE_FRAME

    mov configInput,rcx
    mov configExe,rdx
    mov configArgs,r8

    mov rax,rcx
    xor ecx,ecx

cp_find_separator:
    mov dl,[rax]

    test dl,dl
    jz cp_failure

    cmp dl,'|'
    je cp_separator

    cmp dl,34
    je cp_failure

    inc rax
    inc ecx

    cmp ecx,PATH_CAPACITY
    jae cp_failure

    jmp cp_find_separator

cp_separator:

    cmp ecx,3
    jb cp_failure

    mov configExeLength,ecx
    mov configSeparator,rax

    mov rdx,configInput

    cmp byte ptr [rdx+1],':'
    jne cp_failure

    cmp byte ptr [rdx+2],'\'
    jne cp_failure

    lea rcx,[rax+1]
    call LenZ

    cmp rax,ARGS_CAPACITY-1
    ja cp_failure

    mov configArgLength,eax

    mov rcx,configExe
    mov rdx,configInput
    mov r8d,configExeLength

    call CopyN

    mov byte ptr [rax],0

    mov rcx,configArgs
    mov rdx,configSeparator

    inc rdx
    call CopyZ

    SAY msgConfigured

    mov eax,1
    NATIVE_RETURN

cp_failure:
    SAY msgConfigError

    xor eax,eax
    NATIVE_RETURN

ConfigureProcess ENDP

; ----------------------------------------------------------------------------
; MakeCommand
; RCX = executable path
; RDX = arguments
; R8D = append candidate path when nonzero
; ----------------------------------------------------------------------------

MakeCommand PROC FRAME

    NATIVE_FRAME

    mov [rsp+40h],rcx
    mov [rsp+48h],rdx
    mov [rsp+50h],r8d

    lea rcx,commandBuffer
    lea rdx,quoteText

    call CopyZ

    mov rcx,rax
    mov rdx,[rsp+40h]

    call CopyZ

    APPEND_TEXT quoteText
    APPEND_TEXT spaceText

    mov rcx,rax
    mov rdx,[rsp+48h]

    call CopyZ

    cmp dword ptr [rsp+50h],0
    je mc_done

    APPEND_TEXT spaceQuoteText
    APPEND_TEXT candidatePath
    APPEND_TEXT quoteText

mc_done:
    NATIVE_RETURN

MakeCommand ENDP

; ============================================================================
; REAL NATIVE PROCESS EXECUTION
; ============================================================================

; ----------------------------------------------------------------------------
; RunProcess
;
; RCX = absolute executable path
; RDX = arguments
; R8D = append candidate flag
;
; EAX = 1 when the process exits and exit code is obtained.
; EAX = 0 on launch/wait failure.
;
; processExit  = actual child exit code
; processError = actual Win32 failure or timeout
; ----------------------------------------------------------------------------

RunProcess PROC FRAME

    NATIVE_FRAME

    mov processExe,rcx

    mov processExit,0FFFFFFFFh
    mov processError,0

    call MakeCommand

    mov processHandle,0
    mov threadHandle,0

    mov rcx,processExe
    lea rdx,commandBuffer

    xor r8d,r8d
    xor r9d,r9d

    mov qword ptr [rsp+20h],0
    mov qword ptr [rsp+28h],0
    mov qword ptr [rsp+30h],0
    mov qword ptr [rsp+38h],0

    lea rax,startupInfo
    mov [rsp+40h],rax

    lea rax,processInfo
    mov [rsp+48h],rax

    call CreateProcessA

    test eax,eax
    jz run_launch_failure

    mov rcx,threadHandle
    call CloseHandle

    mov rcx,processHandle
    mov edx,BUILD_TIMEOUT_MS

    call WaitForSingleObject

    cmp eax,WAIT_OBJECT_0
    je run_exited

    cmp eax,WAIT_TIMEOUT
    je run_timeout

    call GetLastError
    mov processError,eax

    jmp run_close_failure

run_timeout:

    mov processError,WAIT_TIMEOUT

    ; Terminate only the process directly created by this engine.

    mov rcx,processHandle
    mov edx,124

    call TerminateProcess

    mov rcx,processHandle
    mov edx,5000

    call WaitForSingleObject

    jmp run_close_failure

run_exited:

    mov rcx,processHandle
    lea rdx,processExit

    call GetExitCodeProcess

    test eax,eax
    jz run_exit_failure

    mov rcx,processHandle
    call CloseHandle

    mov eax,1
    NATIVE_RETURN

run_exit_failure:

    call GetLastError
    mov processError,eax

run_close_failure:

    mov rcx,processHandle
    call CloseHandle

    xor eax,eax
    NATIVE_RETURN

run_launch_failure:

    call GetLastError
    mov processError,eax

    xor eax,eax
    NATIVE_RETURN

RunProcess ENDP

; ============================================================================
; PERSISTENT EXECUTION MEMORY
; ============================================================================

; ----------------------------------------------------------------------------
; AppendEvidence
; Records actual successful execution results.
; Uses ordinary native append storage, not the RAMF subsystem.
; ----------------------------------------------------------------------------

AppendEvidence PROC FRAME

    NATIVE_FRAME

    lea rcx,evidenceBuffer
    lea rdx,recordStart

    call CopyZ

    APPEND_TEXT recordSource
    APPEND_TEXT sourcePath
    APPEND_TEXT recordCandidate
    APPEND_TEXT candidatePath
    APPEND_TEXT recordBuild
    APPEND_TEXT buildExe
    APPEND_TEXT recordTest
    APPEND_TEXT testExe
    APPEND_TEXT recordEnd

    lea rcx,evidenceBuffer
    sub rax,rcx

    mov [rsp+48h],eax

    lea rcx,evidencePath

    mov edx,GENERIC_WRITE
    mov r8d,FILE_SHARE_READ
    xor r9d,r9d

    mov qword ptr [rsp+20h],OPEN_ALWAYS
    mov qword ptr [rsp+28h],FILE_ATTRIBUTE_NORMAL
    mov qword ptr [rsp+30h],0

    call CreateFileA

    cmp rax,INVALID_HANDLE_VALUE
    je ae_failure

    mov [rsp+50h],rax

    mov rcx,rax
    xor edx,edx
    xor r8d,r8d
    mov r9d,FILE_END

    call SetFilePointerEx

    test eax,eax
    jz ae_close_failure

    mov rcx,[rsp+50h]
    lea rdx,evidenceBuffer
    mov r8d,[rsp+48h]

    call WriteAll

    test eax,eax
    jz ae_close_failure

    mov rcx,[rsp+50h]
    call FlushFileBuffers

    test eax,eax
    jz ae_close_failure

    mov rcx,[rsp+50h]
    call CloseHandle

    test eax,eax
    jz ae_failure

    mov eax,1
    NATIVE_RETURN

ae_close_failure:

    mov rcx,[rsp+50h]
    call CloseHandle

ae_failure:

    xor eax,eax
    NATIVE_RETURN

AppendEvidence ENDP

; ----------------------------------------------------------------------------
; RecallEvidence
; Reopens persisted knowledge from previous Genesis executions.
; ----------------------------------------------------------------------------

RecallEvidence PROC FRAME

    NATIVE_FRAME

    lea rcx,evidencePath
    lea rdx,verifyBuffer

    mov r8d,SOURCE_CAPACITY

    call ReadPath

    cmp eax,-1
    je re_missing

    test eax,eax
    jz re_missing

    mov r8d,eax
    lea rdx,verifyBuffer
    mov rcx,hOutput

    call WriteAll

    NATIVE_RETURN

re_missing:

    SAY msgRecallEmpty

    NATIVE_RETURN

RecallEvidence ENDP

; ----------------------------------------------------------------------------
; ForgetEvidence
; Removes only the designated persistent execution-evidence file.
; ----------------------------------------------------------------------------

ForgetEvidence PROC FRAME

    NATIVE_FRAME

    lea rcx,evidencePath

    call DeleteFileA

    test eax,eax
    jz fe_failure

    mov evidenceSaved,0

    SAY msgForgotten

    mov eax,1
    NATIVE_RETURN

fe_failure:

    SAY msgForgetFailed

    xor eax,eax
    NATIVE_RETURN

ForgetEvidence ENDP

; ============================================================================
; AUTONOMOUS EXECUTION ORCHESTRATOR
; ============================================================================

; ----------------------------------------------------------------------------
; ExecuteRepair
;
; Plan:
;   1. Inspect
;   2. Establish supported causal defect
;   3. Construct repair
;   4. Verify original and candidate
;   5. Execute actual build
;   6. Require build exit zero
;   7. Reverify candidate
;   8. Execute actual test
;   9. Require test exit zero
;  10. Reverify original and candidate
;  11. Persist execution evidence
; ----------------------------------------------------------------------------

ExecuteRepair PROC FRAME

    NATIVE_FRAME

    mov evidenceSaved,0

    cmp byte ptr buildExe,0
    je er_configuration

    cmp byte ptr testExe,0
    je er_configuration

    cmp engineState,STATE_CANDIDATE
    je er_have_candidate

    cmp engineState,STATE_EXECUTED
    je er_have_candidate

    call ConstructRepair

    test eax,eax
    jz er_failure

er_have_candidate:

    mov engineState,STATE_CANDIDATE

    call VerifyOriginal

    test eax,eax
    jz er_original_changed

    call VerifyCandidate

    test eax,eax
    jz er_candidate_changed

    ; ------------------------------------------------------------------------
    ; Execute real build process.
    ; ------------------------------------------------------------------------

    SAY msgBuilding

    lea rcx,buildExe
    lea rdx,buildArgs

    mov r8d,1

    call RunProcess

    test eax,eax
    jz er_build_process_error

    SAY msgBuildExit

    mov eax,processExit
    call PrintU32

    SAY newline

    cmp processExit,0
    jne er_build_failed

    ; Verify the build did not alter the candidate.

    call VerifyCandidate

    test eax,eax
    jz er_candidate_changed

    call VerifyOriginal

    test eax,eax
    jz er_original_changed

    ; ------------------------------------------------------------------------
    ; Execute real test process.
    ; ------------------------------------------------------------------------

    SAY msgTesting

    lea rcx,testExe
    lea rdx,testArgs

    xor r8d,r8d

    call RunProcess

    test eax,eax
    jz er_test_process_error

    SAY msgTestExit

    mov eax,processExit
    call PrintU32

    SAY newline

    cmp processExit,0
    jne er_test_failed

    ; ------------------------------------------------------------------------
    ; Verify postconditions.
    ; ------------------------------------------------------------------------

    call VerifyOriginal

    test eax,eax
    jz er_original_changed

    call VerifyCandidate

    test eax,eax
    jz er_candidate_changed

    mov engineState,STATE_EXECUTED

    SAY msgExecutionPassed

    ; ------------------------------------------------------------------------
    ; Persist actual evidence.
    ; ------------------------------------------------------------------------

    call AppendEvidence

    test eax,eax
    jz er_persistence_failure

    mov evidenceSaved,1

    SAY msgPersisted

    mov eax,1
    NATIVE_RETURN

er_configuration:

    SAY msgNeedProcesses

    jmp er_failure

er_build_process_error:

    SAY msgProcessError

    mov eax,processError
    call PrintU32

    SAY newline

er_build_failed:

    SAY msgBuildFailed

    jmp er_failure

er_test_process_error:

    SAY msgProcessError

    mov eax,processError
    call PrintU32

    SAY newline

er_test_failed:

    SAY msgTestFailed

    jmp er_failure

er_original_changed:

    mov engineState,STATE_EMPTY

    SAY msgSourceChanged

    jmp er_failure

er_candidate_changed:

    mov engineState,STATE_EMPTY

    SAY msgCandidateChanged

    jmp er_failure

er_persistence_failure:

    SAY msgPersistFailed

er_failure:

    xor eax,eax

    NATIVE_RETURN

ExecuteRepair ENDP

; ============================================================================
; CONVERSATIONAL STATE REPORTING
; ============================================================================

ShowStatus PROC FRAME

    NATIVE_FRAME

    SAY msgState

    mov eax,engineState

    cmp eax,STATE_CLEAN
    je st_clean

    cmp eax,STATE_REPAIRABLE
    je st_repair

    cmp eax,STATE_UNSUPPORTED
    je st_unsupported

    cmp eax,STATE_CANDIDATE
    je st_candidate

    cmp eax,STATE_EXECUTED
    je st_executed

    SAY stateEmptyText

    jmp st_evidence

st_clean:

    SAY stateCleanText

    jmp st_evidence

st_repair:

    SAY stateRepairText

    jmp st_evidence

st_unsupported:

    SAY stateUnsupportedText

    jmp st_evidence

st_candidate:

    SAY stateCandidateText

    jmp st_evidence

st_executed:

    SAY stateExecutedText

st_evidence:

    SAY msgEvidenceState

    cmp evidenceSaved,1
    jne st_no_evidence

    SAY msgYes

    NATIVE_RETURN

st_no_evidence:

    SAY msgNo

    NATIVE_RETURN

ShowStatus ENDP

; ============================================================================
; CONVERSATIONAL DISPATCH
; ============================================================================

Conversation PROC FRAME

    NATIVE_FRAME

    SAY banner

conversation_loop:

    SAY prompt

    call ReadLine

    test eax,eax
    jz conversation_exit

    cmp eax,2
    je conversation_overflow

    lea rcx,inputLower
    lea rdx,inputBuffer

    call LowerCopy

    cmp byte ptr inputLower,0
    je conversation_loop

    MATCH_INPUT cmdHelp,conversation_help

    PREFIX_INPUT cmdSource,conversation_source

    MATCH_INPUT cmdInspect,conversation_inspect
    MATCH_INPUT cmdInspectIt,conversation_inspect

    MATCH_INPUT cmdWhy,conversation_why
    PREFIX_INPUT cmdWhyPrefix,conversation_why

    MATCH_INPUT cmdR8,conversation_r8
    MATCH_INPUT cmdStack,conversation_stack

    MATCH_INPUT cmdFix,conversation_fix
    MATCH_INPUT cmdFixIt,conversation_fix
    MATCH_INPUT cmdRepair,conversation_fix

    PREFIX_INPUT cmdBuild,conversation_build
    PREFIX_INPUT cmdTest,conversation_test

    MATCH_INPUT cmdRun,conversation_run
    MATCH_INPUT cmdDoIt,conversation_run

    MATCH_INPUT cmdStatus,conversation_status

    MATCH_INPUT cmdRecall,conversation_recall
    MATCH_INPUT cmdForget,conversation_forget

    MATCH_INPUT cmdQuit,conversation_exit
    MATCH_INPUT cmdExit,conversation_exit

    SAY msgUnknown

    jmp conversation_loop

conversation_help:

    SAY helpText

    jmp conversation_loop

conversation_source:

    lea rcx,inputBuffer+7

    call SetSource

    jmp conversation_loop

conversation_inspect:

    call InspectSource

    jmp conversation_loop

conversation_why:

    call ExplainContext

    jmp conversation_loop

conversation_r8:

    SAY msgR8

    jmp conversation_loop

conversation_stack:

    SAY msgStack

    jmp conversation_loop

conversation_fix:

    call ConstructRepair

    jmp conversation_loop

conversation_build:

    lea rcx,inputBuffer+6
    lea rdx,buildExe
    lea r8,buildArgs

    call ConfigureProcess

    jmp conversation_loop

conversation_test:

    lea rcx,inputBuffer+5
    lea rdx,testExe
    lea r8,testArgs

    call ConfigureProcess

    jmp conversation_loop

conversation_run:

    call ExecuteRepair

    jmp conversation_loop

conversation_status:

    call ShowStatus

    jmp conversation_loop

conversation_recall:

    call RecallEvidence

    jmp conversation_loop

conversation_forget:

    call ForgetEvidence

    jmp conversation_loop

conversation_overflow:

    SAY msgInputLong

    jmp conversation_loop

conversation_exit:

    SAY msgBye

    xor eax,eax

    NATIVE_RETURN

Conversation ENDP

; ============================================================================
; ZERO-CRT ENTRY POINT
; ============================================================================

main PROC FRAME

    NATIVE_FRAME

    mov ecx,STD_INPUT_HANDLE
    call GetStdHandle

    cmp rax,INVALID_HANDLE_VALUE
    je main_failure

    test rax,rax
    jz main_failure

    mov hInput,rax

    mov ecx,STD_OUTPUT_HANDLE
    call GetStdHandle

    cmp rax,INVALID_HANDLE_VALUE
    je main_failure

    test rax,rax
    jz main_failure

    mov hOutput,rax

    call Conversation

    mov ecx,eax
    call ExitProcess

main_failure:

    mov ecx,1

    call ExitProcess

main ENDP

END