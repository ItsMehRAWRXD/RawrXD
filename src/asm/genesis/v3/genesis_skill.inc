; Shared layout for the skill registry, dispatch and composition modules.
; Registry: DWORD count, DWORD reserved, then SKILL_MAX entries.
; Entry: name[32], WORD name length, WORD arity, program[64],
;        DWORD program bytes, QWORD signature, DWORD validated, pad[12].
SKILL_MAX EQU 256
SKILL_SIZE EQU 128
SK_LEN EQU 32
SK_ARGC EQU 34
SK_PROG EQU 36
SK_BYTES EQU 100
SK_SIG EQU 104
SK_VALID EQU 112
