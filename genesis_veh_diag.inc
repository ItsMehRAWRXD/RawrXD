VEH_MAGIC           EQU 4741494456454831h
VEH_VERSION         EQU 1
VEH_RECORD_SIZE     EQU 100h
VEH_CONTINUE_SEARCH EQU 0
EXCEPTION_ACCESS_VIOLATION EQU 0C0000005h

EXTERN AddVectoredExceptionHandler:PROC
EXTERN RemoveVectoredExceptionHandler:PROC
EXTERN CreateFileA:PROC
EXTERN WriteFile:PROC
EXTERN FlushFileBuffers:PROC
EXTERN CloseHandle:PROC

PUBLIC GenesisVeh_Install
PUBLIC GenesisVeh_Remove
PUBLIC GenesisVeh_SetBoundary
PUBLIC GenesisVeh_Exception
