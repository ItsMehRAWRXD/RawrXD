OPTION CASEMAP:NONE
.CODE
EXTERN Genesis_RamfValidateDirectory:PROC
PUBLIC Genesis_RamfValidateDirectoryNative

; RCX=image, RDX=length -> EAX=RamfDirectoryStatus.
; The native ABI entry delegates to the checked reference implementation so
; the production and differential-test paths share one contract.
Genesis_RamfValidateDirectoryNative PROC
    jmp Genesis_RamfValidateDirectory
Genesis_RamfValidateDirectoryNative ENDP
END
