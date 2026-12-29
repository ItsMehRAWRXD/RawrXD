; RAMF test fixture with the R09 register-preservation defect
; This simulates ramf_save using GetFullPathNameA with volatile R8 recovery

ramf_saveproc
    ; Preserve pointer in volatile R8 before the API call (UNSAFE - R8 is volatile)
    lea     r8, [rsp+40h]

    ; Argument setup for GetFullPathNameA
    mov     edx, 260
    xor     r9d, r9d
    mov     rcx, rbx

    call    GetFullPathNameA

    ; Recover R13 from volatile R8 AFTER the call - DEFECT!
    mov     r13, r8

    ret
ramf_saveendp

END