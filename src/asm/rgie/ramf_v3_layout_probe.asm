; Native ABI-only probe. Assembly success means the MASM layout guards pass.
INCLUDE ramf_v3.inc

.CODE
PUBLIC RamfV3LayoutProbe
RamfV3LayoutProbe PROC
    xor eax, eax
    ret
RamfV3LayoutProbe ENDP
END
