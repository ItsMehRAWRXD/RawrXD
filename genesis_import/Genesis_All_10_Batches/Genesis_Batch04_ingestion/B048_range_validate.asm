OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B048_range_validate
Genesis_B048_range_validate PROC
    xor eax,eax
    cmp rcx,r8
    ja done
    sub r8,rcx
    cmp rdx,r8
    ja done
    inc eax
done:
    ret
Genesis_B048_range_validate ENDP
END
