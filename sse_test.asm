option casemap:none

.data
val REAL4 0.0

.code
start PROC
    movss xmm0, [val]
    movss DWORD PTR [rsi], xmm0
    movss [val], xmm0
    ret
start ENDP
END
