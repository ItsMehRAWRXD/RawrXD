OPTION CASEMAP:NONE
; ECX packed RGB; RAX points to static dominant channel name (ties red then green).
.const
red_name db "red",0
green_name db "green",0
blue_name db "blue",0
.code
PUBLIC Genesis_GA050_describe_color
Genesis_GA050_describe_color PROC
mov edx,ecx
shr edx,16
and edx,255
mov r8d,ecx
shr r8d,8
and r8d,255
and ecx,255
lea rax,red_name
cmp edx,r8d
jb green_check
cmp edx,ecx
jae done
green_check: lea rax,green_name
cmp r8d,ecx
jae done
lea rax,blue_name
done: ret
Genesis_GA050_describe_color ENDP
END
