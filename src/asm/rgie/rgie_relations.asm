option casemap:none
.code
; RCX = uint64 src_entity, RDX = uint32 rel_type, R8 = uint64 dst_entity
; Packs a canonical 64-bit directed relation triple key.
public rgie_encode_relation_triple
rgie_encode_relation_triple proc
    mov rax, rcx
    ror rax, 17
    xor rax, r8
    mov ecx, edx
    shl rcx, 32
    xor rax, rcx
    mov r10, 1099511628211
    imul rax, r10
    ret
rgie_encode_relation_triple endp
end











