option casemap:none
.code
; RCX = uint32* corpus_ids, RDX = corpus_len, R8D = query_id
; Counts exact term frequency (TF) of query_id in corpus_ids.
public rgie_retrieve_term_freq
rgie_retrieve_term_freq proc
xor eax, eax
xor r9, r9
@@loop:
cmp r9, rdx
jae @@done
cmp dword ptr [rcx + r9*4], r8d
jne @@next
inc eax
@@next:
inc r9
jmp @@loop
@@done:
ret
rgie_retrieve_term_freq endp
end











