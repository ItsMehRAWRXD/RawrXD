__IMPL_RgieGraph_Create EQU 1
__IMPL_RgieGraph_Destroy EQU 1
__IMPL_RgieGraph_AddNode EQU 1
__IMPL_RgieGraph_AddEdge EQU 1
__IMPL_RgieGraph_FindNode EQU 1
__IMPL_RgieGraph_Neighbors EQU 1
;==============================================================================
; rgie_graph.asm ??? Knowledge Graph Execution (RGIE Module 011)
; Simple directed labeled graph with fixed-capacity dynamic arrays.
;==============================================================================

INCLUDE rgie.inc
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC

G_INIT_CAP   EQU 16

.CODE

;---------------------------------------------------------------------------
; Graph header layout (offsets)
;---------------------------------------------------------------------------
GH_node_count   EQU 0
GH_node_cap     EQU 8
GH_nodes_ptr    EQU 16
GH_edge_count   EQU 24
GH_edge_cap     EQU 32
GH_edges_ptr    EQU 40
GH_SIZE         EQU 48

;---------------------------------------------------------------------------
; RgieGraph_Create
; Returns: rax = pointer to graph header, or NULL.
;---------------------------------------------------------------------------
PUBLIC RgieGraph_Create
RgieGraph_Create PROC
    push rbx
    push rdi
    call GetProcessHeap
    mov rbx, rax              ; rbx = heap
    mov rcx, rbx
    mov rdx, 0
    mov r8, GH_SIZE
    call HeapAlloc
    test rax, rax
    jz @@fail
    mov rdi, rax              ; rdi = graph header
    mov qword [rdi + GH_node_count], 0
    mov qword [rdi + GH_node_cap], G_INIT_CAP
    mov qword [rdi + GH_edge_count], 0
    mov qword [rdi + GH_edge_cap], G_INIT_CAP
    ; allocate node array
    mov rcx, rbx
    mov rdx, 0
    mov r8, G_INIT_CAP
    imul r8, NODE_RECORD_SIZE
    call HeapAlloc
    test rax, rax
    jz @@fail
    mov [rdi + GH_nodes_ptr], rax
    ; allocate edge array
    mov rcx, rbx
    mov rdx, 0
    mov r8, G_INIT_CAP
    imul r8, EDGE_RECORD_SIZE
    call HeapAlloc
    test rax, rax
    jz @@fail
    mov [rdi + GH_edges_ptr], rax
    mov rax, rdi
    pop rdi
    pop rbx
    ret
.@@@@fail:
    pop rdi
    pop rbx
    xor rax, rax
    ret
RgieGraph_Create ENDP

;---------------------------------------------------------------------------
; RgieGraph_Destroy
;   rcx = graph header ptr
;---------------------------------------------------------------------------
PUBLIC RgieGraph_Destroy
RgieGraph_Destroy PROC
    push rbx
    mov rbx, rcx              ; rbx = graph
    call GetProcessHeap       ; rax = heap
    mov rcx, rax
    mov rdx, 0
    mov r8, [rbx + GH_nodes_ptr]
    call HeapFree
    mov rcx, rax              ; heap still in rax? HeapFree returns BOOL in eax. rax clobbered.
    ; re-fetch heap
    call GetProcessHeap
    mov rcx, rax
    mov rdx, 0
    mov r8, [rbx + GH_edges_ptr]
    call HeapFree
    call GetProcessHeap
    mov rcx, rax
    mov rdx, 0
    mov r8, rbx
    call HeapFree
    pop rbx
    ret
RgieGraph_Destroy ENDP

;---------------------------------------------------------------------------
; RgieGraph_AddNode
;   rcx = graph ptr, rdx = name_ptr, r8 = name_len, r9 = type
; Returns: rax = node id, or -1 on failure/full.
;---------------------------------------------------------------------------
PUBLIC RgieGraph_AddNode
RgieGraph_AddNode PROC
    push rbx
    push rsi
    push rdi
    mov rbx, rcx              ; rbx = graph
    mov rsi, rdx              ; rsi = name_ptr
    mov rdx, r8               ; rdx = name_len
    mov r8d, r9d              ; r8 = type
    mov rax, [rbx + GH_node_count]
    mov rcx, [rbx + GH_node_cap]
    cmp rax, rcx
    jnb @@full
    mov rdi, [rbx + GH_nodes_ptr]
    mov rcx, rax              ; index = count
    imul rcx, NODE_RECORD_SIZE
    add rdi, rcx              ; rdi = node slot
    mov [rdi + NODE_id], rax  ; id = count
    mov [rdi + NODE_name_ptr], rsi
    mov [rdi + NODE_name_len], edx
    mov [rdi + NODE_type], r8d
    inc qword [rbx + GH_node_count]
    mov rax, [rbx + GH_node_count]
    dec rax                   ; returned id
    pop rdi
    pop rsi
    pop rbx
    ret
.@@@@full:
    pop rdi
    pop rsi
    pop rbx
    or rax, -1
    ret
RgieGraph_AddNode ENDP

;---------------------------------------------------------------------------
; RgieGraph_AddEdge
;   rcx = graph, rdx = from, r8 = to, r9 = type_ptr
; Returns: rax = RGIE_OK or error.
;---------------------------------------------------------------------------
PUBLIC RgieGraph_AddEdge
RgieGraph_AddEdge PROC
    push rbx
    mov rbx, rcx              ; graph
    mov rax, [rbx + GH_edge_count]
    mov rcx, [rbx + GH_edge_cap]
    cmp rax, rcx
    jnb @@full
    mov rdi, [rbx + GH_edges_ptr]
    mov rcx, rax
    imul rcx, EDGE_RECORD_SIZE
    add rdi, rcx
    mov [rdi + EDGE_from], edx
    mov [rdi + EDGE_to], r8d
    mov [rdi + EDGE_type_ptr], r9
    mov qword [rdi + EDGE_type_len], 0
    inc qword [rbx + GH_edge_count]
    mov eax, RGIE_OK
    pop rbx
    ret
.@@@@full:
    mov eax, RGIE_ERR_OUT_OF_MEMORY
    pop rbx
    ret
RgieGraph_AddEdge ENDP

;---------------------------------------------------------------------------
; RgieGraph_FindNode
;   rcx = graph, rdx = name_ptr, r8 = name_len
; Returns: rax = node id or -1.
;---------------------------------------------------------------------------
PUBLIC RgieGraph_FindNode
RgieGraph_FindNode PROC
    push rbx
    push rsi
    push rdi
    push r10
    push r11
    mov rbx, rcx              ; graph
    mov rsi, rdx              ; name_ptr
    mov rdx, r8               ; name_len
    mov rcx, [rbx + GH_node_count]
    xor rax, rax              ; index
.@@@@find:
    cmp rax, rcx
    jge @@notfound
    mov rdi, [rbx + GH_nodes_ptr]
    mov r10, rax
    imul r10, NODE_RECORD_SIZE
    add rdi, r10
    mov r11, [rdi + NODE_name_len]
    cmp r11, rdx
    jne @@next
    xor r10, r10              ; byte index
.@@@@cmploop:
    cmp r10, rdx
    jge @@RgieGraph_FindNode_cmpeq
    mov r11, [rdi + NODE_name_ptr]
    movzx r11d, byte [r11 + r10]
    movzx r12d, byte [rsi + r10]
    cmp r11b, r12b
    jne @@next
    inc r10
    jmp @@cmploop
.@@@@cmpeq:
    mov rax, [rdi + NODE_id]
    pop r11
    pop r10
    pop rdi
    pop rsi
    pop rbx
    ret
.@@@@next:
    inc rax
    jmp @@find
.@@@@notfound:
    pop r11
    pop r10
    pop rdi
    pop rsi
    pop rbx
    or rax, -1
    ret
RgieGraph_FindNode ENDP

;---------------------------------------------------------------------------
; RgieGraph_Neighbors
;   rcx = graph, rdx = node_id
; Returns: rax = number of outgoing edges from node_id.
;---------------------------------------------------------------------------
PUBLIC RgieGraph_Neighbors
RgieGraph_Neighbors PROC
    push rbx
    push rsi
    push rdi
    mov rbx, rcx              ; graph
    mov rsi, rdx              ; node_id
    mov rdi, [rbx + GH_edges_ptr]
    mov rcx, [rbx + GH_edge_count]
    xor rax, rax              ; count
    xor r8, r8                ; index
.@@@@scan:
    cmp r8, rcx
    jge @@done
    mov r9, [rdi + r8 * EDGE_RECORD_SIZE + EDGE_from]
    cmp r9d, esi
    je @@RgieGraph_Neighbors_countit
.@@@@next:
    inc r8
    jmp @@RgieGraph_Neighbors_scan
.@@@@countit:
    inc rax
    jmp @@next
.@@@@done:
    pop rdi
    pop rsi
    pop rbx
    ret
RgieGraph_Neighbors ENDP
END
