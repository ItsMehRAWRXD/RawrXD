; RAMF v3 native declaration contract.
; v2 remains defined by genesis_g19.inc and is not modified here.
OPTION CASEMAP:NONE

RAMF_V3_MAGIC              EQU 464D4152h
RAMF_V3_VERSION            EQU 3
RAMF_V3_DIRECTORY_OFFSET   EQU 40h
RAMF_V3_DESCRIPTOR_SIZE    EQU 30h
RAMF_V3_SECTION_COUNT      EQU 12
RAMF_V3_PAYLOAD_ALIGNMENT  EQU 40h
RAMF_V3_FIRST_PAYLOAD      EQU 280h

RAMF_V3_SEC_SCOPE          EQU 7
RAMF_V3_SEC_MEMORY         EQU 8
RAMF_V3_SEC_GENERATION     EQU 9
RAMF_V3_SEC_ASSOCIATION    EQU 10
RAMF_V3_SEC_TOMBSTONE      EQU 11
RAMF_V3_SEC_PAYLOAD        EQU 12

; file_crc64 is CRC-64/XZ over the complete image with this field zeroed.
; section_crc64 covers the exact section byte range, before padding.
; payload SHA-256 bytes are stored in canonical digest order.
RAMF_V3_HDR STRUCT 1
    magic                   DD ?
    version                 DW ?
    flags                   DW ?
    header_size             DD ?
    descriptor_size        DD ?
    section_count           DD ?
    directory_offset        DQ ?
    total_file_size         DQ ?
    file_crc64              DQ ?
    first_payload_offset    DQ ?
    reserved0               DQ ?
    reserved1               DD ?
RAMF_V3_HDR ENDS

RAMF_V3_DESC STRUCT 1
    sec_id                  DD ?
    sec_flags               DD ?
    file_offset             DQ ?
    byte_length             DQ ?
    record_count            DD ?
    record_stride           DD ?
    section_crc64            DQ ?
    reserved0               DQ ?
RAMF_V3_DESC ENDS

RAMF_V3_SCOPE STRUCT 1
    scope_id                DQ ?
    project_id              DQ ?
    conversation_payload   DQ ?
    project_payload         DQ ?
    generation              DQ ?
    reserved0               DQ ?
RAMF_V3_SCOPE ENDS

RAMF_V3_MEMORY STRUCT 1
    memory_id               DQ ?
    scope_id                DQ ?
    question_payload        DQ ?
    answer_payload          DQ ?
    kind_payload            DQ ?
    generation              DQ ?
    provenance_id           DQ ?
    flags                   DQ ?
RAMF_V3_MEMORY ENDS

RAMF_V3_GENERATION STRUCT 1
    memory_id               DQ ?
    generation              DQ ?
    previous_generation     DQ ?
    supersedes_memory_id    DQ ?
    provenance_id           DQ ?
    reserved0               DQ ?
RAMF_V3_GENERATION ENDS

RAMF_V3_ASSOCIATION STRUCT 1
    scope_id                DQ ?
    memory_id               DQ ?
    keyword_payload         DQ ?
    weight_q16              DD ?
    flags                   DD ?
    reserved0               DQ ?
    reserved1               DQ ?
RAMF_V3_ASSOCIATION ENDS

RAMF_V3_TOMBSTONE STRUCT 1
    memory_id               DQ ?
    scope_id                DQ ?
    deleted_generation      DQ ?
    deletion_provenance_id  DQ ?
    flags                   DQ ?
    reserved0               DQ ?
RAMF_V3_TOMBSTONE ENDS

RAMF_V3_PAYLOAD STRUCT 1
    payload_id              DQ ?
    byte_offset             DQ ?
    byte_length             DQ ?
    sha256_lo               DQ ?
    sha256_mid              DQ ?
    sha256_hi               DQ ?
    sha256_top              DQ ?
RAMF_V3_PAYLOAD ENDS

; MASM's .ERRNZ checks are the native counterpart of the C++ static_asserts.
.ERRNZ SIZEOF RAMF_V3_HDR - 64
.ERRNZ RAMF_V3_HDR.directory_offset - 20
.ERRNZ RAMF_V3_HDR.total_file_size - 28
.ERRNZ RAMF_V3_HDR.file_crc64 - 36
.ERRNZ RAMF_V3_HDR.first_payload_offset - 44
.ERRNZ RAMF_V3_HDR.reserved0 - 52
.ERRNZ RAMF_V3_HDR.reserved1 - 60
.ERRNZ SIZEOF RAMF_V3_DESC - 48
.ERRNZ RAMF_V3_DESC.file_offset - 8
.ERRNZ RAMF_V3_DESC.byte_length - 16
.ERRNZ RAMF_V3_DESC.section_crc64 - 32
.ERRNZ SIZEOF RAMF_V3_SCOPE - 48
.ERRNZ RAMF_V3_SCOPE.conversation_payload - 16
.ERRNZ SIZEOF RAMF_V3_MEMORY - 64
.ERRNZ RAMF_V3_MEMORY.generation - 40
.ERRNZ SIZEOF RAMF_V3_GENERATION - 48
.ERRNZ RAMF_V3_GENERATION.supersedes_memory_id - 24
.ERRNZ SIZEOF RAMF_V3_ASSOCIATION - 48
.ERRNZ RAMF_V3_ASSOCIATION.keyword_payload - 16
.ERRNZ SIZEOF RAMF_V3_TOMBSTONE - 48
.ERRNZ RAMF_V3_TOMBSTONE.deleted_generation - 16
.ERRNZ SIZEOF RAMF_V3_PAYLOAD - 56
.ERRNZ RAMF_V3_PAYLOAD.sha256_lo - 24
