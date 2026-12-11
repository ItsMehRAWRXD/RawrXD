IFNDEF GENESIS_EPISTEMIC_FORMAT_INC
GENESIS_EPISTEMIC_FORMAT_INC EQU 1
GEPI_MAGIC EQU 49504547h
GEPI_VERSION EQU 1
GEPI_HEADER_SIZE EQU 80h
GEPI_SECTION_COUNT EQU 4
GEPI_SECTION_SIZE EQU 30h
GEPI_PAYLOAD_OFFSET EQU 140h
GEPI_RECORD_SIZE EQU 40h
GEPI_HDR STRUCT 8
    magic DD ?
    version DW ?
    header_size DW ?
    section_count DD ?
    flags DD ?
    generation DQ ?
    total_file_size DQ ?
    directory_offset DQ ?
    first_payload_off DQ ?
    ramf_sha256 BYTE 32 DUP(?)
    container_sha256 BYTE 32 DUP(?)
    reserved BYTE 16 DUP(?)
GEPI_HDR ENDS
GEPI_SEC_DESC STRUCT 8
    section_id DD ?
    section_flags DD ?
    file_offset DQ ?
    byte_length DQ ?
    record_count DD ?
    record_stride DD ?
    reserved0 DQ ?
    reserved1 DQ ?
GEPI_SEC_DESC ENDS
.ERRNZ (SIZEOF GEPI_HDR)-80h
.ERRNZ (SIZEOF GEPI_SEC_DESC)-30h
ENDIF
