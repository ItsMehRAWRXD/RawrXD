; ==============================================================================
; rawr_pe_writer.asm
; PE32+ Executable Writer — forward declarations only.
;
; B17.02/B17.03: RawrPe_BuildExe64 is implemented canonically in
; rawr_native_toolchain_unified.asm. This file includes the shared ABI header
; and declares the symbol as external; no duplicate definition is emitted.
; ==============================================================================

OPTION CASEMAP:NONE

INCLUDE rawr_native_toolchain_abi.inc

; RawrPe_BuildExe64 is EXTERNDEF'd in rawr_native_toolchain_abi.inc.
; Canonical implementation: rawr_native_toolchain_unified.asm.

end
