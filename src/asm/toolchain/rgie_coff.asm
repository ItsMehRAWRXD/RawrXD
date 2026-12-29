; ==============================================================================
; rgie_coff.asm
; COFF object builder — forward declarations only.
;
; B17.02/B17.03: RawrCoff_BuildMinimalObject is implemented canonically in
; rawr_native_toolchain_unified.asm. This file includes the shared ABI header
; and declares the symbol as external; no duplicate definition is emitted.
; ==============================================================================

OPTION CASEMAP:NONE

INCLUDE rawr_native_toolchain_abi.inc

; RawrCoff_BuildMinimalObject is EXTERNDEF'd in rawr_native_toolchain_abi.inc.
; Canonical implementation: rawr_native_toolchain_unified.asm.

end
