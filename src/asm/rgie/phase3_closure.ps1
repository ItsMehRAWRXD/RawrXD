# Phase 3 Closure - PowerShell Version
# Reconciles exports, splits rgie.inc, generates layout probe, normalizes modules

$ErrorActionPreference = "Stop"

$RGIE_DIR  = "F:\rawrxd\src\asm\rgie"
$RAMF_DLL  = "F:\rawrxd\ramf_build\ramf_proto.dll"
$INC_FILE  = "$RGIE_DIR\rgie.inc"
$TYPES_FILE = "$RGIE_DIR\rgie_types.inc"
$EXPORTS_FILE = "$RGIE_DIR\rgie_exports.inc"
$PROBE_ASM = "$RGIE_DIR\rgie_layout_probe.asm"

Write-Host "=== [RG-00] Auditing DLL Exports ==="
if (-not (Test-Path $RAMF_DLL)) {
    Write-Host "[SKIP] $RAMF_DLL not found"
    $export_report = @{status="SKIPPED"; reason="$RAMF_DLL not found"}
} else {
    $dumpbin = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\dumpbin.exe"
    $res = & $dumpbin /exports "F:\rawrxd\ramf_build\ramf_proto.dll" 2>&1
    $exports = @()
    $in_table = $false
    foreach ($line in $res) {
        if ($line -like "*ordinal hint RVA*") {
            $in_table = $true
            continue
        }
        if ($in_table) {
            if (-not $line.Trim()) {
                if ($exports.Count -gt 0) { break }
                continue
            }
            $parts = $line.Split(" ", [StringSplitOptions]::RemoveEmptyEntries)
            if ($parts.Count -ge 4 -and $parts[0] -match "^\d+$") {
                $exports += $parts[3]
            }
        }
    }
    $has_dllmain = $exports -contains "DllMain"
    $export_report = @{
        dll_path = "F:\rawrxd\ramf_build\ramf_proto.dll"
        actual_export_count = $exports.Count
        dllmain_in_export_table = $has_dllmain
        reconciliation_note = if (-not $has_dllmain -and $exports.Count -eq 37) {
            "DllMain is the PE AddressOfEntryPoint, not an EAT export; 19 Genesis + 15 Curriculum + 3 RAMF = 37 exports."
        } else {
            "Count=$($exports.Count), DllMainExported=$has_dllmain"
        }
        exports = $exports
    }
    Write-Host "[OK] Export audit: $($export_report.actual_export_count) exports, DllMain in EAT: $has_dllmain"
    $export_report | ConvertTo-Json | Out-File "$RGIE_DIR\phase3_export_audit.json" -Encoding utf8

# RG-01..RG-04: Split rgie.inc
Write-Host "`n=== [RG-01..RG-04] Splitting rgie.inc ==="
if (-not (Test-Path $INC_FILE)) {
    throw "Missing $INC_FILE"
}

$rawLines = Get-Content $INC_FILE -Encoding UTF8
$seen_equ = @{}
$seen_ext = @{}
$struct_names = @()

$types_out = @(
    "; RG-01: Shared types, constants, and structures"
    "IFNDEF RGIE_TYPES_INC"
    "RGIE_TYPES_INC EQU 1"
    ""
)
$exports_out = @(
    "; RG-02: Deduplicated EXTERNDEF declarations"
    "IFNDEF RGIE_EXPORTS_INC"
    "RGIE_EXPORTS_INC EQU 1"
    ""
)

$ext_pat = [regex]"^\s*(?:EXTERN|EXTERNDEF)\s+([A-Za-z_@$?][A-Za-z0-9_@$?]*)\s*:\s*(\S+)"
$equ_pat = [regex]"^\s*([A-Za-z_@$?][A-Za-z0-9_@$?]*)\s+(?:EQU|=)\s+(.+)$"
$struct_pat = [regex]"^\s*([A-Za-z_@$?][A-Za-z0-9_@$?]*)\s+STRUCT\b"

foreach ($line in $rawLines) {
    $s = $line.Trim()
    if (-not $s -or $s.StartsWith(";")) { continue }
    if ($s -match "^(?:IFNDEF|IFDEF|ENDIF)\s+RGIE_INC\b") { continue }

    $m_ext = $ext_pat.Match($s)
    if ($m_ext.Success) {
        $sym = $m_ext.Groups[1].Value
        $typ = $m_ext.Groups[2].Value
        $key = $sym.ToLower()
        if (-not $seen_ext.Contains($key)) {
            $seen_ext.Add($key)
            $exports_out += "EXTERNDEF ${sym}:$typ"
        }
        continue
    }

    $m_equ = $equ_pat.Match($s)
    if ($m_equ.Success) {
        $sym = $m_equ.Groups[1].Value
        $key = $sym.ToLower()
        if ($key -in $seen_equ) { continue }
        $seen_equ.Add($key)
        $types_out += $line
        continue
    }

    $m_st = $struct_pat.Match($s)
    if ($m_st.Success) {
        $struct_names += $m_st.Groups[1].Value
    }

    $types_out += $line
}

$types_out += "", "ENDIF ; RGIE_TYPES_INC"
$exports_out += "", "ENDIF ; RGIE_EXPORTS_INC"

$TYPES_FILE = "F:\rawrxd\src\asm\rgie\rgie_types.inc"
$EXPORTS_FILE = "F:\rawrxd\src\asm\rgie\rgie_exports.inc"

Set-Content -Path $TYPES_FILE -Value ($types_out -join "`r`n") -Encoding ASCII
Set-Content -Path $EXPORTS_FILE -Value ($exports_out -join "`r`n") -Encoding ASCII
Write-Host "[OK] Wrote $($TYPES_FILE) and $($EXPORTS_FILE)"

# RG-05: Generate layout probe
$PROBE_ASM = "F:\rawrxd\src\asm\rgie\rgie_layout_probe.asm"
$lines = @(
    "OPTION CASEMAP:NONE"
    "include rgie_types.inc"
    ""
    ".CODE"
    "PUBLIC RgieGetStructSize"
    "; RCX = struct index -> RAX = SIZEOF struct (or 0 if invalid)"
    "RgieGetStructSize PROC"
)
foreach ($idx_name in $struct_names) {
    $lines += @(
        "    cmp rcx, $idx"
        "    jne @F"
        "    mov rax, SIZEOF $idx_name"
        "    ret"
        "@@:"
    )
}
$lines += @(
    "    xor eax, eax"
    "    ret"
    "RgieGetStructSize ENDP"
    "END"
)
Set-Content -Path $PROBE_ASM -Value ($lines -join "`r`n") -Encoding ASCII
Write-Host "[OK] Generated layout probe: $PROBE_ASM"

# Normalize modules: fix includes and ensure END
$patched = 0
$asmFiles = Get-ChildItem -Path $RGIE_DIR -Filter "*.asm" | Sort-Object Name
foreach ($asm in $asmFiles) {
    if ($asm.Name -ilike "rgie_core.asm" -or $asm.Name -ilike "rgie_layout_probe.asm") { continue }
    $text = $asm.GetContent()
    $text = [regex]::Replace($text, "(?im)^\s*include\s+rgie\.inc\s*$", "include rgie_types.inc`ninclude rgie_exports.inc")
    $lines = $text.Split([Environment]::NewLine) | ForEach-Object { $_.TrimEnd() }
    while ($lines.Count -gt 0 -and -not $lines[-1]) { $lines = $lines[0..($lines.Count-2)] }
    if (-not $lines -or $lines[-1].Trim().ToUpper() -ne "END") {
        $lines += "END"
    }
    Set-Content -Path $asm.FullName -Value ($lines -join "`r`n") -Encoding UTF8
    $patched++
}
Write-Host "[OK] Patched $patched_count ASM files"

# Summary
$summary = @{
    export_audit = $export_report
    detected_structs = $struct_names
    patched_asm_files = $patched
}
$summary | ConvertTo-Json -Depth 5 | Out-File "$RGIE_DIR\phase3_reconcile_report.json" -Encoding utf8
Write-Host "`nPhase 3 Closure Complete. Summary written to phase3_reconcile_report.json"