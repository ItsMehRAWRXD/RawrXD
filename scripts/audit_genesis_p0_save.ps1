[CmdletBinding()]
param(
    [string]$Source,
    [string]$Receipt
)

$ErrorActionPreference = 'Stop'
$scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $Source) { $Source = Join-Path $scriptRoot '..\src\asm\genesis\genesis_persist.asm' }
if (-not $Receipt) { $Receipt = Join-Path $scriptRoot '..\acceptance\runtime\p0_save_hardening\P0_STATIC_AUDIT.ini' }
$text = Get-Content -LiteralPath $Source -Raw
$saveText = [regex]::Match($text, '(?s)Genesis_Save PROC FRAME(.*?)Genesis_Save ENDP').Groups[1].Value
if (-not $saveText) { throw 'Genesis_Save body not found' }

$checks = [ordered]@{
    SOURCE_PRESENT = (Test-Path -LiteralPath $Source)
    CLEANUP_INIT_BEFORE_NULL_GUARDS = ($saveText.IndexOf('mov     QWORD PTR [rsp + 0148h], 0') -lt $saveText.IndexOf('test    rcx, rcx'))
    DWORD_WRITE_REQUEST = ($saveText -match 'mov\s+r8d, DWORD PTR \[rsp \+ 0150h\]')
    DWORD_WRITE_COUNT = ($saveText -match 'mov\s+eax, DWORD PTR \[rsp \+ 0028h\]')
    EXPLICIT_IMAGE_LIMIT = ($saveText -match 'mov\s+rdx, 0FFFFFFFFh\s+cmp\s+rax, rdx')
    CAPTURED_IMAGE_CRC = ($saveText -match 'mov\s+rcx, \[rsp \+ 0148h\]\s+add\s+rcx, QWORD PTR \[rdi \+ 08h\]')
    COLLISION_SAFE_TEMP = ($saveText -match 'CREATE_NEW')
    FLUSH_RESULT_CHECKED = ($saveText -match 'call\s+FlushFileBuffers\s+test\s+eax, eax')
    ERROR_PRESERVED_CLEANUP = ($saveText -match 'Preserve the original status across VirtualFree')
}

$failed = @($checks.GetEnumerator() | Where-Object { -not $_.Value })
$lines = @('[GENESIS_P0_STATIC_SAVE_AUDIT]')
$checks.GetEnumerator() | ForEach-Object { $lines += ('{0}={1}' -f $_.Key, $(if ($_.Value) { 'PASS' } else { 'FAIL' })) }
$lines += "SOURCE=$Source"
$lines += "FAILED_COUNT=$($failed.Count)"
$lines += 'CERTIFICATION=HELD'
$lines += 'PRODUCTION_PROMOTE=0'
$lines += 'MODEL_RETIREMENT=PROHIBITED'
[IO.File]::WriteAllLines($Receipt, $lines)

$lines | ForEach-Object { Write-Output $_ }
if ($failed.Count) { exit 1 }
