param([string]$Executable = (Join-Path $PSScriptRoot '..\rawr.exe'))
$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $Executable)) { throw "rawr.exe not found: $Executable" }
$out = & $Executable run genesis 'What is a compiler?' 2>&1
$exit = $LASTEXITCODE
Write-Output "RAWR_ENTRY=$([int]($exit -ne 2))"
Write-Output "COMMAND_RUN=$([int]($exit -eq 0))"
Write-Output "STDOUT_NONEMPTY=$([int](-not [string]::IsNullOrWhiteSpace(($out -join ''))))"
Write-Output "PROCESS_EXIT=$exit"
if ($exit -ne 0) { exit $exit }
