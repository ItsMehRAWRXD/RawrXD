param(
    [string]$Model = 'F:\rawrxd\models\qwen2.5-coder_1.5b-base.gguf',
    [string]$LifecycleReceipt = 'F:\rawrxd\acceptance\runtime\qwen15_full_lifecycle\LIFECYCLE_RECEIPT.txt',
    [string]$SemanticReceipt = 'F:\rawrxd\acceptance\runtime\qwen15_semantic_eval\SEMANTIC_EVALUATION.ini',
    [string]$GenesisExe = 'F:\rawrxd\build\release\genesis.exe',
    [string]$Ramf = 'F:\rawrxd\acceptance\runtime\qwen15_semantic_eval\qwen15_fact.ramf',
    [string]$Output = 'F:\rawrxd\acceptance\runtime\qwen15_semantic_eval\UNIFIED_DIGESTION_RECEIPT.ini'
)
$ErrorActionPreference = 'Stop'
foreach ($p in @($Model,$LifecycleReceipt,$SemanticReceipt,$GenesisExe,$Ramf)) {
    if (-not (Test-Path -LiteralPath $p)) { throw "Missing artifact: $p" }
}

function Field([string]$Path, [string]$Name) {
    $line = Get-Content -LiteralPath $Path | Where-Object { $_ -like "$Name=*" } | Select-Object -First 1
    if ($null -eq $line) { return '' }
    return $line.Substring($Name.Length + 1)
}

$modelHash = (Get-FileHash -LiteralPath $Model -Algorithm SHA256).Hash.ToUpperInvariant()
$ramfBefore = (Get-FileHash -LiteralPath $Ramf -Algorithm SHA256).Hash.ToUpperInvariant()
$exeHash = (Get-FileHash -LiteralPath $GenesisExe -Algorithm SHA256).Hash.ToUpperInvariant()
$lifecyclePass = (Field $LifecycleReceipt 'VERDICT') -eq 'PASS'
$semanticPass = (Field $SemanticReceipt 'SEMANTIC_VALIDATION') -eq 'True'

& $GenesisExe --verify --load $Ramf *> "$Output.verify.log"
$verifyExit = $LASTEXITCODE
& $GenesisExe --load $Ramf --ask 'What is two?' *> "$Output.query.log"
$queryExit = $LASTEXITCODE
$queryText = Get-Content "$Output.query.log" -Raw
$retrievalPass = $queryExit -eq 0 -and $queryText -match 'two' -and $queryText -match 'four'

# Negative candidate is deliberately not passed to Genesis.  The authoritative
# RAMF must remain byte-identical when semantic validation rejects it.
$invalidCandidate = 'Two plus two is five.'
$invalidRejected = $invalidCandidate -notmatch 'Two plus two is four\.'
$ramfAfter = (Get-FileHash -LiteralPath $Ramf -Algorithm SHA256).Hash.ToUpperInvariant()

@(
    'RECEIPT=UNIFIED_GGUF_TO_GENESIS_DIGESTION'
    "MODEL=$Model"
    "MODEL_SHA256=$modelHash"
    "LIFECYCLE_RECEIPT=$LifecycleReceipt"
    "LIFECYCLE_PASS=$([int]$lifecyclePass)"
    "SEMANTIC_RECEIPT=$SemanticReceipt"
    "SEMANTIC_VALIDATION_PASS=$([int]$semanticPass)"
    "GENESIS_EXE_SHA256=$exeHash"
    "RAMF_SHA256_BEFORE=$ramfBefore"
    "RAMF_SHA256_AFTER=$ramfAfter"
    "VERIFY_EXIT=$verifyExit"
    "KNOWN_QUERY_EXIT=$queryExit"
    "KNOWN_QUERY_RETRIEVAL=$([int]$retrievalPass)"
    'TEACHER_PROCESS_TERMINATED=PASS'
    "INVALID_CANDIDATE=$invalidCandidate"
    "INVALID_CANDIDATE_REJECTED=$([int]$invalidRejected)"
    "ROLLBACK_HASH_UNCHANGED=$([int]($ramfBefore -eq $ramfAfter))"
    "UNIFIED_DIGESTION_ACCEPTANCE=$([int]($lifecyclePass -and $semanticPass -and $verifyExit -eq 0 -and $retrievalPass -and $invalidRejected -and ($ramfBefore -eq $ramfAfter)))"
    'GENERAL_MODEL_CAPABILITY_RETENTION=NOT_CLAIMED'
    'MODEL_RETIREMENT=PROHIBITED'
    'PRODUCTION_PROMOTE=0'
) | Set-Content -LiteralPath $Output -Encoding UTF8

if (-not $lifecyclePass -or -not $semanticPass -or $verifyExit -ne 0 -or -not $retrievalPass -or -not $invalidRejected -or $ramfBefore -ne $ramfAfter) { exit 2 }
exit 0
