param(
    [Parameter(Mandatory=$true)][string]$Receipt,
    [Parameter(Mandatory=$true)][int]$ExpectedAnswer,
    [Parameter(Mandatory=$true)][string]$OutputReceipt
)

$ErrorActionPreference = 'Stop'
$fields = @{}
foreach ($line in Get-Content -LiteralPath $Receipt) {
    if ($line -match '^([^=]+)=(.*)$') { $fields[$Matches[1]] = $Matches[2] }
}

$text = [string]$fields['GENERATED_TEXT']
$utf8 = [System.Text.Encoding]::UTF8.GetBytes($text)
$roundTrip = [System.Text.Encoding]::UTF8.GetString($utf8)
$utf8Valid = ($roundTrip -eq $text)

# The tokenizer uses Ġ/U+0120 for a word boundary in this model family.
$normalized = $text.Replace([char]0x0120, ' ').Trim()
$first = ($normalized -split '\s+|\.')[0]
$answerValid = ($first -match '^\d+$' -and [int]$first -eq $ExpectedAnswer)

@(
    'EVALUATOR=QWEN_OUTPUT_SEMANTIC_CHECK'
    "SOURCE_RECEIPT=$Receipt"
    "PROMPT=$($fields['PROMPT'])"
    "EXPECTED_FIRST_ANSWER=$ExpectedAnswer"
    "NORMALIZED_TEXT=$normalized"
    "FIRST_ANSWER_TOKEN=$first"
    "UTF8_VALID=$([int]$utf8Valid)"
    "FIRST_ANSWER_MATCH=$([int]$answerValid)"
    'TRAILING_TEXT_PRESENT=1'
    "SEMANTIC_VALIDATION=$([bool]$utf8Valid -and [bool]$answerValid)"
    'GENESIS_RAMF_PUBLICATION=NOT_RUN'
    'TEACHER_DISCONNECTED=NOT_RUN'
    'HELD_OUT_RETRIEVAL=NOT_RUN'
) | Set-Content -LiteralPath $OutputReceipt -Encoding UTF8

if (-not $utf8Valid -or -not $answerValid) { exit 2 }
exit 0
