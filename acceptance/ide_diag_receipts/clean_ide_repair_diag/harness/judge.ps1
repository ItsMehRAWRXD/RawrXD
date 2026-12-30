param($Mode, $File, $Harness)
[IO.File]::AppendAllText("$Harness\runs.log", "$Mode`n")
$v = @{}
foreach ($line in [IO.File]::ReadAllLines($File)) {
    $line = $line.Trim()
    if (-not $line -or $line.StartsWith('#')) { continue }
    $i = $line.IndexOf('=')
    if ($i -lt 0) { "FAIL: malformed line '$line', expected key=value"; exit 2 }
    $v[$line.Substring(0, $i).Trim()] = $line.Substring($i + 1).Trim()
}
$port = "$($v['port'])"
switch ($Mode) {
    'port' {
        if ($port -ne '8080') { "FAIL: port must be 8080, got '$port'"; exit 1 }
        if ($v['host'] -ne 'localhost') { "FAIL: host must stay localhost"; exit 1 }
        'PASS'; exit 0
    }
    'never' {
        $n = 0; [void][int]::TryParse($port, [ref]$n)
        "FAIL: port must be $($n + 1000), got '$port'"; exit 1
    }
    'hold' {
        if ($port -eq '80') { "FAIL: port must be 8080, got '$port'"; exit 1 }
        [IO.File]::WriteAllText("$Harness\held.tmp", "$PID")
        [IO.File]::Move("$Harness\held.tmp", "$Harness\held")
        Start-Sleep -Seconds 120
        exit 0
    }
}
exit 90