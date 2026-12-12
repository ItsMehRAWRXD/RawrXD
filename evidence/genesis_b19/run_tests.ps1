$exe = 'F:\rawrxd\bin\genesis\genesis.exe'
$evidence = 'F:\rawrxd\evidence\genesis_b19'
$tests = @(
    @{ Name = 'no_args'; Args = $null },
    @{ Name = 'help'; Args = @('--help') },
    @{ Name = 'verify'; Args = @('--verify') },
    @{ Name = 'inspect'; Args = @('--inspect') },
    @{ Name = 'certify'; Args = @('--certify') }
)

$results = foreach ($case in $tests) {
    $stdout = Join-Path $evidence "$($case.Name)_final.stdout.txt"
    $stderr = Join-Path $evidence "$($case.Name)_final.stderr.txt"
    
    if ($case.Args -eq $null) {
        $p = Start-Process -FilePath $exe -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru -NoNewWindow
    } else {
        $p = Start-Process -FilePath $exe -ArgumentList $case.Args -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru -NoNewWindow
    }
    $exited = $p.WaitForExit(30000)
    if (-not $exited) { $p.Kill(); $p.WaitForExit() }
    $ec = $p.ExitCode
    
    [PSCustomObject]@{
        Case = $case.Name
        ExitCode = $ec
        StdoutBytes = (Get-Item $stdout).Length
        StderrBytes = (Get-Item $stderr).Length
    }
}

$results | Format-Table -AutoSize
$results | ConvertTo-Json -Depth 4 | Set-Content "$evidence\cli_final_results.json"
