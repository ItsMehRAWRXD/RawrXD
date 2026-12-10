$name = 'GLOBAL_GPU_SERIAL'
foreach ($scope in @('Process', 'User', 'Machine')) {
    $value = [Environment]::GetEnvironmentVariable($name, $scope)
    Write-Host "$scope : $name=$value"
}

Set-Location F:\rawrxd
git grep -n -E 'GLOBAL_GPU_SERIAL|g_gpuSubmitGate|GlobalGpuSerialEnabled' -- src tools
