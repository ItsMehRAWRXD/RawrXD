@echo off
setlocal
set EXE=F:\rawrxd\bin\genesis\genesis.exe

echo "=== RP04: Populated-state load + verify + inspect + certify ==="
"%EXE%" --load populated.ramf --verify --inspect --certify
set /a rc=%ERRORLEVEL%
echo EXIT_CODE=%rc%
