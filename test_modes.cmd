@echo off
setlocal
set EXE=F:\rawrxd\bin\genesis\genesis.exe

echo ========================================
echo  CLI EXIT CODE TESTS
echo ========================================

echo --- no-arg ---
"%EXE%"
set /a rc1=%ERRORLEVEL%
echo EXIT_NOARG=%rc1%

echo --- --verify ---
"%EXE%" --verify
set /a rc2=%ERRORLEVEL%
echo EXIT_VERIFY=%rc2%

echo --- --inspect ---
"%EXE%" --inspect
set /a rc3=%ERRORLEVEL%
echo EXIT_INSPECT=%rc3%

echo --- --certify ---
"%EXE%" --certify
set /a rc4=%ERRORLEVEL%
echo EXIT_CERTIFY=%rc4%

echo --- --help ---
"%EXE%" --help
set /a rc5=%ERRORLEVEL%
echo EXIT_HELP=%rc5%

echo ========================================
echo  RESULTS
echo ========================================
echo no-arg=%rc1% verify=%rc2% inspect=%rc3% certify=%rc4% help=%rc5%
