@echo off
setlocal
set EXE=F:\rawrxd\bin\genesis\genesis.exe

echo ========================================
echo  GR13-GR15: RAMF PERSISTENCE TESTS
echo ========================================

echo.
echo RP01: Empty-state save
"%EXE%" --save empty.ramf
echo EXIT=%ERRORLEVEL%

echo.
echo RP02: Empty-state load + verify
"%EXE%" --load empty.ramf --verify
echo EXIT=%ERRORLEVEL%

echo.
echo RP03: Populated-state save (learn corpus)
"%EXE%" --learn test_corpus.txt --save populated.ramf
echo EXIT=%ERRORLEVEL%

echo.
echo RP04: Populated-state load + verify + inspect + certify
"%EXE%" --load populated.ramf --verify --inspect --certify
echo EXIT=%ERRORLEVEL%

echo.
echo RP05: CRC64 known-answer (load populated, expect success)
"%EXE%" --load populated.ramf --verify
echo EXIT=%ERRORLEVEL%

echo.
echo ========================================
echo  DONE
echo ========================================
