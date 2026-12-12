@echo off
setlocal
set EXE=F:\rawrxd\bin\genesis\genesis.exe
set CORPUS=F:\rawrxd\test_corpus.txt
set RAMF=F:\rawrxd\bin\genesis\populated.ramf

echo ========================================
echo  RP03: Populated-state learning and save
echo ========================================
echo Corpus: %CORPUS%
echo RAMF:   %RAMF%

"%EXE%" --learn %CORPUS% --save %RAMF
set /a learnExit=%ERRORLEVEL%
echo LEARN_EXIT=%learnExit%

if %learnExit% neq 0 (
    echo LEARN_OR_SAVE_FAILED
    exit /b %learnExit%
)

if not exist %RAMF% (
    echo RAMF_NOT_PRODUCED
    exit /b 1
)

echo.
echo ========================================
echo  RAMF PRODUCED
echo ========================================
