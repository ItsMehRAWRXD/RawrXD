@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
cd /d F:\rawrxd\.worktrees\residency
cmake --build build-residency --target deep2_strata_chat deep2_engine_lib >>build-residency_cfg.log 2>&1
exit /b %errorlevel%
