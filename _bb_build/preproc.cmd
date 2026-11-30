@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
cd /d F:\rawrxd
cl /nologo /P /EHsc /std:c++20 /DNOMINMAX /D_CRT_SECURE_NO_WARNINGS /I src /I . /I tools /I src\deep2 /I src\deep2\modelgenie /I include /I C:\VulkanSDK\1.4.357.0\include /I 3rdparty\ggml\include /I 3rdparty\ggml\src tools\deep2_strata_chat.cpp /Fi:_bb_build\strata_pre.txt
exit /b %errorlevel%
