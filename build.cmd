@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"
if not defined VCToolsVersion call "A:\VS\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul || exit /b 1
for %%d in (out out\obj out\obj\fake out\obj\dll out\obj\app) do if not exist %%d mkdir %%d
set CF=/nologo /std:c++20 /EHsc /O2 /MT /W4 /WX /permissive- /utf-8 /DUNICODE /D_UNICODE /DNOMINMAX /DWIN32_LEAN_AND_MEAN /DUMDF_USING_NTSTATUS /FIntstatus.h /D_WIN32_WINNT=0x0A00 /guard:cf /Gy /MP
set LF=/link /guard:cf /DYNAMICBASE /NXCOMPAT /CETCOMPAT /OPT:REF /OPT:ICF /INCREMENTAL:NO
set BASE=src\core\cbor.cpp src\core\crypto.cpp src\core\store.cpp src\core\log.cpp
set PROV=src\core\unlock.cpp src\provider\credential.cpp src\provider\provider.cpp src\provider\logon_pack.cpp src\provider\icon.cpp

cl %CF% /Foout\obj\ /Feout\unit.exe tests\unit.cpp src\core\cbor.cpp src\core\crypto.cpp %LF% || exit /b 1
cl %CF% /Foout\obj\ /Feout\probe.exe tests\probe.cpp src\core\fido.cpp src\core\cbor.cpp src\core\crypto.cpp %LF% || exit /b 1
cl %CF% /Foout\obj\fake\ /Feout\sim.exe tests\sim.cpp tests\fido_fake.cpp %BASE% %PROV% %LF% || exit /b 1
cl %CF% /LD /Foout\obj\dll\ /Feout\PicoLogonProvider.dll src\provider\dll.cpp src\core\fido.cpp %BASE% %PROV% %LF% /DEF:src\provider\provider.def || exit /b 1
cl %CF% /Foout\obj\ /Feout\mkicon.exe tests\mkicon.cpp src\provider\icon.cpp %LF% || exit /b 1
out\mkicon.exe out\app.ico || exit /b 1
rc /nologo /foout\app.res src\app\app.rc || exit /b 1
set APP=src\app\main.cpp src\app\window.cpp src\app\binder.cpp src\app\agent.cpp src\core\unlock.cpp %BASE%
set AL=%LF% /SUBSYSTEM:WINDOWS /MANIFEST:EMBED /MANIFESTUAC:NO /MANIFESTINPUT:src\app\app.manifest
cl %CF% /Foout\obj\app\ /Feout\PicoLogon.exe %APP% src\core\fido.cpp out\app.res %AL% || exit /b 1
cl %CF% /DPICO_FAKE /Foout\obj\fake\ /Feout\ui_fake.exe %APP% tests\fido_fake.cpp out\app.res %AL% || exit /b 1
if "%1"=="notest" exit /b 0
out\unit.exe || exit /b 1
out\sim.exe || exit /b 1
