@echo off
rem The Windows side of the Zed tasks (.zed/tasks.json): builds one program with scripts\build-windows.cmd, then runs it with the same
rem script the Linux tasks use (deploy\*.sh), through MSYS2's bash.
rem
rem     scripts\windows-task.cmd <release|reldebinfo|debug> <client|all-in-one>
setlocal

set "PROFILE=%~1"
set "WHAT=%~2"
if "%WHAT%"=="client" (
    set "PACKAGE=cryptiom-app"
    set "RUN=deploy/run-client.sh"
) else if "%WHAT%"=="all-in-one" (
    set "PACKAGE=cryptiom-all-in-one"
    set "RUN=deploy/all-in-one.sh"
) else (
    echo usage: scripts\windows-task.cmd ^<release^|reldebinfo^|debug^> ^<client^|all-in-one^>
    exit /b 2
)
if "%PROFILE%"=="release" (
    set "CARGO_PROFILE=--release"
) else if "%PROFILE%"=="reldebinfo" (
    set "CARGO_PROFILE=--profile reldebinfo"
) else if "%PROFILE%"=="debug" (
    set "CARGO_PROFILE="
) else (
    echo usage: scripts\windows-task.cmd ^<release^|reldebinfo^|debug^> ^<client^|all-in-one^>
    exit /b 2
)

call "%~dp0build-windows.cmd" build %CARGO_PROFILE% -p %PACKAGE%
if errorlevel 1 exit /b 1

rem The deploy scripts are bash. MSYS2's bash comes first on PATH: a bare `bash` on Windows can otherwise be WSL's. HOME is the Windows profile
rem folder, so their state goes where Linux keeps it (~/.cache/...), not into MSYS2's own home folder.
if not defined MSYS2_ROOT set "MSYS2_ROOT=C:\msys64"
set "PATH=%MSYS2_ROOT%\usr\bin;%PATH%"
set "HOME=%USERPROFILE%"
set "CRYPTIOM_PROFILE=%PROFILE%"
bash "%RUN%"
