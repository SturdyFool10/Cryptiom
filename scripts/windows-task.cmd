@echo off
rem The Windows side of the Zed tasks and debug scenarios (.zed/tasks.json, .zed/debug.json). Builds one program with scripts\build-windows.cmd,
rem then either runs it with the same script the Linux tasks use (deploy\*.sh, through MSYS2's bash), or only gets it ready for the debugger.
rem
rem     scripts\windows-task.cmd run   <release|reldebinfo|debug> <client|all-in-one>
rem     scripts\windows-task.cmd build <release|reldebinfo|debug> <client|all-in-one>
rem     scripts\windows-task.cmd clean
rem
rem `build` also makes the folder a debug session runs in: target\zed-debug\client (the engine writes its caches into the working folder, which
rem must not be a crate folder) or target\zed-debug\all-in-one (the server's config and its data, apart from the one `run` uses).
setlocal

set "MODE=%~1"
if "%MODE%"=="clean" goto clean
set "PROFILE=%~2"
set "WHAT=%~3"
if not "%MODE%"=="run" if not "%MODE%"=="build" goto usage
if "%WHAT%"=="client" (
    set "PACKAGE=app"
    set "EXE=cryptiom-app"
    set "RUN=deploy/run-client.sh"
) else if "%WHAT%"=="all-in-one" (
    set "PACKAGE=all-in-one"
    set "EXE=cryptiom-all-in-one"
    set "RUN=deploy/all-in-one.sh"
) else (
    goto usage
)
if "%PROFILE%"=="release" (
    set "CARGO_PROFILE=--release"
) else if "%PROFILE%"=="reldebinfo" (
    set "CARGO_PROFILE=--profile reldebinfo"
) else if "%PROFILE%"=="debug" (
    set "CARGO_PROFILE="
) else (
    goto usage
)

call "%~dp0build-windows.cmd" build %CARGO_PROFILE% -p %PACKAGE%
if errorlevel 1 exit /b 1

rem Say where the program was put (the build uses CARGO_TARGET_DIR if it is set, else target\ here).
set "OUT=%CARGO_TARGET_DIR%"
if not defined OUT set "OUT=%CD%\target"
echo ==^> Built: %OUT%\%PROFILE%\%EXE%.exe

if "%MODE%"=="build" (
    if not exist "target\zed-debug\%WHAT%" mkdir "target\zed-debug\%WHAT%"
    if "%WHAT%"=="all-in-one" if not exist "target\zed-debug\all-in-one\all-in-one.toml" copy /y "deploy\examples\dev.toml" "target\zed-debug\all-in-one\all-in-one.toml" >nul
    exit /b 0
)

rem The deploy scripts are bash. MSYS2's bash comes first on PATH: a bare `bash` on Windows can otherwise be WSL's. HOME is the Windows profile
rem folder, so their state goes where Linux keeps it (~/.cache/...), not into MSYS2's own home folder.
if not defined MSYS2_ROOT set "MSYS2_ROOT=C:\msys64"
set "PATH=%MSYS2_ROOT%\usr\bin;%PATH%"
set "HOME=%USERPROFILE%"
set "CRYPTIOM_PROFILE=%PROFILE%"
bash "%RUN%"
exit /b

:clean
rem Everything the builds made: the build folder (CARGO_TARGET_DIR if it is set, else target\ here). The next build makes it all again, the engine and FFmpeg included.
set "OUT=%CARGO_TARGET_DIR%"
if not defined OUT set "OUT=%CD%\target"
if exist "%OUT%" rmdir /s /q "%OUT%"
echo ==^> Cleared: %OUT%
exit /b 0

:usage
echo usage: scripts\windows-task.cmd ^<run^|build^> ^<release^|reldebinfo^|debug^> ^<client^|all-in-one^>
echo        scripts\windows-task.cmd clean
exit /b 2
