@echo off
rem Runs cargo on Windows with what the client's build needs on PATH, then passes every argument to cargo:
rem
rem     scripts\build-windows.cmd build --release -p cryptiom-app
rem     scripts\build-windows.cmd build --release -p cryptiom-all-in-one
rem
rem FFmpeg (and dav1d before it) is built from source with MSVC, which needs:
rem   * Visual Studio 2022 (or newer) with "Desktop development with C++"; found with vswhere.
rem   * MSYS2 (winget install MSYS2.MSYS2), with: pacman -S make diffutils pkgconf mingw-w64-x86_64-pkgconf mingw-w64-x86_64-nasm
rem     Set MSYS2_ROOT if it is not in C:\msys64.
rem   * meson (python -m pip install --user meson), ninja, git, CMake, clang (the engine), and the Vulkan SDK (VULKAN_SDK set by its installer).
rem The server alone (cryptiom-all-in-one) needs none of that; a plain `cargo build` works for it.
setlocal

if not defined MSYS2_ROOT set "MSYS2_ROOT=C:\msys64"
if not exist "%MSYS2_ROOT%\usr\bin\make.exe" (
    echo MSYS2 with make was not found in %MSYS2_ROOT%. Install MSYS2 and run: pacman -S make diffutils pkgconf mingw-w64-x86_64-pkgconf mingw-w64-x86_64-nasm
    exit /b 1
)

set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
set "VSINSTALL="
for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSINSTALL=%%i"
if not defined VSINSTALL (
    echo Visual Studio with the C++ tools was not found. Install "Desktop development with C++".
    exit /b 1
)

rem MSYS2 goes first and vcvars64 then puts MSVC's tools in front of it: MSYS2's coreutils has a link.exe of its own, which must not shadow MSVC's linker.
rem mingw64\bin comes before usr\bin for its pkg-config, which understands Windows paths and ';'-separated PKG_CONFIG_PATH (build.rs sets one).
set "PATH=%MSYS2_ROOT%\mingw64\bin;%MSYS2_ROOT%\usr\bin;%PATH%"
call "%VSINSTALL%\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 (
    echo vcvars64.bat failed.
    exit /b 1
)

rem meson installed with `pip install --user` lands in Python's per-user scripts folder, which is not on PATH by default.
for /f "usebackq delims=" %%i in (`python -c "import sysconfig; print(sysconfig.get_path('scripts', 'nt_user'))" 2^>nul`) do set "PATH=%PATH%;%%i"

rem FFmpeg's Vulkan support (AV1 on the graphics card) needs only the Vulkan headers to build.
if defined VULKAN_SDK set "INCLUDE=%INCLUDE%;%VULKAN_SDK%\Include"

rem vcvars64 puts the Windows SDK's rc.exe on PATH, and CMake then picks it as the resource compiler for SturdyEngine's dependencies.
rem The engine compiles with GNU-style clang, whose preprocessed .rc files rc.exe rejects (it hung there); llvm-rc, next to clang, is
rem the one that goes with it. This also gives the engine a build folder of its own in its store, apart from builds made without this script.
set "STURDY_RS_CMAKE_ARGS=-DCMAKE_RC_COMPILER=llvm-rc %STURDY_RS_CMAKE_ARGS%"

cargo %*
