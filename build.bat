@echo off
setlocal enabledelayedexpansion

call "D:\Windows\vs 2022\product\VC\Auxiliary\Build\vcvarsall.bat" x64

if not exist "bin" mkdir "bin"

cl.exe /nologo /O2 /EHsc /std:c++17 /W3 /I. /Isrc /Iimgui /Fo:bin\ /Fd:bin\ ^
    src/main.cpp src/ui/UI.cpp src/core/Il2CppDumper.cpp src/core/MemoryEngine.cpp src/core/BstkMem.cpp src/utils/OffsetScraper.cpp src/utils/DumpDecryptor.cpp src/utils/EmbeddedMapping.cpp ^
    imgui/imgui.cpp imgui/imgui_draw.cpp imgui/imgui_widgets.cpp imgui/imgui_tables.cpp ^
    imgui/imgui_impl_win32.cpp imgui/imgui_impl_dx11.cpp ^
    /link /OUT:bin\TenzoIl2cppDumper.exe d3d11.lib d3dcompiler.lib user32.lib gdi32.lib psapi.lib shell32.lib /SUBSYSTEM:WINDOWS

if %ERRORLEVEL% EQU 0 (
    echo Compilation succeeded! Output: bin\TenzoIl2cppDumper.exe
    del /Q *.obj 2>nul
) else (
    echo Compilation failed!
)
