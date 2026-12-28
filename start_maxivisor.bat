@echo off
title Omnius Maxivisor (local) - http://127.0.0.1:8791
color 0E
cd /d "%~dp0"
echo Starting Omnius Maxivisor local prototype...
echo Open http://127.0.0.1:8791 in your browser.
echo Testing only - mock signatures - do not expose to the internet.
echo.
rem Prefer embedded Pythons first: bare "python" may be the
rem Microsoft Store shortcut stub, not real Python.
if exist "C:\ComfyUI\ComfyUI_windows_portable\python_embeded\python.exe" (
  "C:\ComfyUI\ComfyUI_windows_portable\python_embeded\python.exe" maxivisor.py
  goto :done
)
if exist "C:\ComfyUI\python_embeded\python.exe" (
  "C:\ComfyUI\python_embeded\python.exe" maxivisor.py
  goto :done
)
if exist "C:\ACE-Step-1.5\python_embedded\python.exe" (
  "C:\ACE-Step-1.5\python_embedded\python.exe" maxivisor.py
  goto :done
)
if exist "C:\Ace-Step-1.5.7\python_embedded\python.exe" (
  "C:\Ace-Step-1.5.7\python_embedded\python.exe" maxivisor.py
  goto :done
)
if exist "C:\Ace-Step-1.5.7\ACE-Step-1.5\python_embedded\python.exe" (
  "C:\Ace-Step-1.5.7\ACE-Step-1.5\python_embedded\python.exe" maxivisor.py
  goto :done
)
where py >nul 2>nul
if %errorlevel%==0 (
  py -3 maxivisor.py
  goto :done
)
echo.
echo ERROR: Maxivisor could not find a real Python on this computer.
echo Install Python 3 from https://www.python.org/downloads/
echo and tick "Add python.exe to PATH", then run this again.
pause
exit /b 1
:done
echo.
echo Maxivisor stopped.
pause
