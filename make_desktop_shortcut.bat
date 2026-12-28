@echo off
title Create Omnius Maxivisor desktop shortcut
powershell -NoProfile -Command "$s=(New-Object -ComObject WScript.Shell).CreateShortcut([Environment]::GetFolderPath('Desktop')+'\Omnius Maxivisor.lnk'); $s.TargetPath='%~dp0start_maxivisor.bat'; $s.WorkingDirectory='%~dp0'; $s.IconLocation='%~dp0maxivisor.ico'; $s.Description='Omnius Maxivisor'; $s.Save()"
echo Desktop shortcut "Omnius Maxivisor" created with its own icon.
pause
