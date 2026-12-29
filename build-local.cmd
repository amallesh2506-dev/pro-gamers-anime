@echo off
cd /d "%~dp0"
set "CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%CSC%" set "CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe"
if not exist "%CSC%" (
  echo The .NET Framework compiler was not found.
  pause
  exit /b 1
)
"%CSC%" /nologo /target:winexe /out:ProGamersAnimeLocal.exe /reference:System.Windows.Forms.dll /reference:System.Drawing.dll /reference:System.Web.Extensions.dll LocalApp.cs
if errorlevel 1 (
  echo Build failed.
  pause
  exit /b 1
)
echo Build complete. Configure .env, then open ProGamersAnimeLocal.exe.
pause

