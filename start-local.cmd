@echo off
setlocal
cd /d "%~dp0"
if not exist "backend\.venv\Scripts\python.exe" (
  echo Missing Python environment. See README.md: Windows localhost.
  exit /b 1
)
if not exist "backend\var\local-ui\index.html" goto build
if /i "%~1"=="--rebuild" goto build
goto run
:build
set "VITE_API_BASE_URL=/api/v1"
set "VITE_DEMO_MODE=false"
pushd frontend
call npm.cmd run build -- --outDir ../backend/var/local-ui --emptyOutDir
if errorlevel 1 (
  popd
  exit /b 1
)
popd
:run
cd backend
if /i "%~1"=="--rebuild" shift
".venv\Scripts\python.exe" local.py %1 %2
exit /b %errorlevel%
