@echo off
setlocal EnableExtensions EnableDelayedExpansion
title HorizonChat Launcher

:: Resolve project root directory (handles launching from a Desktop shortcut)
set "PROJECT_ROOT=%~dp0"
if "%PROJECT_ROOT:~-1%"=="\" set "PROJECT_ROOT=%PROJECT_ROOT:~0,-1%"
cd /d "%PROJECT_ROOT%"

set "BACKEND_PORT=8000"
set "FRONTEND_PORT=5173"
set "BACKEND_URL=http://127.0.0.1:%BACKEND_PORT%"
set "FRONTEND_URL=http://localhost:%FRONTEND_PORT%"
set "VENV_PYTHON=%PROJECT_ROOT%\backend\.venv\Scripts\python.exe"
set "BACKEND_MAIN=%PROJECT_ROOT%\backend\main.py"
set "FRONTEND_DIR=%PROJECT_ROOT%\frontend"

echo ======================================================================
echo   HorizonChat One-Click Launcher (FastAPI Backend + Vite Frontend)
echo ======================================================================
echo   Project Root : "%PROJECT_ROOT%"
echo.

:: ----------------------------------------------------------------------
:: 1. Pre-flight Environment & Structure Checks
:: ----------------------------------------------------------------------
if not exist "%VENV_PYTHON%" (
    echo [ERROR] Python virtual environment executable not found:
    echo         "%VENV_PYTHON%"
    echo         Please ensure the existing virtual environment in backend\.venv is intact.
    echo.
    pause
    exit /b 1
)

if not exist "%BACKEND_MAIN%" (
    echo [ERROR] Backend entry point not found:
    echo         "%BACKEND_MAIN%"
    echo.
    pause
    exit /b 1
)

if not exist "%FRONTEND_DIR%\package.json" (
    echo [ERROR] Frontend package.json not found:
    echo         "%FRONTEND_DIR%\package.json"
    echo.
    pause
    exit /b 1
)

if not exist "%FRONTEND_DIR%\node_modules" (
    echo [ERROR] Frontend dependencies not found:
    echo         "%FRONTEND_DIR%\node_modules"
    echo.
    pause
    exit /b 1
)

where npm.cmd >nul 2>&1
if errorlevel 1 (
    echo [ERROR] "npm.cmd" was not found in your system PATH.
    echo         Please ensure Node.js is installed and on your PATH.
    echo.
    pause
    exit /b 1
)

:: ----------------------------------------------------------------------
:: 2. Start FastAPI Backend (or skip if already listening on port 8000)
:: ----------------------------------------------------------------------
set "BACKEND_RUNNING=0"
netstat -ano | findstr /R /C:":%BACKEND_PORT% .*LISTENING" >nul 2>&1
if not errorlevel 1 set "BACKEND_RUNNING=1"

if "%BACKEND_RUNNING%"=="1" (
    echo [INFO] Port %BACKEND_PORT% is already in use. Skipping duplicate backend launch.
) else (
    echo [1/2] Starting FastAPI Backend in a separate terminal window...
    start "HorizonChat Backend (FastAPI :%BACKEND_PORT%)" cmd /k "cd /d "%PROJECT_ROOT%" && echo [HorizonChat Backend] Starting Uvicorn on %BACKEND_URL% ... && "%VENV_PYTHON%" -m uvicorn backend.main:app --host 127.0.0.1 --port %BACKEND_PORT% || (echo. & echo [ERROR] HorizonChat Backend exited with an error. & pause)"
)

:: Wait up to 15 seconds for Backend /api/health to respond
echo       Waiting for backend health check (%BACKEND_URL%/api/health)...
powershell -NoProfile -Command "$ok = $false; for ($i = 0; $i -lt 30; $i++) { try { $r = Invoke-WebRequest -Uri '%BACKEND_URL%/api/health' -UseBasicParsing -TimeoutSec 2 -ErrorAction Stop; if ($r.StatusCode -eq 200) { $ok = $true; break } } catch {}; Start-Sleep -Milliseconds 500 }; if ($ok) { exit 0 } else { exit 1 }"
if errorlevel 1 (
    echo.
    echo [ERROR] FastAPI Backend did not respond at %BACKEND_URL%/api/health within 15 seconds.
    echo         Check the "HorizonChat Backend" terminal window for detailed logs.
    echo.
    pause
    exit /b 1
)
echo       [OK] FastAPI Backend is online at %BACKEND_URL%

:: ----------------------------------------------------------------------
:: 3. Start Vite Frontend (or skip if already listening on port 5173)
:: ----------------------------------------------------------------------
echo.
set "FRONTEND_RUNNING=0"
netstat -ano | findstr /R /C:":%FRONTEND_PORT% .*LISTENING" >nul 2>&1
if not errorlevel 1 set "FRONTEND_RUNNING=1"

if "%FRONTEND_RUNNING%"=="1" (
    echo [INFO] Port %FRONTEND_PORT% is already in use. Skipping duplicate frontend launch.
) else (
    echo [2/2] Starting Vite Frontend in a separate terminal window...
    start "HorizonChat Frontend (Vite :%FRONTEND_PORT%)" cmd /k "cd /d "%FRONTEND_DIR%" && echo [HorizonChat Frontend] Starting Vite dev server on %FRONTEND_URL% ... && npm.cmd run dev -- --port %FRONTEND_PORT% --strictPort || (echo. & echo [ERROR] HorizonChat Frontend exited with an error. & pause)"
)

:: Wait up to 15 seconds for Frontend dev server to respond
echo       Waiting for frontend dev server (%FRONTEND_URL%)...
powershell -NoProfile -Command "$ok = $false; for ($i = 0; $i -lt 30; $i++) { try { $r = Invoke-WebRequest -Uri '%FRONTEND_URL%' -UseBasicParsing -TimeoutSec 2 -ErrorAction Stop; if ($r.StatusCode -eq 200) { $ok = $true; break } } catch {}; Start-Sleep -Milliseconds 500 }; if ($ok) { exit 0 } else { exit 1 }"
if errorlevel 1 (
    echo.
    echo [ERROR] Vite Frontend did not respond at %FRONTEND_URL% within 15 seconds.
    echo         Check the "HorizonChat Frontend" terminal window for detailed logs.
    echo.
    pause
    exit /b 1
)
echo       [OK] Vite Frontend is online at %FRONTEND_URL%

:: ----------------------------------------------------------------------
:: 4. Print Ready Banner
:: ----------------------------------------------------------------------
echo.
echo ======================================================================
echo   HorizonChat is running!
echo.
echo   Frontend URL : %FRONTEND_URL%
echo   Backend API  : %BACKEND_URL%/api/health
echo.
echo   Both server terminal windows remain open so live logs stay visible.
echo ======================================================================
echo.
pause
exit /b 0
