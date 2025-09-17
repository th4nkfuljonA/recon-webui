@echo off
echo Starting Recon WebUI...
echo.
echo Installing dependencies...
call npm install
echo.
echo Starting server...
echo Open your browser to http://localhost:3000
echo.
call npm start
pause
