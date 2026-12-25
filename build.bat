@echo off
rem Windows uzerinde derleme (mingw-w64 PATH icinde olmali)
cd /d "%~dp0"
windres app.rc app.o || exit /b 1
gcc -Os -s -municode -Wall -Wextra -Wno-missing-field-initializers -static sure.c app.o -o SureSiniri.exe -ladvapi32 -lwtsapi32 -luserenv -lbcrypt -lgdi32 -luser32 -lshell32
