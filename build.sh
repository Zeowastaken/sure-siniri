#!/bin/sh
# Linux / MSYS2 üzerinde derleme (mingw-w64 gerekir)
set -e
CC=${CC:-x86_64-w64-mingw32-gcc}; RC=${RC:-x86_64-w64-mingw32-windres}
$RC app.rc app.o
$CC -Os -s -municode -Wall -Wextra -Wno-missing-field-initializers -static $EK sure.c app.o -o ${1:-SureSiniri.exe} \
  -ladvapi32 -lwtsapi32 -luserenv -lbcrypt -lgdi32 -luser32 -lshell32
