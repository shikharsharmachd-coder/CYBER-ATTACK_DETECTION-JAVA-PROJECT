@echo off
REM Compiles and starts CyberGuard on Windows.
REM Set DB_USER and DB_PASSWORD first (and ADMIN_USERNAME / ADMIN_PASSWORD the first time).

if not exist out mkdir out
javac -d out -cp "lib/*" src\*.java
if errorlevel 1 (
    echo Compilation failed.
    exit /b 1
)
java -cp "out;lib/*" Server
