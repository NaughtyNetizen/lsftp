@echo off
setlocal
cd /d "%~dp0"
set "JAVA=%~dp0..\..\_tools\jdk21\bin\java.exe"
if not exist "%JAVA%" set "JAVA=java"

echo ============================================================
echo  LSFTP CLI  -  https://localhost:8443
echo  register / login / ls / upload / download / tasks / resume
echo  delete / logout / help / exit
echo ============================================================
echo.
"%JAVA%" -jar "%~dp0lsftp-client\target\lsftp-client.jar" ^
  --server https://localhost:8443 ^
  --keystore "%~dp0certs_local\client-a-keystore.p12" --keystore-password changeit ^
  --truststore "%~dp0certs_local\truststore.p12" --truststore-password changeit
echo.
echo Client exited. Press any key to close.
pause >nul
