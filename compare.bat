@echo off
REM Compares this project's answer with the real system tools (nslookup, asking Google's 8.8.8.8).
REM Usage: compare.bat www.google.com [type]      (type defaults to A)
if "%~1"=="" (
  echo Usage: compare.bat domain [type]
  exit /b 1
)
set TYPE=%~2
if "%TYPE%"=="" set TYPE=A
echo %~1 %TYPE%> compare_tmp.txt
echo ===== OUR RESOLVER (iterative, from the root servers) =====
dns.exe --batch compare_tmp.txt
echo.
echo ===== nslookup via 8.8.8.8 (real recursive resolver) =====
nslookup -type=%TYPE% %~1 8.8.8.8
del compare_tmp.txt
echo.
echo Note: big sites rotate or geo-balance IPs, so the exact addresses can differ between two lookups.
echo Matching for stable records (NS, MX, TXT, small sites) is the real proof.
