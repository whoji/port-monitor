@echo off
powershell -NoProfile -Command "$c = Get-NetTCPConnection -LocalPort 9999 -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalAddress -in @('127.0.0.1', '::1') } | Select-Object -ExpandProperty OwningProcess -Unique; if ($c) { foreach ($p in $c) { Stop-Process -Id $p -Force -ErrorAction SilentlyContinue; Write-Output ('Stopped Local Port Monitor (PID ' + $p + ')') } } else { Write-Output 'Local Port Monitor is not running on port 9999.' }"
pause
