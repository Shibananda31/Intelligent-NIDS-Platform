# Stop local backend, frontend, and Ubuntu-NIDS PostgreSQL cleanly
$Root = "D:\Desktop\Intelligent-NIDS-Platform"
Get-CimInstance Win32_Process | Where-Object {
    ($_.CommandLine -like "*uvicorn app.main:app*") -or
    ($_.CommandLine -like "*vite*" -and $_.CommandLine -like "*Intelligent-NIDS-Platform*") -or
    ($_.CommandLine -like "*Ubuntu-NIDS*")
} | ForEach-Object {
    Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
}

$wslDistros = ((wsl --list --quiet 2>$null | Out-String) -replace "`0", "")
if ($wslDistros -match "Ubuntu-NIDS") {
    wsl -d Ubuntu-NIDS -- bash -lc "sed -i 's/\r$//' /mnt/d/Desktop/Intelligent-NIDS-Platform/scripts/stop/stop_ubuntu_sensors.sh 2>/dev/null; bash /mnt/d/Desktop/Intelligent-NIDS-Platform/scripts/stop/stop_ubuntu_sensors.sh 2>/dev/null; service postgresql stop" 2>$null
    wsl --terminate Ubuntu-NIDS 2>$null
}

$PgCtl = "$Root\.tools\pgsql\bin\pg_ctl.exe"
$PgData = "$Root\data\pgdata"
if ((Test-Path $PgCtl) -and (Test-Path $PgData)) {
    & $PgCtl -D $PgData stop -m fast 2>$null
}
Write-Output "Stopped SentinelNIDS background processes."
