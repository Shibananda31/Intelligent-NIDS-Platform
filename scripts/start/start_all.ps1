# Stop any prior instances, then start PostgreSQL 16 + Sensors (Ubuntu-NIDS), FastAPI (:8000), and Vite (:5173)
param(
    [switch]$WithSensors = $true,
    [string]$Interface = "eth0"
)

$Root = "D:\Desktop\Intelligent-NIDS-Platform"
$Py = "$Root\backend\.venv\Scripts\python.exe"
$ViteJs = "$Root\frontend\node_modules\vite\bin\vite.js"
$env:TMP = "$Root\.cache\tmp"
$env:TEMP = "$Root\.cache\tmp"

# Clean up any duplicate/stale background processes first
& "$Root\scripts\stop\stop_all.ps1" | Out-Null

# Start PostgreSQL 16 (and optionally Suricata + Zeek) inside Ubuntu-NIDS on D:
$wslDistros = ((wsl --list --quiet 2>$null | Out-String) -replace "`0", "")
if ($wslDistros -match "Ubuntu-NIDS") {
    Write-Output "Starting PostgreSQL 16 inside Ubuntu-NIDS (D: drive)..."
    if ($WithSensors) {
        Write-Output "Starting live Suricata 7.0.3 & Zeek 9.0.2 on '$Interface' inside Ubuntu-NIDS..."
        Start-Process -FilePath "wsl.exe" -ArgumentList "-d Ubuntu-NIDS -- bash -lc `"service postgresql start && sed -i 's/\r$//' /mnt/d/Desktop/Intelligent-NIDS-Platform/scripts/start/start_ubuntu_sensors.sh && bash /mnt/d/Desktop/Intelligent-NIDS-Platform/scripts/start/start_ubuntu_sensors.sh $Interface && sleep infinity`"" -WindowStyle Hidden
    } else {
        Start-Process -FilePath "wsl.exe" -ArgumentList "-d Ubuntu-NIDS -- bash -lc `"service postgresql start && sleep infinity`"" -WindowStyle Hidden
    }
    Start-Sleep -Seconds 4
}

# Optional portable PostgreSQL startup if unpacked under .tools\pgsql
$PgCtl = "$Root\.tools\pgsql\bin\pg_ctl.exe"
$PgData = "$Root\data\pgdata"
if ((Test-Path $PgCtl) -and (Test-Path $PgData)) {
    & $PgCtl -D $PgData -l "$Root\data\pgdata\postgres.log" start
}

Write-Output "Starting FastAPI backend on http://127.0.0.1:8000 ..."
Start-Process -FilePath $Py -ArgumentList "-m uvicorn app.main:app --host 127.0.0.1 --port 8000" -WorkingDirectory "$Root\backend" -WindowStyle Minimized

Write-Output "Starting React frontend on http://127.0.0.1:5173 ..."
Start-Process -FilePath "node.exe" -ArgumentList "`"$ViteJs`" --host 127.0.0.1 --port 5173" -WorkingDirectory "$Root\frontend" -WindowStyle Minimized

for ($i = 0; $i -lt 15; $i++) {
    Start-Sleep -Milliseconds 600
    try {
        $h = Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/health" -TimeoutSec 2
        $f = Invoke-WebRequest -Uri "http://127.0.0.1:5173" -UseBasicParsing -TimeoutSec 2
        if ($h.status -eq "healthy" -and $f.StatusCode -eq 200) { break }
    } catch {}
}

Write-Output "Services launched. Dashboard: http://127.0.0.1:5173 | API Docs: http://127.0.0.1:8000/docs"
