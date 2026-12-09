# Windows 11 D:-Drive-Only Setup Script (No Ubuntu Required)
$ErrorActionPreference = "Stop"
$Root = "D:\Desktop\Intelligent-NIDS-Platform"

$env:PIP_CACHE_DIR = "$Root\.cache\pip"
$env:npm_config_cache = "$Root\.cache\npm"
$env:TMP = "$Root\.cache\tmp"
$env:TEMP = "$Root\.cache\tmp"

New-Item -ItemType Directory -Force -Path "$Root\.cache\pip", "$Root\.cache\npm", "$Root\.cache\tmp", "$Root\.tools" | Out-Null

if (-not (Test-Path "$Root\.env")) {
    Copy-Item "$Root\.env.example" "$Root\.env"
    Write-Output "Created .env from .env.example"
}

if (-not (Test-Path "$Root\backend\.venv\Scripts\python.exe")) {
    Write-Output "Creating Python 3.13 virtual environment on D:..."
    py -3.13 -m venv "$Root\backend\.venv"
}

$Py = "$Root\backend\.venv\Scripts\python.exe"
Write-Output "Installing backend dependencies..."
& $Py -m pip install -r "$Root\backend\requirements.txt"

Write-Output "Running database migrations..."
Push-Location "$Root\backend"
& $Py -m alembic upgrade head
Pop-Location

Write-Output "Training/verifying baseline ML Isolation Forest model..."
& $Py "$Root\ml\training\train_isolation_forest.py"

Write-Output "Installing frontend dependencies on D:..."
Push-Location "$Root\frontend"
npm install
npm run build
Pop-Location

Write-Output "Setup complete on D:\Desktop\Intelligent-NIDS-Platform!"
