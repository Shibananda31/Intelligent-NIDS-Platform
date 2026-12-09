# Health check script for SentinelNIDS backend and frontend
try {
    $h = Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/health" -TimeoutSec 5
    Write-Output ("Backend Health: " + ($h | ConvertTo-Json -Compress))
} catch {
    Write-Output "Backend Health: OFFLINE ($($_.Exception.Message))"
    exit 1
}

try {
    $fe = Invoke-WebRequest -Uri "http://127.0.0.1:5173" -UseBasicParsing -TimeoutSec 5
    Write-Output "Frontend Status: HTTP $($fe.StatusCode)"
} catch {
    Write-Output "Frontend Status: OFFLINE ($($_.Exception.Message))"
    exit 1
}
