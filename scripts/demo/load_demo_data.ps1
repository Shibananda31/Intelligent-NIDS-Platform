# Inject sanitized demo Suricata and Zeek sample logs via API
param(
    [string]$Username = "admin",
    [string]$Password = "Admin@1234"
)
$login = Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/auth/login" -Method Post -Body @{ username = $Username; password = $Password }
$headers = @{ Authorization = "Bearer $($login.access_token)" }
$res = Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/demo/ingest-sample" -Method Post -Headers $headers
Write-Output ($res | ConvertTo-Json -Depth 5)
