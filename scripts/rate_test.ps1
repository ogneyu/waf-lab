# rate_test.ps1 - Kich ban R01: gui 60 request lien tiep, dem ma trang thai.
# Cach chay: powershell -ExecutionPolicy Bypass -File .\scripts\rate_test.ps1

param([int]$Count = 60)

$Base = "http://127.0.0.1:8080"
# Gui Host: localhost de tranh quy tac CRS 920350 (Host la dia chi IP) cong diem vao moi request
New-Item -ItemType Directory -Force -Path "results" | Out-Null

$since = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$codes = @()
$sw = [System.Diagnostics.Stopwatch]::StartNew()
for ($i = 1; $i -le $Count; $i++) {
    $codes += & curl.exe -H "Host: localhost" -s -o NUL -w "%{http_code}" -H "X-Lab-Test-ID: R01" "$Base/search?q=hello"
}
$sw.Stop()
Start-Sleep -Seconds 2

$beLog = (docker compose logs --no-color --since $since backend) -join "`n"
$seen = [regex]::Matches($beLog, "test_id=R01\b").Count

Write-Host ("Da gui {0} request trong {1:N2} giay" -f $Count, $sw.Elapsed.TotalSeconds)
$summary = $codes | Group-Object | Sort-Object Name | ForEach-Object { "HTTP $($_.Name): $($_.Count) lan" }
$summary | ForEach-Object { Write-Host $_ }
Write-Host "Backend ghi nhan: $seen request"

$stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$out = @("R01 rate test - $stamp", "count=$Count", ("elapsed_s={0:N2}" -f $sw.Elapsed.TotalSeconds)) + $summary + @("backend_seen=$seen")
$out | Out-File -Encoding utf8 "results\rate_$stamp.txt"
Write-Host "Da ghi: results\rate_$stamp.txt" -ForegroundColor Green
