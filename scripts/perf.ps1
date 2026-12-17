# perf.ps1 - Do do tre GET /search?q=hello o che do Off va On.
# Cach chay: powershell -ExecutionPolicy Bypass -File .\scripts\perf.ps1
# Moi request cach nhau 200 ms de khong cham gioi han tan suat (10 request/giay).

param([int]$N = 30, [string[]]$Modes = @("Off", "On"))

$Base = "http://127.0.0.1:8080"
# Gui Host: localhost de tranh quy tac CRS 920350 (Host la dia chi IP) cong diem vao moi request
New-Item -ItemType Directory -Force -Path "results" | Out-Null

function Wait-Waf {
    for ($i = 0; $i -lt 90; $i++) {
        $code = & curl.exe -H "Host: localhost" -s -o NUL -w "%{http_code}" "$Base/health"
        if ($code -eq "200") { return }
        Start-Sleep -Seconds 1
    }
    throw "WAF chua san sang"
}

function Get-Percentile([double[]]$values, [double]$p) {
    $sorted = $values | Sort-Object
    $idx = [math]::Ceiling($p * $sorted.Count) - 1
    if ($idx -lt 0) { $idx = 0 }
    return $sorted[$idx]
}

$rows = @()
foreach ($mode in $Modes) {
    $env:WAF_MODE = $mode
    docker compose up -d --force-recreate waf | Out-Null
    Wait-Waf
    Start-Sleep -Seconds 3
    # 3 request khoi dong, khong tinh
    1..3 | ForEach-Object { & curl.exe -H "Host: localhost" -s -o NUL "$Base/search?q=hello" | Out-Null }

    $times = @()
    for ($i = 1; $i -le $N; $i++) {
        $t = & curl.exe -H "Host: localhost" -s -o NUL -w "%{time_total}" -H "X-Lab-Test-ID: PERF" "$Base/search?q=hello"
        $times += [double]::Parse($t, [System.Globalization.CultureInfo]::InvariantCulture) * 1000
        Start-Sleep -Milliseconds 200
    }
    $median = Get-Percentile $times 0.5
    $p95 = Get-Percentile $times 0.95
    $rows += [pscustomobject]@{
        mode = $mode; n = $N
        median_ms = [math]::Round($median, 2)
        p95_ms = [math]::Round($p95, 2)
        min_ms = [math]::Round(($times | Measure-Object -Minimum).Minimum, 2)
        max_ms = [math]::Round(($times | Measure-Object -Maximum).Maximum, 2)
    }
    Write-Host ("{0,-14} n={1} median={2:N2} ms  p95={3:N2} ms" -f $mode, $N, $median, $p95)
}

$stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$rows | Export-Csv -NoTypeInformation -Encoding UTF8 -Path "results\perf_$stamp.csv"
Write-Host "Da ghi: results\perf_$stamp.csv" -ForegroundColor Green

$env:WAF_MODE = "DetectionOnly"
docker compose up -d --force-recreate waf | Out-Null
