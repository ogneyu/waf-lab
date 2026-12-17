# run_tests.ps1 - Chay toan bo kich ban kiem thu o cac che do WAF va ghi ket qua ra CSV.
# Cach chay (trong thu muc waf-lab):
#   powershell -ExecutionPolicy Bypass -File .\scripts\run_tests.ps1
# Chi chay mot che do:
#   powershell -ExecutionPolicy Bypass -File .\scripts\run_tests.ps1 -Modes On

param(
    [string[]]$Modes = @("Off", "DetectionOnly", "On")
)

$Base = "http://127.0.0.1:8080"
# Gui Host: localhost de tranh quy tac CRS 920350 (Host la dia chi IP) cong diem vao moi request
$ResultDir = "results"
New-Item -ItemType Directory -Force -Path $ResultDir | Out-Null

# Label: benign = hop le, malicious = mang dau hieu tan cong, special = kich ban minh hoa rieng
$Tests = @(
    @{ Id = "B01"; Label = "benign";    Method = "GET";  Path = "/health"; UA = ""; Body = "" },
    @{ Id = "B02"; Label = "benign";    Method = "GET";  Path = "/search?q=hello"; UA = ""; Body = "" },
    @{ Id = "B03"; Label = "benign";    Method = "GET";  Path = "/search?q=SELECT%20is%20a%20keyword%20in%20SQL%20tutorials"; UA = ""; Body = "" },
    @{ Id = "B04"; Label = "benign";    Method = "GET";  Path = "/search?q=Nguy%E1%BB%85n%20V%C4%83n%20An"; UA = ""; Body = "" },
    @{ Id = "L01"; Label = "benign";    Method = "GET";  Path = "/search?q=lab_marker"; UA = ""; Body = "" },
    @{ Id = "S01"; Label = "malicious"; Method = "GET";  Path = "/search?q=%27%20OR%20%271%27%3D%271"; UA = ""; Body = "" },
    @{ Id = "S02"; Label = "malicious"; Method = "GET";  Path = "/search?q=1%20UNION%20SELECT%20username%2Cpassword%20FROM%20users--%20"; UA = ""; Body = "" },
    @{ Id = "X01"; Label = "malicious"; Method = "GET";  Path = "/search?q=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E"; UA = ""; Body = "" },
    @{ Id = "X02"; Label = "malicious"; Method = "GET";  Path = "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"; UA = ""; Body = "" },
    @{ Id = "U01"; Label = "malicious"; Method = "GET";  Path = "/health"; UA = "Nikto/2.5.0"; Body = "" },
    @{ Id = "U02"; Label = "special";   Method = "GET";  Path = "/health"; UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"; Body = "" },
    @{ Id = "P01"; Label = "benign";    Method = "POST"; Path = "/api/echo"; UA = ""; Body = "data\p01.json" },
    @{ Id = "P02"; Label = "malicious"; Method = "POST"; Path = "/api/echo"; UA = ""; Body = "data\p02.json" }
)

function Wait-Waf {
    for ($i = 0; $i -lt 90; $i++) {
        $code = & curl.exe -H "Host: localhost" -s -o NUL -w "%{http_code}" "$Base/health"
        if ($code -eq "200") { return }
        Start-Sleep -Seconds 1
    }
    throw "WAF chua san sang sau 90 giay. Kiem tra: docker compose ps va docker compose logs waf"
}

function Get-RuleIds([string]$text) {
    $found = [regex]::Matches($text, '\[id "(\d+)"\]|"ruleId":"(\d+)"')
    $ids = foreach ($m in $found) {
        if ($m.Groups[1].Success) { $m.Groups[1].Value } else { $m.Groups[2].Value }
    }
    return (($ids | Sort-Object -Unique) -join " ")
}

function Get-Score([string]$text) {
    $found = [regex]::Matches($text, 'Total Score: (\d+)')
    if ($found.Count -eq 0) { return "n/a" }
    $max = 0
    foreach ($m in $found) { $v = [int]$m.Groups[1].Value; if ($v -gt $max) { $max = $v } }
    return "$max"
}

$rows = @()
foreach ($mode in $Modes) {
    Write-Host ""
    Write-Host "===== Che do WAF: $mode =====" -ForegroundColor Cyan
    $env:WAF_MODE = $mode
    docker compose up -d --force-recreate waf | Out-Null
    Wait-Waf
    Start-Sleep -Seconds 3

    foreach ($t in $Tests) {
        $since = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        $cargs = @("-H", "Host: localhost", "-s", "-o", "NUL", "-w", "%{http_code} %{time_total}", "-H", "X-Lab-Test-ID: $($t.Id)")
        if ($t.UA -ne "") { $cargs += @("-A", $t.UA) }
        if ($t.Method -eq "POST") {
            $cargs += @("-X", "POST", "-H", "Content-Type: application/json", "--data-binary", "@$($t.Body)")
        }
        $cargs += "$Base$($t.Path)"

        $out = (& curl.exe @cargs) -split " "
        $code = $out[0]
        $time = $out[1]

        Start-Sleep -Milliseconds 1500
        $wafLog = (docker compose logs --no-color --since $since waf) -join "`n"
        $beLog = (docker compose logs --no-color --since $since backend) -join "`n"
        $seen = [regex]::IsMatch($beLog, "test_id=$($t.Id)\b")
        $ids = Get-RuleIds $wafLog
        $score = Get-Score $wafLog
        $blocked = ($code -eq "403") -and (-not $seen)

        $rows += [pscustomobject]@{
            mode         = $mode
            test_id      = $t.Id
            label        = $t.Label
            method       = $t.Method
            http_code    = $code
            time_s       = $time
            backend_seen = $(if ($seen) { "yes" } else { "no" })
            rule_ids     = $ids
            score        = $score
            blocked_by_waf = $(if ($blocked) { "yes" } else { "no" })
            since_utc    = $since
        }
        Write-Host ("{0,-4} {1,-10} HTTP={2} backend={3,-3} rules=[{4}] score={5}" -f $t.Id, $t.Label, $code, $(if ($seen) { "yes" } else { "no" }), $ids, $score)

        # Luu log tho cua tung test de lam bang chung
        $wafLog | Out-File -Encoding utf8 (Join-Path $ResultDir "log_$($mode)_$($t.Id)_waf.txt")
    }
}

$stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$csv = Join-Path $ResultDir "results_$stamp.csv"
$rows | Export-Csv -NoTypeInformation -Encoding UTF8 -Path $csv
Write-Host ""
Write-Host "Da ghi ket qua: $csv" -ForegroundColor Green

# Tra WAF ve che do mac dinh
$env:WAF_MODE = "DetectionOnly"
docker compose up -d --force-recreate waf | Out-Null
