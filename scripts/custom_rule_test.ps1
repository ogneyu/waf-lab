# custom_rule_test.ps1 - Chung minh: PL2 + luat tu viet 10002 chan duoc command injection
# (ca ';id' lan ';cat /etc/passwd') ma KHONG chan nham nguoi dung hop le.
# So sanh voi PL2 khong co luat (';id' lot) va PL3 (chan duoc nhung chan nham).
#
# Dieu kien: luat 10002 da co trong rules/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf
# (duoc mount vao container waf qua compose.dvwa.yaml).

param([string]$Paranoia = "2")

$ErrorActionPreference = "Continue"
$P = @("-p", "wafdvwa", "-f", "compose.dvwa.yaml")
$ResultDir = "results"
New-Item -ItemType Directory -Force -Path $ResultDir | Out-Null

function Wait-Waf {
    for ($i = 0; $i -lt 90; $i++) {
        if ((& curl.exe -H "Host: localhost" -s -o NUL -w "%{http_code}" "http://127.0.0.1:8080/login.php") -eq "200") { return }
        Start-Sleep 1
    }
    throw "WAF chua san sang."
}

Write-Host "===== Che do On, Paranoia $Paranoia, CO luat tu viet 10002 =====" -ForegroundColor Cyan
$env:WAF_MODE = "On"; $env:WAF_PARANOIA = $Paranoia
docker compose @P up -d --force-recreate waf | Out-Null
Wait-Waf; Start-Sleep 2

$raw = (docker compose @P exec -T attacker sh /attack/probe_cmdi.sh *>&1 | Out-String)
$raw.Trim() | Out-File -Encoding utf8 (Join-Path $ResultDir "custom_rule_PL$($Paranoia).txt")
$m = [regex]::Match($raw, "MAL1_id=(\d+) MAL2_passwd=(\d+) BEN1_search=(\d+) BEN2_login=(\d+)")

$row = [pscustomobject]@{
    cau_hinh      = "PL$Paranoia + luat 10002"
    cmdi_id       = $m.Groups[1].Value    # mong doi 403 (da chan duoc ;id)
    cmdi_passwd   = $m.Groups[2].Value    # 403
    benign_search = $m.Groups[3].Value    # 200 = khong chan nham
    benign_login  = $m.Groups[4].Value    # 302 = khong chan nham
}

$stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$csv = Join-Path $ResultDir "custom_rule_$stamp.csv"
$row | Export-Csv -NoTypeInformation -Encoding UTF8 $csv
Write-Host ""
$row | Format-Table -AutoSize
Write-Host "Da ghi: $csv" -ForegroundColor Green

$env:WAF_MODE = "Off"; $env:WAF_PARANOIA = "1"
docker compose @P up -d --force-recreate waf | Out-Null
