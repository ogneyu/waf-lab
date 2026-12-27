# paranoia_cmdi.ps1 - Khao sat anh huong cua Paranoia Level toi phat hien va chan nham.
# Voi moi muc PL (1,2,3) o che do On, do ma HTTP cua:
#   MAL1 ';id'  MAL2 ';cat /etc/passwd'  BEN1 tim kiem hop le  BEN2 dang nhap hop le
# 403 o cot MAL = chan duoc tan cong; 403 o cot BEN = chan nham (false positive).

param([int[]]$Levels = @(1, 2, 3))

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

$rows = @()
foreach ($pl in $Levels) {
    Write-Host "`n===== Paranoia Level $pl (che do On) =====" -ForegroundColor Cyan
    $env:WAF_MODE = "On"; $env:WAF_PARANOIA = "$pl"
    docker compose @P up -d --force-recreate waf | Out-Null
    Wait-Waf; Start-Sleep 2

    $raw = (docker compose @P exec -T attacker sh /attack/probe_cmdi.sh *>&1 | Out-String)
    $m = [regex]::Match($raw, "MAL1_id=(\d+) MAL2_passwd=(\d+) BEN1_search=(\d+) BEN2_login=(\d+)")
    $rows += [pscustomobject]@{
        paranoia      = $pl
        cmdi_id       = $m.Groups[1].Value    # 403 = chan duoc ;id
        cmdi_passwd   = $m.Groups[2].Value    # 403 = chan doc /etc/passwd
        benign_search = $m.Groups[3].Value    # 403 = CHAN NHAM
        benign_login  = $m.Groups[4].Value    # 403 = CHAN NHAM
    }
    Write-Host $raw.Trim()
}

$stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$csv = Join-Path $ResultDir "paranoia_cmdi_$stamp.csv"
$rows | Export-Csv -NoTypeInformation -Encoding UTF8 $csv
Write-Host "`n================ BANG DANH DOI (403 o MAL=chan duoc, 403 o BEN=chan nham) ================" -ForegroundColor Cyan
$rows | Format-Table -AutoSize
Write-Host "Da ghi: $csv" -ForegroundColor Green

$env:WAF_MODE = "Off"; $env:WAF_PARANOIA = "1"
docker compose @P up -d --force-recreate waf | Out-Null
