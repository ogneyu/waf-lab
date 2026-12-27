# run_attack_chain.ps1 - Chay chuoi tan cong thuc te qua WAF, so sanh TAT va BAT WAF.
#   attacker (Kali) -> waf (ModSecurity+CRS) -> DVWA -> MariaDB
#
# Cach chay (trong thu muc waf-lab, DVWA stack dang chay):
#   powershell -ExecutionPolicy Bypass -File .\scripts\run_attack_chain.ps1
#
# Yeu cau: da chay `docker compose -p wafdvwa -f compose.dvwa.yaml up -d` va DB DVWA da khoi tao.

param(
    [string[]]$Modes = @("Off", "On"),
    [string]$Paranoia = "1"
)

# Khong dung "Stop": cac cong cu (sqlmap/nikto) ghi thong tin ra stderr, khong phai loi that.
$ErrorActionPreference = "Continue"
$P = @("-p", "wafdvwa", "-f", "compose.dvwa.yaml")
$ResultDir = "results"
New-Item -ItemType Directory -Force -Path $ResultDir | Out-Null

$Scenarios = @(
    @{ Id = "A1_sqlmap"; Script = "/attack/s1_sqlmap.sh"; Desc = "SQL Injection - danh cap bang users (sqlmap)" },
    @{ Id = "A2_cmdi";   Script = "/attack/s2_cmdi.sh";   Desc = "Command Injection - chay lenh he thong (RCE)" },
    @{ Id = "A3_nikto";  Script = "/attack/s3_nikto.sh";  Desc = "Do quet lo hong web (nikto)" }
)

function Wait-Waf {
    for ($i = 0; $i -lt 90; $i++) {
        $code = & curl.exe -H "Host: localhost" -s -o NUL -w "%{http_code}" "http://127.0.0.1:8080/login.php"
        if ($code -eq "200") { return }
        Start-Sleep -Seconds 1
    }
    throw "WAF chua san sang sau 90 giay."
}

$rows = @()
foreach ($mode in $Modes) {
    Write-Host ""
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host " CHE DO WAF: $mode  (Paranoia $Paranoia)" -ForegroundColor Cyan
    Write-Host "============================================================" -ForegroundColor Cyan
    $env:WAF_MODE = $mode
    $env:WAF_PARANOIA = $Paranoia
    docker compose @P up -d --force-recreate waf | Out-Null
    Wait-Waf
    Start-Sleep -Seconds 2

    foreach ($s in $Scenarios) {
        Write-Host ""
        Write-Host ">>> [$mode] $($s.Desc)" -ForegroundColor Yellow
        $raw = (docker compose @P exec -T attacker sh $s.Script *>&1 | Out-String)
        $outFile = Join-Path $ResultDir "attack_$($mode)_$($s.Id).txt"
        $raw | Out-File -Encoding utf8 $outFile

        $result = "UNKNOWN"
        $m = [regex]::Match($raw, "RESULT=(\S+)")
        if ($m.Success) { $result = $m.Groups[1].Value }
        Write-Host "    -> RESULT=$result   (log: $outFile)" -ForegroundColor Green

        $rows += [pscustomobject]@{
            mode     = $mode
            scenario = $s.Id
            mo_ta    = $s.Desc
            ket_qua  = $result
        }
    }
}

$stamp = Get-Date -Format "yyyyMMdd_HHmmss"
$csv = Join-Path $ResultDir "attack_chain_$stamp.csv"
$rows | Export-Csv -NoTypeInformation -Encoding UTF8 -Path $csv

Write-Host ""
Write-Host "================= TONG HOP =================" -ForegroundColor Cyan
$rows | Format-Table mode, scenario, ket_qua -AutoSize
Write-Host "Da ghi: $csv" -ForegroundColor Green

# Tra WAF ve Off cho lan chay sau
$env:WAF_MODE = "Off"
docker compose @P up -d --force-recreate waf | Out-Null
