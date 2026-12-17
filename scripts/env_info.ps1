# env_info.ps1 - Thu thap thong tin moi truong cho Bang 4.1 cua tieu luan.
# Cach chay: powershell -ExecutionPolicy Bypass -File .\scripts\env_info.ps1

New-Item -ItemType Directory -Force -Path "results" | Out-Null
$f = "results\env_info.txt"
"=== Thoi diem ===" | Out-File -Encoding utf8 $f
(Get-Date -Format "yyyy-MM-dd HH:mm:ss zzz") | Out-File -Append -Encoding utf8 $f

"=== He dieu hanh ===" | Out-File -Append -Encoding utf8 $f
(Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber | Format-List | Out-String) | Out-File -Append -Encoding utf8 $f

"=== CPU / RAM ===" | Out-File -Append -Encoding utf8 $f
(Get-CimInstance Win32_Processor | Select-Object Name, NumberOfCores, NumberOfLogicalProcessors | Format-List | Out-String) | Out-File -Append -Encoding utf8 $f
("RAM (GB): {0:N1}" -f ((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB)) | Out-File -Append -Encoding utf8 $f

"=== Docker ===" | Out-File -Append -Encoding utf8 $f
(docker --version) | Out-File -Append -Encoding utf8 $f
(docker compose version) | Out-File -Append -Encoding utf8 $f

"=== Image va digest ===" | Out-File -Append -Encoding utf8 $f
(docker compose images) | Out-File -Append -Encoding utf8 $f
(docker image inspect owasp/modsecurity-crs:4.25-nginx-lts --format "{{index .RepoDigests 0}}") | Out-File -Append -Encoding utf8 $f

"=== Nginx trong container WAF ===" | Out-File -Append -Encoding utf8 $f
(docker compose exec -T waf nginx -v 2>&1 | Out-String) | Out-File -Append -Encoding utf8 $f

"=== Cau hinh compose dang dung ===" | Out-File -Append -Encoding utf8 $f
(docker compose config) | Out-File -Append -Encoding utf8 $f

Write-Host "Da ghi: $f" -ForegroundColor Green
