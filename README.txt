WAF LAB - Nginx + ModSecurity v3 + OWASP CRS (Docker, Windows)
Xem huong dan chi tiet trong file Huong_dan_thuc_hanh_WAF_Windows.docx

Cau truc:
  compose.yaml                     - dinh nghia 2 container: waf va backend
  app\app.py                       - backend gia lap (khong co CSDL)
  rules\REQUEST-900-...-CRS.conf   - quy tac cuc bo id 10001 (chi ghi log)
  nginx\ratelimit.conf             - gioi han tan suat 10 request/giay
  data\p01.json, p02.json          - du lieu POST hop le / nghi van
  scripts\env_info.ps1             - thu thap thong tin moi truong (Bang 4.1)
  scripts\run_tests.ps1            - chay 13 kich ban x 3 che do -> results\*.csv
  scripts\rate_test.ps1            - kich ban R01 (60 request lien tiep)
  scripts\perf.ps1                 - do do tre Off/On
  results\                         - noi luu ket qua

Lenh nhanh (mo PowerShell trong thu muc waf-lab):
  docker compose up -d
  curl.exe -i http://localhost:8080/health
  powershell -ExecutionPolicy Bypass -File .\scripts\env_info.ps1
  powershell -ExecutionPolicy Bypass -File .\scripts\run_tests.ps1
  powershell -ExecutionPolicy Bypass -File .\scripts\rate_test.ps1
  powershell -ExecutionPolicy Bypass -File .\scripts\perf.ps1
  docker compose down

CHI gui request toi localhost / 127.0.0.1. Khong dung cac lenh nay voi he thong cua nguoi khac.
