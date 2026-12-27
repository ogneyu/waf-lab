#!/bin/sh
# Kich ban 3 - Do quet lo hong web bang Nikto.
# Nikto gui hang tram yeu cau tham do (duong dan quan tri, tep cu, cau hinh lo...).
# TAT WAF: nikto chay tron ven, bao nhieu muc tim thay.
# BAT WAF: phan lon yeu cau bi 403, so muc tim thay giam manh.
. /attack/lib.sh

echo "=== nikto quet http://waf:8080 (qua WAF)"
# -maxtime de kich ban khong chay qua lau trong lab
nikto -h http://waf:8080 -maxtime 60s -nointeractive 2>&1 | tee /tmp/nikto.out

echo "----------------------------------------"
n403=$(grep -c "Message: Error Limit" /tmp/nikto.out 2>/dev/null)
items=$(grep -cE "^\+ " /tmp/nikto.out 2>/dev/null)
echo "So dong ket qua (+): $items"
if grep -qiE "0 host|error limit|Forbidden|terminated" /tmp/nikto.out && [ "$items" -lt 8 ]; then
  echo "RESULT=SCAN_BLUNTED  (WAF lam gian doan/giam ket qua quet)"
else
  echo "RESULT=SCAN_COMPLETED  (nikto quet duoc, $items muc)"
fi
