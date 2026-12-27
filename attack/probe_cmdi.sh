#!/bin/sh
# probe_cmdi.sh - Gui tung yeu cau rieng le va in DUY NHAT mot ma HTTP cho moi yeu cau,
# de do chinh xac theo Paranoia Level. Chay trong container attacker, qua WAF.
#   MAL1  : command injection ';id'
#   MAL2  : command injection ';cat /etc/passwd'
#   BEN1  : yeu cau tim kiem hop le (trang SQLi, id=1)
#   BEN2  : dang nhap hop le (POST /login.php)
. /attack/lib.sh
dvwa_login >/dev/null 2>&1

code() { curl -s -b "$COOKIE_JAR" -o /dev/null -w "%{http_code}" "$@"; }

EXEC="$BASE/vulnerabilities/exec/"
c_mal1=$(code --data-urlencode "ip=127.0.0.1;id" --data "Submit=Submit" "$EXEC")
c_mal2=$(code --data-urlencode "ip=127.0.0.1;cat /etc/passwd" --data "Submit=Submit" "$EXEC")
c_ben1=$(code "$BASE/vulnerabilities/sqli/?id=1&Submit=Submit")
# BEN2: dang nhap moi hoan toan (tao phien rieng), do chan nham tren luong dang nhap
jar=/tmp/ben2.txt; rm -f $jar
curl -s -c $jar "$BASE/login.php" >/dev/null
tk=$(curl -s -b $jar "$BASE/login.php" | sed -n "s/.*user_token' value='\([0-9a-f]*\)'.*/\1/p" | head -1)
c_ben2=$(curl -s -b $jar -c $jar -o /dev/null -w "%{http_code}" -d "username=admin&password=password&Login=Login&user_token=$tk" "$BASE/login.php")

echo "MAL1_id=$c_mal1 MAL2_passwd=$c_mal2 BEN1_search=$c_ben1 BEN2_login=$c_ben2"
