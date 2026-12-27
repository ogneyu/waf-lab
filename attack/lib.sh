#!/bin/sh
# lib.sh - ham dung chung cho cac kich ban tan cong, chay TRONG container attacker (Kali).
# Moi yeu cau deu di qua WAF: http://waf:8080  (attacker khong thay dvwa/db truc tiep).
BASE="http://waf:8080"
COOKIE_JAR="/tmp/dvwa_cookies.txt"
SESSION=""   # chuoi cookie "PHPSESSID=...; security=low" cho sqlmap/nikto

get_token() {
  curl -s -b "$COOKIE_JAR" "$BASE/$1" \
    | sed -n "s/.*name='user_token' value='\([0-9a-f]*\)'.*/\1/p" | head -1
}

# Dang nhap DVWA (admin/password) + dat security=low. Tra ve 0 neu thanh cong.
dvwa_login() {
  rm -f "$COOKIE_JAR"
  curl -s -c "$COOKIE_JAR" "$BASE/login.php" >/dev/null
  tok=$(get_token "login.php")
  curl -s -b "$COOKIE_JAR" -c "$COOKIE_JAR" \
    -d "username=admin&password=password&Login=Login&user_token=$tok" "$BASE/login.php" >/dev/null
  tok=$(get_token "security.php")
  curl -s -b "$COOKIE_JAR" -c "$COOKIE_JAR" \
    -d "security=low&seclev_submit=Submit&user_token=$tok" "$BASE/security.php" >/dev/null
  sid=$(awk '/PHPSESSID/{print $7}' "$COOKIE_JAR" | tail -1)
  SESSION="PHPSESSID=$sid; security=low"
  if curl -s -b "$COOKIE_JAR" "$BASE/index.php" | grep -qi "logout"; then
    echo "[login] OK  cookie: $SESSION" >&2; return 0
  else
    echo "[login] THAT BAI (co the WAF da chan dang nhap)" >&2; return 1
  fi
}
