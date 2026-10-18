#!/usr/bin/env bash
# Kontrola TLS nastavení poštovního serveru (SMTP + IMAP) pro zadanou doménu.
#
# Použití:  check-mail-tls.sh [-s smtp_host] [-i imap_host] [-w dni] domena
#   -s  host pro odesílání pošty (587/465), výchozí smtp.<domena>
#   -i  host pro IMAP (993/143), výchozí imap.<domena>
#   -w  varovat, když certifikát vyprší dřív než za N dní (výchozí 21)
#
# Návratový kód: 0 = bez chyb (případně jen varování), 1 = nalezena chyba, 2 = špatné použití

set -u

WARN_DAYS=21
TIMEOUT=15
SMTP_HOST=""
IMAP_HOST=""

usage() { sed -n '4,8s/^# \{0,1\}//p' "$0"; exit 2; }

while getopts "s:i:w:h" opt; do
  case $opt in
    s) SMTP_HOST=$OPTARG ;;
    i) IMAP_HOST=$OPTARG ;;
    w) WARN_DAYS=$OPTARG ;;
    *) usage ;;
  esac
done
shift $((OPTIND - 1))
[ $# -eq 1 ] || usage
DOMAIN=${1%.}

for cmd in openssl dig timeout date awk; do
  command -v "$cmd" >/dev/null || { echo "Chybí příkaz: $cmd" >&2; exit 2; }
done

if [ -t 1 ]; then
  C_OK=$'\e[32m' C_WARN=$'\e[33m' C_FAIL=$'\e[31m' C_HEAD=$'\e[1m' C_END=$'\e[0m'
else
  C_OK="" C_WARN="" C_FAIL="" C_HEAD="" C_END=""
fi

N_OK=0 N_WARN=0 N_FAIL=0
ok()      { echo "    ${C_OK}[ OK ]${C_END} $*";   N_OK=$((N_OK + 1)); }
warn()    { echo "    ${C_WARN}[WARN]${C_END} $*"; N_WARN=$((N_WARN + 1)); }
fail()    { echo "    ${C_FAIL}[FAIL]${C_END} $*"; N_FAIL=$((N_FAIL + 1)); }
info()    { echo "           $*"; }
section() { echo; echo "${C_HEAD}== $* ==${C_END}"; }

# IPv4 a IPv6 adresy hostu (řádky s CNAME se vynechají)
resolve() {
  { dig +short A "$1"; dig +short AAAA "$1"; } | grep -E '^[0-9.]+$|:'
}

# Vrátí první host ze seznamu, který má adresu v DNS
pick_host() {
  local h
  for h in "$@"; do
    [ -n "$(resolve "$h")" ] && { echo "$h"; return; }
  done
}

fmt_addr() { [[ $1 == *:* ]] && echo "[$1]:$2" || echo "$1:$2"; }

port_open() { timeout 5 bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$1" "$2" 2>/dev/null; }

# Banner + odpověď na EHLO (před zapnutím TLS)
smtp_ehlo() {
  timeout 25 bash -c '
    exec 3<>"/dev/tcp/$1/$2" || exit 1
    re="^[0-9]{3} "
    while IFS= read -r -t 10 l <&3; do echo "$l"; [[ $l =~ $re ]] && break; done
    printf "EHLO %s\r\n" "$3" >&3
    while IFS= read -r -t 10 l <&3; do echo "$l"; [[ $l =~ $re ]] && break; done
    printf "QUIT\r\n" >&3
  ' _ "$1" "$2" "$(hostname -f 2>/dev/null || hostname)" 2>/dev/null | tr -d '\r'
}

# Úvodní pozdrav + odpověď na CAPABILITY (před zapnutím TLS)
imap_caps() {
  timeout 20 bash -c '
    exec 3<>"/dev/tcp/$1/$2" || exit 1
    IFS= read -r -t 10 l <&3 && echo "$l"
    printf "a1 CAPABILITY\r\n" >&3
    while IFS= read -r -t 10 l <&3; do echo "$l"; [[ $l == a1\ * ]] && break; done
    printf "a2 LOGOUT\r\n" >&3
  ' _ "$1" "$2" 2>/dev/null | tr -d '\r'
}

# Otisky certifikátů podle host:port – kontrola, že IPv4 i IPv6 posílají stejný certifikát
declare -A FPR

# check_cert host ip port starttls_proto(smtp|imap|"") strict_name(1|0)
check_cert() {
  local host=$1 ip=$2 port=$3 proto=$4 strict=$5
  local opts=() out leaf nchain code msg tls cipher end days fp san key

  [ -n "$proto" ] && opts=(-starttls "$proto")
  out=$(timeout "$TIMEOUT" openssl s_client -connect "$(fmt_addr "$ip" "$port")" \
        -servername "$host" ${opts[@]+"${opts[@]}"} -showcerts </dev/null 2>&1)
  leaf=$(awk '/-----BEGIN CERTIFICATE-----/{p=1} p{print} /-----END CERTIFICATE-----/{exit}' <<<"$out")

  if [ -z "$leaf" ]; then
    fail "TLS handshake selhal, server neposlal žádný certifikát"
    grep -E 'BYE|errno|error' <<<"$out" | head -2 | while IFS= read -r l; do info "$l"; done
    return
  fi

  # Protokol a šifra
  tls=$(sed -n 's/^ *Protocol *: *//p' <<<"$out" | head -1)
  cipher=$(sed -n 's/^.*Cipher is //p' <<<"$out" | head -1)
  case $tls in
    TLSv1.2|TLSv1.3) ok "Šifrování $tls ($cipher)" ;;
    *)               warn "Zastaralý protokol: ${tls:-neznámý} ($cipher)" ;;
  esac

  # Řetězec certifikátů
  nchain=$(grep -c -- '-----BEGIN CERTIFICATE-----' <<<"$out")
  code=$(sed -n 's/^ *Verify return code: \([0-9]*\).*/\1/p' <<<"$out" | tail -1)
  msg=$(sed -n 's/^ *Verify return code: //p' <<<"$out" | tail -1)
  if [ "$code" = 0 ]; then
    ok "Řetězec certifikátů ověřen (server posílá $nchain cert.)"
  elif [ "$nchain" = 1 ] && { [ "$code" = 20 ] || [ "$code" = 21 ]; }; then
    fail "Neúplný řetězec: server posílá jen koncový certifikát, chybí mezicertifikát (použijte fullchain.pem)"
  else
    fail "Ověření certifikátu selhalo: $msg"
  fi

  # Shoda názvu
  san=$(openssl x509 -noout -ext subjectAltName <<<"$leaf" 2>/dev/null | tail -n +2 | tr -d ' ' | paste -sd' ')
  if openssl x509 -noout -checkhost "$host" <<<"$leaf" 2>/dev/null | grep -q ' does match'; then
    ok "Název $host odpovídá certifikátu"
  elif [ "$strict" = 1 ]; then
    fail "Název $host NEodpovídá certifikátu (obsahuje: ${san:-?})"
  else
    warn "Název $host není v certifikátu (obsahuje: ${san:-?}); pro MTA-STS/DANE ho přidejte"
  fi

  # Platnost
  end=$(openssl x509 -noout -enddate <<<"$leaf"); end=${end#notAfter=}
  days=$(( ($(date -d "$end" +%s) - $(date +%s)) / 86400 ))
  if ! openssl x509 -noout -checkend 0 <<<"$leaf" >/dev/null; then
    fail "Certifikát VYPRŠEL $(date -d "$end" +%F)"
  elif [ "$days" -lt "$WARN_DAYS" ]; then
    warn "Certifikát vyprší brzy: $(date -d "$end" +%F) (zbývá $days dní)"
  else
    ok "Platný do $(date -d "$end" +%F) (zbývá $days dní)"
  fi
  info "Vydavatel: $(openssl x509 -noout -issuer <<<"$leaf" | sed 's/^issuer= *//')"

  # Stejný certifikát na všech adresách
  key="$host:$port"
  fp=$(openssl x509 -noout -fingerprint -sha256 <<<"$leaf")
  if [ -n "${FPR[$key]:-}" ] && [ "${FPR[$key]}" != "$fp" ]; then
    warn "Na jiné adrese ($key) server posílá jiný certifikát, nejspíš některá instance nebyla po obnově restartována"
  fi
  FPR[$key]=$fp
}

# ---------------------------------------------------------------- DNS
section "DNS – $DOMAIN"
mapfile -t MX < <(dig +short MX "$DOMAIN" | sort -n | awk '{sub(/\.$/, "", $2); print $2}')
if [ ${#MX[@]} -eq 0 ]; then
  warn "Doména nemá MX záznam, pošta se doručuje přímo na $DOMAIN"
  MX=("$DOMAIN")
else
  ok "MX: ${MX[*]}"
fi
[ -z "$SMTP_HOST" ] && SMTP_HOST=$(pick_host "smtp.$DOMAIN" "mail.$DOMAIN" "${MX[0]}")
[ -z "$IMAP_HOST" ] && IMAP_HOST=$(pick_host "imap.$DOMAIN" "mail.$DOMAIN" "${MX[0]}")
SMTP_HOST=${SMTP_HOST:-smtp.$DOMAIN}
IMAP_HOST=${IMAP_HOST:-imap.$DOMAIN}
for h in "${MX[@]}" "$SMTP_HOST" "$IMAP_HOST"; do
  ips=$(resolve "$h" | paste -sd' ')
  if [ -n "$ips" ]; then info "$h → $ips"; else fail "$h nemá A ani AAAA záznam"; fi
done

# ---------------------------------------------------------------- SMTP 25
for mx in "${MX[@]}"; do
  section "SMTP 25 / STARTTLS (příjem pošty) – $mx"
  for ip in $(resolve "$mx"); do
    echo "  → $ip"
    ehlo=$(smtp_ehlo "$ip" 25)
    if [ -z "$ehlo" ]; then
      warn "Port 25 nedostupný (může ho blokovat váš poskytovatel připojení)"
      continue
    fi
    if grep -qiE '^250[- ]STARTTLS' <<<"$ehlo"; then
      ok "Nabízí STARTTLS"
    else
      fail "Nenabízí STARTTLS, příchozí pošta chodí nešifrovaně (Postfix: smtpd_tls_security_level = may)"
      continue
    fi
    if grep -qiE '^250[- ]AUTH' <<<"$ehlo"; then
      fail "Nabízí AUTH před zapnutím šifrování (Postfix: smtpd_tls_auth_only = yes)"
    else
      ok "AUTH před zapnutím šifrování nenabízí"
    fi
    check_cert "$mx" "$ip" 25 smtp 0
  done
done

# ---------------------------------------------------------------- SMTP 587 / 465
section "SMTP 587 / STARTTLS (odesílání) – $SMTP_HOST"
for ip in $(resolve "$SMTP_HOST"); do
  echo "  → $ip"
  ehlo=$(smtp_ehlo "$ip" 587)
  if [ -z "$ehlo" ]; then
    warn "Port 587 nedostupný"
    continue
  fi
  if grep -qiE '^250[- ]STARTTLS' <<<"$ehlo"; then
    ok "Nabízí STARTTLS"
  else
    fail "Nenabízí STARTTLS"
    continue
  fi
  if grep -qiE '^250[- ]AUTH' <<<"$ehlo"; then
    fail "Nabízí AUTH před zapnutím šifrování (smtpd_tls_auth_only = yes / smtpd_tls_security_level = encrypt)"
  else
    ok "AUTH před zapnutím šifrování nenabízí"
  fi
  check_cert "$SMTP_HOST" "$ip" 587 smtp 1
done

section "SMTPS 465 (odesílání, implicitní TLS) – $SMTP_HOST"
for ip in $(resolve "$SMTP_HOST"); do
  echo "  → $ip"
  if port_open "$ip" 465; then
    check_cert "$SMTP_HOST" "$ip" 465 "" 1
  else
    info "Port 465 zavřený (v pořádku, pokud klienti používají 587)"
  fi
done

# ---------------------------------------------------------------- IMAP
section "IMAP 143 / STARTTLS – $IMAP_HOST"
for ip in $(resolve "$IMAP_HOST"); do
  echo "  → $ip"
  caps=$(imap_caps "$ip" 143)
  if [ -z "$caps" ]; then
    info "Port 143 zavřený (v pořádku, pokud klienti používají 993)"
    continue
  fi
  if grep -q 'STARTTLS' <<<"$caps"; then
    ok "Nabízí STARTTLS"
  else
    fail "Nenabízí STARTTLS"
    continue
  fi
  if grep -q 'LOGINDISABLED' <<<"$caps"; then
    ok "Přihlášení bez šifrování je zakázané (LOGINDISABLED)"
  else
    fail "Povoluje přihlášení bez šifrování (Dovecot: ssl = required)"
  fi
  check_cert "$IMAP_HOST" "$ip" 143 imap 1
done

section "IMAPS 993 – $IMAP_HOST"
for ip in $(resolve "$IMAP_HOST"); do
  echo "  → $ip"
  if port_open "$ip" 993; then
    check_cert "$IMAP_HOST" "$ip" 993 "" 1
  else
    warn "Port 993 nedostupný"
  fi
done

# ---------------------------------------------------------------- Souhrn
section "Souhrn"
echo "    ${C_OK}OK: $N_OK${C_END}   ${C_WARN}Varování: $N_WARN${C_END}   ${C_FAIL}Chyby: $N_FAIL${C_END}"
[ "$N_FAIL" -eq 0 ]
