#!/usr/bin/env bash
# Kontrola TLS nastavení poštovního serveru (SMTP + IMAP, DANE, MTA-STS) pro zadanou doménu.
#
# Autor: Bc. Josef Jebavý, https://www.josefjebavy.cz/
#
# Použití:  check-mail-tls.sh [-s smtp_host] [-i imap_host] [-w dni] [-r resolver] [-4|-6] domena
#   -s  host pro odesílání pošty (587/465), výchozí smtp.<domena>
#   -i  host pro IMAP (993/143), výchozí imap.<domena>
#   -w  varovat, když certifikát vyprší dřív než za N dní (výchozí 21)
#   -r  DNS resolver pro dotazy (např. 1.1.1.1), užitečné když místní resolver neověřuje DNSSEC
#   -4 / -6  testovat jen IPv4 / jen IPv6 adresy
#
# Když výstup nejde na terminál (cron, roura), skript nic nevypíše, pokud nenajde chybu
# ani varování; při problému vypíše celou zprávu. Na terminálu vypisuje vždy.
#
# Návratový kód: 0 = bez chyb (případně jen varování), 1 = nalezena chyba, 2 = špatné použití

set -u

WARN_DAYS=21
TIMEOUT=15
SMTP_HOST=""
IMAP_HOST=""
RESOLVER=""
USE4=1 USE6=1

usage() { sed -n '6,11s/^# \{0,1\}//p' "$0"; exit 2; }

ARGS=("$@")
while getopts "s:i:w:r:46h" opt; do
  case $opt in
    s) SMTP_HOST=$OPTARG ;;
    i) IMAP_HOST=$OPTARG ;;
    w) WARN_DAYS=$OPTARG ;;
    r) RESOLVER=$OPTARG ;;
    4) USE6=0 ;;
    6) USE4=0 ;;
    *) usage ;;
  esac
done
shift $((OPTIND - 1))
[ $# -eq 1 ] || usage
[[ $WARN_DAYS =~ ^[0-9]+$ ]] || usage
[ "$USE4$USE6" = 00 ] && usage
DOMAIN=${1%.}

# Mimo terminál (cron, roura): spustí se znovu, výstup podrží v proměnné a vypíše ho
# jen při problému. Nevzniká žádný soubor s výstupem.
if [ ! -t 1 ] && [ -z "${CHECK_MAIL_TLS_INNER:-}" ]; then
  out=$(CHECK_MAIL_TLS_INNER=1 "$0" "${ARGS[@]}" 2>&1); rc=$?
  if [ "$rc" -ne 0 ] || grep -qE '\[(FAIL|WARN)\]' <<<"$out"; then printf '%s\n' "$out"; fi
  exit "$rc"
fi

for cmd in openssl dig timeout date awk; do
  command -v "$cmd" >/dev/null || { echo "Chybí příkaz: $cmd" >&2; exit 2; }
done
# Volitelné: potřeba jen pro odeslání výsledku rourou "| ifne mail ..." (při MAILTO v cronu ne)
for cmd in mail ifne; do
  command -v "$cmd" >/dev/null && continue
  case $cmd in
    mail) pkg="mailx, s-nail nebo mailutils" ;;
    ifne) pkg="moreutils" ;;
  esac
  # červeně, jen když chybový výstup jde na terminál (do e-mailu by se dostaly řídicí znaky)
  if [ -t 2 ]; then r=$'\e[1;31m' e=$'\e[0m'; else r="" e=""; fi
  echo "${r}UPOZORNĚNÍ: chybí příkaz $cmd (balík $pkg); výsledek nepůjde odeslat rourou \"| ifne mail\", MAILTO v cronu funguje i bez něj${e}" >&2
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
# chyba, nebo jen varování podle toho, zda klient certifikát opravdu ověřuje
bad()     { if [ "$1" = 1 ]; then shift; fail "$@"; else shift; warn "$@"; fi; }

dq() { dig ${RESOLVER:+"@$RESOLVER"} "$@"; }

# Má odpověď příznak AD (ověřeno DNSSEC)?
dnssec_ad() { dq +adflag +noall +comments "$@" 2>/dev/null | grep -qE '^;; flags:[^;]* ad[ ;]'; }

# IPv4 a IPv6 adresy hostu (řádky s CNAME se vynechají)
resolve() {
  { dq +short A "$1"; dq +short AAAA "$1"; } | grep -E '^[0-9.]+$|:'
}

# Adresy, které se budou testovat (podle -4/-6 a dostupnosti IPv6 z tohoto stroje)
targets() {
  resolve "$1" | while IFS= read -r a; do
    if [[ $a == *:* ]]; then [ "$USE6" = 1 ] && echo "$a"; else [ "$USE4" = 1 ] && echo "$a"; fi
  done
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
# Záznamy TLSA podle MX hostu (řádky "usage selector mtype hex")
declare -A TLSA

# check_cert host ip port starttls_proto(smtp|imap|"") strict(1|0) [tlsa_records]
#   strict=1: klienti certifikát ověřují (MUA, MTA-STS) → problém je chyba
#   strict=0: příjem na portu 25 bez MTA-STS/DANE → odesílatelé certifikát neověřují, jen varování
check_cert() {
  local host=$1 ip=$2 port=$3 proto=$4 strict=$5 tlsa=${6:-}
  local opts=() out leaf nchain code msg tls cipher end days fp san key r dane="" dane_ee=0

  [ -n "$proto" ] && opts=(-starttls "$proto")
  if [ -n "$tlsa" ]; then
    opts+=(-dane_tlsa_domain "$host")
    while IFS= read -r r; do opts+=(-dane_tlsa_rrdata "$r"); done <<<"$tlsa"
  fi
  out=$(timeout "$TIMEOUT" openssl s_client -connect "$(fmt_addr "$ip" "$port")" \
        -servername "$host" ${opts[@]+"${opts[@]}"} -showcerts </dev/null 2>&1)
  leaf=$(awk '/-----BEGIN CERTIFICATE-----/{p=1} p{print} /-----END CERTIFICATE-----/{exit}' <<<"$out")

  # Pozor: bez certifikátu openssl klidně vypíše "Verify return code: 0 (ok)"
  if [ -z "$leaf" ]; then
    fail "TLS handshake selhal, server neposlal žádný certifikát"
    grep -E 'BYE|errno|error' <<<"$out" | head -2 | while IFS= read -r l; do info "$l"; done
    return
  fi

  # Protokol a šifra. Řádek "New, TLSv1.3, Cipher is ..." vypisují všechny verze openssl,
  # řádek "Protocol :" jen některé (u TLS 1.3 v openssl 1.1.1 často chybí).
  tls=$(sed -n 's/^New, *\([A-Za-z0-9.]*\), *Cipher is.*/\1/p' <<<"$out" | head -1)
  cipher=$(sed -n 's/^.*Cipher is *//p' <<<"$out" | head -1 | tr -d '[:space:]')
  [ -z "$tls" ] && tls=$(sed -n 's/^ *Protocol *: *//p' <<<"$out" | head -1 | tr -d '[:space:]')
  # Šifry TLS_AES_*, TLS_CHACHA20_* existují jen v TLS 1.3
  [ -z "$tls" ] && [[ $cipher == TLS_* ]] && tls=TLSv1.3
  case $tls in
    TLSv1.2|TLSv1.3) ok "Šifrování $tls ($cipher)" ;;
    "")              warn "Verzi protokolu se nepodařilo zjistit (šifra: ${cipher:-?}); zkuste novější openssl" ;;
    *)               warn "Zastaralý protokol: $tls ($cipher), povolte jen TLSv1.2 a novější" ;;
  esac

  # Řetězec certifikátů (a případně DANE – pak openssl ověřuje proti TLSA, ne proti CA)
  nchain=$(grep -c -- '-----BEGIN CERTIFICATE-----' <<<"$out")
  code=$(sed -n 's/^ *Verify return code: \([0-9]*\).*/\1/p' <<<"$out" | tail -1)
  msg=$(sed -n 's/^ *Verify return code: //p' <<<"$out" | tail -1)
  if [ -n "$tlsa" ]; then
    dane=$(grep -m1 '^DANE TLSA .* matched' <<<"$out")
    if [ "$code" = 0 ] && [ -n "$dane" ]; then
      ok "DANE: certifikát odpovídá TLSA (${dane#DANE TLSA })"
      [[ $dane == "DANE TLSA 3 "* ]] && dane_ee=1
    else
      fail "DANE: certifikát NEodpovídá žádnému záznamu TLSA ($msg), servery s DANE poštu nedoručí"
      info "Klíč se při obnově změnil? Aktualizujte TLSA, nebo obnovujte se stejným klíčem (certbot --reuse-key)"
    fi
  fi
  if [ "$dane_ee" = 1 ]; then
    info "DANE-EE (3 x x): důvěryhodnost CA, název ani platnost se neověřují, rozhoduje jen klíč"
  elif [ -z "$tlsa" ] && [ "$code" = 0 ]; then
    ok "Řetězec certifikátů ověřen (server posílá $nchain cert.)"
  elif [ -z "$tlsa" ] && [ "$nchain" = 1 ] && { [ "$code" = 20 ] || [ "$code" = 21 ]; }; then
    bad "$strict" "Neúplný řetězec: server posílá jen koncový certifikát, chybí mezicertifikát (použijte fullchain.pem)"
  elif [ -z "$tlsa" ]; then
    bad "$strict" "Ověření certifikátu proti CA selhalo: $msg"
  fi

  # Shoda názvu
  san=$(openssl x509 -noout -ext subjectAltName <<<"$leaf" 2>/dev/null | tail -n +2 | tr -d ' ' | paste -sd' ')
  if openssl x509 -noout -checkhost "$host" <<<"$leaf" 2>/dev/null | grep -q ' does match'; then
    ok "Název $host odpovídá certifikátu"
  elif [ "$dane_ee" = 1 ]; then
    info "Název $host není v certifikátu (u DANE-EE nevadí)"
  elif [ "$strict" = 1 ]; then
    fail "Název $host NEodpovídá certifikátu (obsahuje: ${san:-?})"
  else
    warn "Název $host není v certifikátu (obsahuje: ${san:-?}); pro MTA-STS ho přidejte"
  fi

  # Platnost
  end=$(openssl x509 -noout -enddate <<<"$leaf"); end=${end#notAfter=}
  days=$(( ($(date -d "$end" +%s) - $(date +%s)) / 86400 ))
  if ! openssl x509 -noout -checkend 0 <<<"$leaf" >/dev/null; then
    if [ "$dane_ee" = 1 ]; then info "Certifikát vypršel $(date -d "$end" +%F) (u DANE-EE nevadí)"
    else bad "$strict" "Certifikát VYPRŠEL $(date -d "$end" +%F)"; fi
  elif [ "$days" -lt "$WARN_DAYS" ] && [ "$dane_ee" = 0 ]; then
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

# Naplní pole TG adresami hostu k testování; když žádná nezbude, vysvětlí proč
set_targets() {
  mapfile -t TG < <(targets "$1")
  if [ ${#TG[@]} -eq 0 ] && [ -n "$(resolve "$1")" ]; then
    warn "Host má jen adresy, které z tohoto stroje nelze testovat (-4/-6 nebo chybí IPv6 konektivita)"
  fi
}

# ---------------------------------------------------------------- IPv6 z tohoto stroje
if [ "$USE6" = 1 ] && command -v ip >/dev/null && ! ip -6 route get 2001:4860:4860::8888 >/dev/null 2>&1; then
  USE6=0
  NO_IPV6_HERE=1
fi
if [ "$USE4" = 0 ] && [ "$USE6" = 0 ]; then
  echo "Tento stroj nemá IPv6 konektivitu, test jen přes IPv6 (-6) nelze provést" >&2; exit 2
fi

# ---------------------------------------------------------------- DNS
section "DNS – $DOMAIN"
[ "${NO_IPV6_HERE:-0}" = 1 ] && info "Tento stroj nemá IPv6 konektivitu, IPv6 adresy se netestují (není to chyba serveru)"
mapfile -t MX < <(dq +short MX "$DOMAIN" | sort -n | awk '{sub(/\.$/, "", $2); print $2}')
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

# ---------------------------------------------------------------- DNSSEC / DANE
section "DNSSEC / DANE – $DOMAIN"
VALIDATING=0
if dnssec_ad SOA .; then
  VALIDATING=1
else
  info "Resolver ${RESOLVER:-(systémový)} neověřuje DNSSEC, podpis zón nelze zjistit (zkuste -r 1.1.1.1)"
fi
if [ "$VALIDATING" = 1 ]; then
  if dnssec_ad MX "$DOMAIN"; then ok "Zóna $DOMAIN je podepsaná DNSSEC"
  else info "Zóna $DOMAIN není podepsaná DNSSEC (DANE pak nelze použít)"; fi
fi
ANY_TLSA=0
for mx in "${MX[@]}"; do
  t=$(dq +short TLSA "_25._tcp.$mx" | awk 'NF>=4 {d=""; for (i=4; i<=NF; i++) d=d $i; print $1, $2, $3, d}')
  if [ -z "$t" ]; then
    info "$mx: žádný záznam TLSA (_25._tcp.$mx)"
    continue
  fi
  ANY_TLSA=1
  if [ "$VALIDATING" = 1 ] && ! dnssec_ad TLSA "_25._tcp.$mx"; then
    fail "$mx: TLSA existuje, ale není ověřen DNSSEC – odesílající servery ho ignorují"
  else
    ok "$mx: TLSA $(awk '{print $1, $2, $3}' <<<"$t" | paste -sd',')"
    TLSA[$mx]=$t
  fi
done

# ---------------------------------------------------------------- MTA-STS / TLS-RPT
section "MTA-STS / TLS-RPT – $DOMAIN"
STS_MODE=""
sts_txt=$(dq +short TXT "_mta-sts.$DOMAIN" | tr -d '"' | grep -i 'v=STSv1')
if [ -z "$sts_txt" ]; then
  info "MTA-STS není nastaveno (_mta-sts.$DOMAIN)"
elif ! command -v curl >/dev/null; then
  info "MTA-STS: $sts_txt (politiku nelze stáhnout, chybí curl)"
  STS_MODE=unknown
else
  policy=$(curl -fsS --max-time "$TIMEOUT" "https://mta-sts.$DOMAIN/.well-known/mta-sts.txt" 2>&1 | tr -d '\r')
  STS_MODE=$(sed -n 's/^mode: *//p' <<<"$policy" | head -1)
  if [ -z "$STS_MODE" ]; then
    fail "MTA-STS: TXT záznam existuje, ale politiku z https://mta-sts.$DOMAIN/.well-known/mta-sts.txt nelze načíst"
    info "${policy:0:200}"
    STS_MODE=unknown
  else
    ok "MTA-STS politika: mode $STS_MODE, max_age $(sed -n 's/^max_age: *//p' <<<"$policy")"
    mapfile -t pats < <(sed -n 's/^mx: *//p' <<<"$policy")
    for mx in "${MX[@]}"; do
      m=0
      for p in "${pats[@]}"; do
        # shellcheck disable=SC2053  # záměrně glob (*.example.com)
        if [[ $p == \*.* ]]; then [[ $mx == *."${p#\*.}" && ${mx%."${p#\*.}"} != *.* ]] && m=1
        else [ "$mx" = "$p" ] && m=1; fi
      done
      if [ "$m" = 1 ]; then ok "MX $mx je v politice MTA-STS"
      else bad "$([ "$STS_MODE" = enforce ] && echo 1 || echo 0)" "MX $mx NENÍ v politice MTA-STS (mx: ${pats[*]})"; fi
    done
  fi
fi
rpt=$(dq +short TXT "_smtp._tls.$DOMAIN" | tr -d '"' | grep -i 'v=TLSRPTv1')
if [ -n "$rpt" ]; then ok "TLS-RPT: $rpt"; else info "TLS-RPT není nastaveno (_smtp._tls.$DOMAIN), hlášení o chybách TLS nepřijdou"; fi
[ "$ANY_TLSA" = 0 ] && [ -z "$sts_txt" ] && \
  info "Bez DANE i MTA-STS lze STARTTLS na portu 25 odposlechem potlačit; certifikát tam odesílatelé neověřují"

# Na portu 25 certifikát ověřují jen odesílatelé s MTA-STS (enforce/testing)
STRICT25=0
[ -n "$STS_MODE" ] && [ "$STS_MODE" != none ] && STRICT25=1

# ---------------------------------------------------------------- SMTP 25
for mx in "${MX[@]}"; do
  section "SMTP 25 / STARTTLS (příjem pošty) – $mx"
  set_targets "$mx"
  for ip in ${TG[@]+"${TG[@]}"}; do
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
    check_cert "$mx" "$ip" 25 smtp "$STRICT25" "${TLSA[$mx]:-}"
  done
done

# ---------------------------------------------------------------- SMTP 587 / 465
section "SMTP 587 / STARTTLS (odesílání) – $SMTP_HOST"
set_targets "$SMTP_HOST"
for ip in ${TG[@]+"${TG[@]}"}; do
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
set_targets "$SMTP_HOST"
for ip in ${TG[@]+"${TG[@]}"}; do
  echo "  → $ip"
  if port_open "$ip" 465; then
    check_cert "$SMTP_HOST" "$ip" 465 "" 1
  else
    info "Port 465 zavřený (implicitní TLS je proti potlačení STARTTLS odolnější než 587)"
  fi
done

# ---------------------------------------------------------------- IMAP
section "IMAP 143 / STARTTLS – $IMAP_HOST"
set_targets "$IMAP_HOST"
for ip in ${TG[@]+"${TG[@]}"}; do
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
set_targets "$IMAP_HOST"
for ip in ${TG[@]+"${TG[@]}"}; do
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
