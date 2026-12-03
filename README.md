# linux-scripts

## check-mail-tls.sh

Kontrola TLS nastavení poštovního serveru (Postfix, Dovecot a jiné) pro zadanou doménu.
Doprovodný článek: [Certifikát na poštovním serveru: malé chyby mohou přinést velké potíže](https://www.root.cz/clanky/certifikat-na-postovnim-serveru-male-chyby-mohou-prinest-velke-potize/) (Root.cz).

```
check-mail-tls.sh [-s smtp_host] [-i imap_host] [-w dni] [-r resolver] [-4|-6] domena
```

| Volba | Význam |
|-------|--------|
| `-s`  | host pro odesílání pošty (587/465), výchozí `smtp.<domena>`, pak `mail.<domena>`, pak první MX |
| `-i`  | host pro IMAP (143/993), výchozí `imap.<domena>`, pak `mail.<domena>`, pak první MX |
| `-w`  | varovat, když certifikát vyprší dřív než za N dní (výchozí 21) |
| `-r`  | DNS resolver pro dotazy, např. `1.1.1.1`; potřeba, když místní resolver neověřuje DNSSEC |
| `-4` / `-6` | testovat jen IPv4 / jen IPv6 adresy |

Na terminálu skript vypisuje vždy celou zprávu. Když výstup nejde na terminál (cron, roura),
nevypíše nic, pokud nenajde chybu ani varování; při problému vypíše celou zprávu.

Návratový kód: `0` bez chyb (nanejvýš varování), `1` nalezena chyba, `2` špatné použití.

Potřebuje: bash, `openssl` (1.1.1 nebo novější), `dig`, `timeout`, GNU `date`, `awk`;
volitelně `curl` (stažení politiky MTA-STS), `ip` (zjištění IPv6 konektivity) a `mail` + `ifne`
(odeslání výsledku rourou z cronu, viz níže). Když volitelný `mail` nebo `ifne` chybí, skript to
na začátku oznámí a pokračuje.

### Co kontroluje

- **DNS**: záznamy MX, adresy A/AAAA pro MX, SMTP a IMAP host.
- **DNSSEC a DANE**: zda je zóna podepsaná, zda mají MX servery záznam TLSA (`_25._tcp.<mx>`)
  a zda certifikát na portu 25 záznamu TLSA opravdu odpovídá (ověřuje `openssl s_client -dane_tlsa_rrdata`).
  TLSA v nepodepsané zóně je chyba, protože ho odesílající servery ignorují.
- **MTA-STS a TLS-RPT**: záznam `_mta-sts`, stažení politiky, režim, zda jsou všechny MX v politice;
  záznam `_smtp._tls` pro hlášení chyb.
- **Port 25 (příjem)**: STARTTLS, zda server nenabízí AUTH před zapnutím šifrování, certifikát.
- **Porty 587, 465 (odesílání) a 143, 993 (IMAP)**: STARTTLS / implicitní TLS, AUTH před TLS,
  `LOGINDISABLED` u IMAP, certifikát.
- **Certifikát**: verze TLS (jen TLSv1.2 a TLSv1.3 je v pořádku), úplnost řetězce (chybějící
  mezicertifikát = použit `cert.pem` místo `fullchain.pem`), shoda názvu, platnost,
  stejný certifikát na všech adresách (IPv4 i IPv6) – jinak některá instance nebyla po obnově restartována.

### Jak přísně se hodnotí port 25

Odesílající servery certifikát na portu 25 běžně neověřují (oportunistické TLS). Proto:

- **bez MTA-STS a DANE** je nedůvěryhodný, cizí nebo prošlý certifikát jen *varování*. Self-signed
  certifikát s dlouhou platností je tu legitimní volba;
- **s MTA-STS** (`enforce` nebo `testing`) je to *chyba* – odesílatelé s MTA-STS by poštu nedoručili;
- **s DANE** rozhoduje shoda se záznamem TLSA. U DANE-EE (`3 1 1`) se důvěryhodnost CA, název
  ani platnost nekontrolují, rozhoduje jen veřejný klíč.

Pro klientské porty (587, 465, 143, 993) jsou problémy s certifikátem vždy chyba, protože poštovní
klienti certifikát ověřují.

### Poznámky

- **IPv6**: pokud stroj, ze kterého skript spouštíte, nemá IPv6 konektivitu, IPv6 adresy se přeskočí
  (dříve se to hlásilo jako chyba serveru). Vynutit lze `-4` nebo `-6`.
- **Port 25** bývá u domácích připojení odchozí blokovaný; skript pak hlásí, že je nedostupný.
  Spusťte ho z VPS, nebo použijte online tester (např. <https://www.immuniweb.com/ssl/>,
  <https://www.checktls.com/>, pro DANE <https://dane.sys4.de/>).
- **DANE a obnova certifikátu**: TLSA s selektorem 1 obsahuje otisk veřejného klíče. Pokud ACME klient
  při obnově vygeneruje nový klíč, TLSA přestane platit a servery s DANE (Postfix, Exim, Exchange Online,
  Gmail) poštu nedoručí. Obnovujte se stejným klíčem (`certbot renew --reuse-key`), nebo publikujte
  TLSA pro nový klíč s předstihem. Vygenerování záznamu:
  ```
  openssl x509 -in cert.pem -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum
  # → _25._tcp.mx.example.com. IN TLSA 3 1 1 <hash>
  ```
- **Odchozí DANE** v Postfixu (ověřování cizích serverů při odesílání):
  ```
  smtp_dns_support_level = dnssec
  smtp_tls_security_level = dane
  ```
  Vyžaduje lokální validující resolver (např. Unbound).
- Pokud server neposlal žádný certifikát, `openssl s_client` přesto může vypsat
  `Verify return code: 0 (ok)`. Skript to rozpozná a hlásí jako chybu.

### Spouštění z cronu

Výstup není potřeba ukládat do souboru. Mimo terminál skript při bezproblémovém stavu nic nevypíše,
takže stačí nechat e-mail poslat cron:

```
MAILTO=admin@example.com
0 7 * * 1  /usr/local/bin/check-mail-tls.sh example.com
```

Cron pošle e-mail jen tehdy, když skript něco vypíše, tedy při chybě nebo varování. Přijde i tehdy,
když se skript vůbec nespustí (špatná cesta, chybějící `openssl` apod.).

Pokud chcete jiný předmět nebo adresáta, stačí roura. `ifne` (balík moreutils) spustí `mail` jen při
neprázdném vstupu:

```
0 7 * * 1  /usr/local/bin/check-mail-tls.sh example.com 2>&1 | ifne mail -s "Chyba TLS mail serveru" admin@example.com
```

Skript ke spuštění nepotřebuje práva roota, takže ho lze spouštět pod neprivilegovaným uživatelem.
