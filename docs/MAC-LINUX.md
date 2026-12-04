# macOS och Linux

WinCompliance granskar även Mac-datorer och Linux-servrar/-klienter med samma kontroller, samma ISO/IEC 27002:2022-
koppling och samma rapporter som för Windows. En flottrapport kan blanda Windows, macOS och Linux; varje dator
visas med sitt operativsystem och rapporten kan filtreras per OS.

**Ingenting behöver installeras på Mac- och Linuxdatorerna.** Skanningen är skriven i POSIX `sh` och `awk`
(`unix/wincompliance.sh`), som finns i varje macOS- och Linuxsystem från början, också i minimala
serverinstallationer och containrar (Alpine/busybox). Varken PowerShell eller Python behövs. Resultatet är
samma JSON-format som från Windows, så `wincompliance.ps1 merge` bygger en gemensam flottrapport.

Allt är **läsande**: skanningen ändrar ingenting på datorn. `--remediate` gäller bara Windows-kontroller.

## Vad som kontrolleras

| | Linux | macOS |
|---|---|---|
| Automatiska kontroller | 165 + 23 webbläsarkontroller + EOL | 56 + 24 webbläsarkontroller + EOL |
| Underlag | CIS Benchmarks (Ubuntu, Debian, RHEL-familjen, SUSE) | CIS Apple macOS Benchmark, Apple Platform Deployment |
| Distributioner/versioner | Ubuntu, Debian, RHEL, Rocky, AlmaLinux, Oracle Linux, CentOS, SLES, openSUSE, Fedora, Amazon Linux | macOS 11 och senare |

**Linux:** filsystem och kärnmoduler (cramfs, usb-storage m.fl., separata partitioner och nodev/nosuid/noexec),
kärnhärdning (ASLR, ptrace, dmesg, core dumps, kernel-parametrar på kommandoraden), nätverksparametrar
(IP-forwarding, redirects, source routing, SYN cookies), värdbrandvägg (ufw, firewalld, nftables, iptables och
default deny), SSH-serverns inställningar (root-inloggning, lösenord, krypton, MAC, nyckelutbyte, banner,
tidsgränser, åtkomstlistor, nyckelfilernas rättigheter), lösenordspolicy och PAM (längd, komplexitet, historik,
låsning, lösenordsålder, hash-algoritm), konton (tomma lösenord, flera UID 0, systemkonton med skal,
sudo-gruppens storlek), sudo (lösenord, timeout, logg, use_pty), filrättigheter (passwd/shadow/group, cron,
/tmp sticky bit, sshd_config, sudoers), loggning och auditd (tjänst, regler för identitet, sudo, inloggningar,
tid, nätverk, MAC, rättighetsändringar, misslyckade filåtkomster, mount, borttagning, kärnmoduler,
låst konfiguration), journald/rsyslog, onödiga tjänster (telnet, rsh, FTP, TFTP, Avahi, CUPS, NFS, Samba,
SNMP m.fl.), uppdateringar (distributionens livscykel, väntande säkerhetsuppdateringar, automatiska
uppdateringar, paketsignaturer, omstart som väntar, diskutrymme), AppArmor/SELinux, EDR/antivirus
(Defender for Endpoint, CrowdStrike, SentinelOne m.fl.), filintegritet (AIDE m.fl.), LUKS-kryptering av
rotfilsystemet (klienter) och tidssynkronisering.

**macOS:** FileVault, Gatekeeper, System Integrity Protection, programbrandväggen (på, stealth, loggning),
MDM-registrering, automatiska uppdateringar (kontroll, nedladdning, säkerhetssvar, macOS, App Store),
väntande uppdateringar, macOS-versionens livscykel, XProtect-definitionernas ålder, lösenordspolicy
(konfigurationsprofil eller pwpolicy: längd, låsning, ålder, historik), inloggningsfönstret (gäst,
automatisk inloggning, lösenordstips, juridisk text), skärmlås, root-kontot, administratörsgruppens storlek,
hemkataloger och /Applications, delning (fjärrstyrning, skärmdelning, fildelning, fjärrinloggning,
Internetdelning, innehållscache, AirDrop, skrivardelning, Apple Remote Desktop), SSH-inställningar när
fjärrinloggning är på, säkerhetsgranskning (auditd och flaggor), installationsloggens lagringstid och sudo.

**Webbläsare (macOS och Linux):** samma policyer som på Windows för Chrome, Edge och Firefox, men lästa från
konfigurationsprofiler (macOS) och från de hanterade policyfilerna (Linux, t.ex.
`/etc/opt/chrome/policies/managed/*.json` och `/etc/firefox/policies/policies.json`).

Lista kontrollerna:

```bash
sh unix/wincompliance.sh list                        # kontrollerna för det här systemet
sh unix/wincompliance.sh list --os macos --profile baseline
```

## Förutsättningar

- **Inga extra program.** `sh`, `awk` och vanliga systemverktyg räcker. Motorn fungerar med alla vanliga
  awk-varianter: mawk (Debian/Ubuntu), gawk (RHEL-familjen, SUSE), awk i macOS och busybox (Alpine). CI testar
  dem alla, plus äldre utgåvor som Debian 11 och Ubuntu 22.04.
- **root** (sudo) för full täckning. Utan root kan bland annat `/etc/shadow`, sudoers, `sshd -T` och
  brandväggsreglerna inte läsas, och de kontrollerna visas då som *Skipped*.
- Skanningen använder sådant som redan finns i systemet (`systemctl`, `sysctl`, `dpkg`/`rpm`, `sshd -T`,
  `fdesetup`, `plutil` osv.) och hoppar över det som saknas.
- PowerShell behövs bara på **kontrollerdatorn** som startar SSH-skanningar eller bygger flottrapporten
  (`remote`, `merge`, `package`): en Windows-dator med den inbyggda Windows PowerShell 5.1, eller vilken dator som
  helst (Windows, Mac, Linux) med PowerShell 7.

## Installera

```sh
curl -fsSL https://raw.githubusercontent.com/clbi/ComplianceCheckerCrossPlatform-CCCP/main/install.sh | sudo sh
sudo wincompliance scan
```

Installationen hamnar i `/opt/wincompliance` med kommandot `/usr/local/bin/wincompliance` (utan sudo:
`~/.local/share/wincompliance` och `~/.local/bin/wincompliance`). Kör samma rad igen för att uppdatera och
`... | sudo sh -s -- --uninstall` för att ta bort. Bara `sh`, `tar`, `gzip` och `curl` eller `wget` används.
Andra mappar, versioner och offlineinstallation från en egen .tar.gz: se README.

AD-anslutna Linux- och Macdatorer kan listas med `wincompliance.ps1 targets --platform linux,macos -o unix.txt`
från en Windowsdator i domänen (se [REMOTE-SCANNING.md](REMOTE-SCANNING.md)).

## Skanna en dator

```bash
git clone https://github.com/clbi/ComplianceCheckerCrossPlatform-CCCP.git && cd ComplianceCheckerCrossPlatform-CCCP
sudo sh unix/wincompliance.sh scan                        # ISO 27002-profilen, konsol + HTML i ./reports
sudo sh unix/wincompliance.sh scan --profile baseline --format all --output /tmp/wc
sh unix/wincompliance.sh help                             # alla alternativ
```

Alternativen är desamma som för `wincompliance.ps1 scan` (`--profile`, `--app`, `--check`, `--control`,
`--category`, `--severity`, `--format`, `--output`, `--name`, `--fail-on`, `--checks-path`, `--data` …).
Rapportformaten är `console`, `json`, `html` och `csv` (SARIF finns bara på Windows). Har datorn PowerShell
ändå fungerar `pwsh ./wincompliance.ps1 scan` också; den lämnar då över till sh-motorn.

Exitkoderna är desamma som på Windows: 0 = godkänd, 1 = avvikelser, 2 = fel i anropet eller kontroller som
inte kunde köras.

## A. Skanna många datorer över SSH

`remote --transport ssh` skannar macOS- och Linuxdatorer från en kontrollerdator med vilket operativsystem som
helst. Kontrollerdatorn behöver PowerShell (Windows PowerShell 5.1 eller PowerShell 7) och OpenSSH-klienten (`ssh`), som redan finns i Windows 10/11,
macOS och Linux. Målen behöver bara en SSH-server med nyckelinloggning.

```bash
# linux.txt: en dator per rad, valfritt med användare och port: web1, root@db1, audit@10.0.0.5:2222
pwsh ./wincompliance.ps1 remote --transport ssh --computers linux.txt --ssh-user audit --sudo --profile baseline

# Egen nyckel, okända värdnycklar accepteras första gången, 64 datorer åt gången
pwsh ./wincompliance.ps1 remote --transport ssh --computers macs.txt --ssh-key ~/.ssh/wincompliance \
     --ssh-option StrictHostKeyChecking=accept-new --sudo --throttle 64
```

| Alternativ | Betydelse |
|---|---|
| `--transport ssh` | SSH i stället för WinRM |
| `--ssh-user <namn>` | Användare (annars den i `~/.ssh/config` eller ditt eget namn). `user@host` i listan går före |
| `--ssh-key <fil>` | Privat nyckel. Annars används ssh-agent och `~/.ssh/config` |
| `--ssh-option <a=b,...>` | Extra `-o`-inställningar till ssh, t.ex. `ProxyJump=bastion` |
| `--sudo` | Kör skanningen med `sudo -n /bin/sh` (kräver lösenordsfri sudo för kontot, se nedan) |
| `--port` | Standardport för SSH (annars 22 eller `host:port` i listan) |

Övriga alternativ (`--profile`, `--app`, `--check`, `--throttle`, `--timeout`, `--output` m.fl.) fungerar
som för WinRM, och resultatet blir detsamma: en rapport per dator plus `fleet-report.html`, se
[REMOTE-SCANNING.md](REMOTE-SCANNING.md#resultatet).

**Vad som händer på varje dator:** ssh öppnar en anslutning utan lösenordsfrågor (`BatchMode`). Verktyget
skickas som en `.tar.gz` över anslutningen till en privat temporär mapp (`mktemp`, rättigheter 700), packas upp
med `gzip` och `tar` och `unix/remote-scan.sh` kör skanningen. Resultatet (JSON, komprimerat med gzip och
kodat med base64) skickas tillbaka mellan två markeringsrader, och mappen tas bort när anslutningen stängs.
Ingenting installeras och inga filer lämnas kvar. En dator som inte svarar rapporteras som *Unreachable* och en
skanning som misslyckas som *Failed* med orsaken.

Windows-datorer skannas med WinRM (standard), inte över SSH.

### Ett eget konto för skanningen (rekommenderas)

```bash
# På varje mål (eller via Ansible, se nedan)
sudo useradd -m -s /bin/sh wcaudit
sudo install -d -m 700 -o wcaudit ~wcaudit/.ssh
echo 'from="10.0.0.10",no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty ssh-ed25519 AAAA... wincompliance' \
  | sudo tee ~wcaudit/.ssh/authorized_keys
# Lösenordsfri sudo för skanningen (fjärrkommandot kör "sudo -n /bin/sh unix/remote-scan.sh ..."):
echo 'wcaudit ALL=(root) NOPASSWD: /bin/sh' | sudo tee /etc/sudoers.d/wincompliance && sudo chmod 440 /etc/sudoers.d/wincompliance
```

Observera att lösenordsfri sudo för `/bin/sh` i praktiken ger kontot root-behörighet. Skydda nyckeln därefter
(`from=`-begränsning, egen nyckel bara för skanningen, nyckeln lagrad på kontrollerdatorn med begränsad åtkomst).
Utan `--sudo` fungerar skanningen också, men med lägre täckning.

## B. Schemalagd självskanning

För datorer som inte nås med SSH (bärbara Mac-datorer, andra nät) skannar datorn sig själv som root enligt ett
schema och levererar resultatet till en monterad filresurs och/eller Azure Blob Storage. Skriptet
`deploy/register-wincompliance-scan.sh` installerar verktyget i `/opt/wincompliance` och skapar schemat:

| System | Schema |
|---|---|
| macOS | LaunchDaemon `/Library/LaunchDaemons/se.wincompliance.scan.plist` |
| Linux med systemd | `wincompliance-scan.service` + `wincompliance-scan.timer` (med `RandomizedDelaySec` och `Persistent`) |
| Linux utan systemd | `/etc/cron.d/wincompliance` |

Varje körning görs av `deploy/wincompliance-host-scan.sh` (POSIX sh). Uppladdning till Azure Blob använder
`curl`, som finns i macOS och i nästan alla Linuxinstallationer.

```bash
# Skapa verktygspaketet en gång (på valfri dator med repot och PowerShell 7)
pwsh ./wincompliance.ps1 package --output ./wincompliance-tool.tar.gz

# Leverera till en monterad SMB/NFS-resurs, varje måndag 09:00 + upp till 4 timmars slumpfördröjning
sudo sh deploy/register-wincompliance-scan.sh --tool ./wincompliance-tool.tar.gz --result-path /mnt/wincompliance/results

# Leverera till Azure Blob (SAS med bara create/write), dagligen, baseline-profilen, kör en gång direkt
sudo sh deploy/register-wincompliance-scan.sh --tool ./wincompliance-tool.tar.gz \
     --upload-url 'https://konto.blob.core.windows.net/wincompliance?sv=...&sp=cw&sig=...' \
     --schedule daily --at 07:30 --scan-args '--profile baseline' --run-now

# Ta bort schemat och /opt/wincompliance
sudo sh deploy/register-wincompliance-scan.sh --unregister
```

`--tool` kan vara en mapp (t.ex. en klon av repot), en `.tar.gz` eller en `.zip` (kräver `unzip`, som finns i
macOS). Alla alternativ: `sh deploy/register-wincompliance-scan.sh --help`. Inställningarna (inklusive
SAS-adressen) sparas i `/opt/wincompliance/wincompliance.conf` som bara root kan läsa, och senaste körningens
logg i `/opt/wincompliance/last-run.log`. Filerna som levereras heter `<dator>.json`, `<dator>.html` och
`<dator>.status.json`, precis som från Windows-datorerna, så samma `merge` bygger en gemensam flottrapport:

```bash
pwsh ./wincompliance.ps1 merge --input /mnt/wincompliance/results --computers alla-datorer.txt --max-age 14
```

En enstaka skanning med leverans, utan schema:

```bash
sudo sh deploy/wincompliance-host-scan.sh --tool ./wincompliance-tool.tar.gz --result-path /mnt/wincompliance/results
```

### Jamf Pro och Intune (macOS)

1. Lägg `wincompliance-tool.tar.gz` i ett paket som installeras till t.ex. `/Library/Application Support/WinCompliance/`.
2. Kör ett skript som root (Jamf: *Scripts* i en policy, Intune: *macOS shell script*, kör som *root*):

   ```bash
   #!/bin/sh
   P="/Library/Application Support/WinCompliance/wincompliance-tool.tar.gz"
   T=$(mktemp -d) && gzip -dc "$P" | (cd "$T" && tar -xf -) && \
   /bin/sh "$T/deploy/register-wincompliance-scan.sh" --tool "$P" --upload-url 'https://...?sv=...' --run-now
   rc=$?; rm -rf "$T"; exit $rc
   ```

3. Hämta resultaten från blob-containern (t.ex. `azcopy copy` eller Azure Storage Explorer) och kör `merge`.

Inget PowerShell-paket behöver delas ut till Mac-datorerna.

### Ansible (Linux och macOS)

`deploy/ansible/wincompliance.yml` är ett exempel som antingen skannar direkt och hämtar resultatfilerna till
kontrollerdatorn, eller installerar den schemalagda självskanningen:

```bash
pwsh ./wincompliance.ps1 package --output ./wincompliance-tool.tar.gz

# Skanna alla värdar i inventariet nu och bygg flottrapporten
ansible-playbook -i inventory deploy/ansible/wincompliance.yml -e wincompliance_mode=scan
pwsh ./wincompliance.ps1 merge --input ./wincompliance-results

# Installera veckovis självskanning som levererar till Azure Blob
ansible-playbook -i inventory deploy/ansible/wincompliance.yml -e wincompliance_mode=schedule \
    -e wincompliance_upload_url='https://konto.blob.core.windows.net/wincompliance?sv=...'
```

Playbooken installerar ingenting på målen utöver verktygsmappen (för schemat).

### Skicka till CCCP Server

`--server https://cccp.example.com --enrollment-token <token>` till `register-wincompliance-scan.sh` gör att varje
skanning skickas till [CCCP Server](https://github.com/clbi/CCCP-Server) (med SBOM om `--format` har `cyclonedx`).
Token sparas i `/etc/wincompliance/enrollment-token` (600) och behövs bara första gången. Kräver curl eller GNU wget.
Se [CCCP-SERVER.md](CCCP-SERVER.md).

## SBOM (installerad programvara)

`sudo sh unix/wincompliance.sh sbom --format all` skriver en SBOM över alla installerade paket (dpkg, rpm, apk,
pacman, snap, flatpak) eller program (macOS) i CycloneDX 1.6 och SPDX 2.3, med Package URL för Linuxpaketen. För
SSH-skanning och schemalagd självskanning lägger du till `cyclonedx` (och/eller `spdx`) i `--format`. Se
[SBOM.md](SBOM.md).

## Lägga till kontroller

Mac- och Linuxkontroller är JSON i `checks/linux/` och `checks/macos/` (och `apps/*/checks/` för program), med
samma format och testtyper som tidigare. Logik som inte går att beskriva i JSON skrivs som en awk-funktion
(`"test": { "type": "script", "function": "namn" }` och `function script_namn()` i en `.awk`-fil bredvid) eller
som ett eget sh-skript (`"type": "shell"`). Se [ADDING-CHECKS.md](ADDING-CHECKS.md#5-macos-and-linux-script-checks-awk-or-sh).
Testa med `sh tests/unix/run-tests.sh`.

## Säkerhet

- Skanningen läser bara. Den skriver enbart sina egna temporära filer och resultatfilerna.
- SSH-läget kör aldrig kommandon som byggs från fritext: skanningsalternativen kontrolleras mot en strikt
  teckenlista innan de skickas, och fjärrkommandot körs med `sh` oavsett kontots inloggningsskal.
- Värdnycklar kontrolleras som vanligt av ssh. `StrictHostKeyChecking=accept-new` är bekvämt första gången men
  bör bara användas i ett nät du litar på; distribuera hellre `known_hosts` i förväg.
- Resultatfilerna beskriver datorernas svagheter. Begränsa läsrätten till resultatmappen/blob-containern.

## Felsökning

| Status / symptom | Orsak och åtgärd |
|---|---|
| `Unreachable` med `Permission denied (publickey)` | Nyckeln är inte installerad för kontot, eller fel `--ssh-user`/`--ssh-key` |
| `Unreachable` med `Host key verification failed` | Värdnyckeln saknas i `known_hosts` (lägg till den, eller `--ssh-option StrictHostKeyChecking=accept-new`) |
| `Failed` med `sudo needs a password` | `--sudo` kräver lösenordsfri sudo för `/bin/sh`, se *Ett eget konto* |
| `Failed` med `the tool could not be unpacked` | `gzip` eller `tar` saknas på målet (mycket ovanligt), eller disken i `/tmp` är full |
| Många *Skipped* | Skanningen kördes utan root |
| Inga filer levereras från schemat | Titta i `/opt/wincompliance/last-run.log`; kontrollera att resursen är monterad vid körningen |
| macOS: inget händer vid schemat | `sudo launchctl print system/se.wincompliance.scan` visar status och senaste exitkod |
| Linux: inget händer vid schemat | `systemctl list-timers wincompliance-scan.timer` och `journalctl -u wincompliance-scan` |

## Begränsningar

- Endast skanning; automatisk åtgärd (`--remediate`) finns bara för Windows-kontroller.
- Kontroller som bara gäller vissa distributioner (t.ex. AppArmor/SELinux, unattended-upgrades/dnf-automatic)
  väljer rätt variant utifrån `/etc/os-release`. Okända distributioner bedöms med de generella kontrollerna.
- macOS-kontroller som läser inställningar från konfigurationsprofiler godtar både MDM-profiler och lokala
  inställningar i `/Library/Preferences`; användarspecifika inställningar läses inte.
- Containrar och WSL saknar ofta kärn-, boot- och tjänstekontroller och får därför många *N/A*.
- Rapportformatet SARIF finns bara på Windows.
