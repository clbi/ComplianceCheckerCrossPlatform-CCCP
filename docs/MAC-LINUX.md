# macOS och Linux

WinCompliance granskar även Mac-datorer och Linux-servrar/-klienter med samma motor, samma ISO/IEC 27002:2022-
koppling och samma rapporter som för Windows. En flottrapport kan blanda Windows, macOS och Linux; varje dator
visas med sitt operativsystem och rapporten kan filtreras per OS.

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
pwsh ./wincompliance.ps1 list --os linux
pwsh ./wincompliance.ps1 list --os macos --profile baseline
```

## Förutsättningar

- **PowerShell 7.2 eller senare** på datorn som skannas.
  - macOS: `brew install --cask powershell`, eller pkg-filen från
    https://github.com/PowerShell/PowerShell/releases (kan delas ut med Jamf/Intune).
  - Ubuntu/Debian: Microsofts paketförråd (`packages-microsoft-prod.deb`) och `apt-get install powershell`.
  - RHEL/Rocky/Alma: `dnf install https://github.com/PowerShell/PowerShell/releases/download/v7.4.6/powershell-7.4.6-1.rh.x86_64.rpm`
    (eller Microsofts paketförråd).
  - SUSE, Alpine m.fl.: se https://learn.microsoft.com/powershell/scripting/install/install-other-linux.
- **root** (sudo) för full täckning. Utan root kan bland annat `/etc/shadow`, sudoers, `sshd -T` och
  brandväggsreglerna inte läsas, och de kontrollerna visas då som *Skipped* eller *Error*.
- Inga andra verktyg behövs. Skanningen använder sådant som redan finns i systemet (`systemctl`, `sysctl`,
  `dpkg`/`rpm`, `sshd -T`, `fdesetup`, `plutil` osv.) och hoppar över det som saknas.

## Skanna en dator

```bash
git clone https://github.com/clbi/WinCompliance.git && cd WinCompliance
sudo pwsh ./wincompliance.ps1 scan                       # ISO 27002-profilen, konsol + HTML i ./reports
sudo pwsh ./wincompliance.ps1 scan --profile baseline --format all --output /tmp/wc
```

Exitkoderna är desamma som på Windows: 0 = godkänd, 1 = avvikelser, 2 = fel i anropet.

## A. Skanna många datorer över SSH

`remote --transport ssh` skannar macOS- och Linuxdatorer (och Windows med OpenSSH-server och PowerShell 7)
från en kontrollerdator med vilket operativsystem som helst. Kontrollerdatorn behöver PowerShell 7 och
OpenSSH-klienten (`ssh`), som redan finns i Windows 10/11, macOS och Linux.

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
| `--sudo` | Kör skanningen med `sudo -n` (kräver lösenordsfri sudo för kontot, se nedan) |
| `--port` | Standardport för SSH (annars 22 eller `host:port` i listan) |
| `--pwsh-path` | Sökväg till pwsh på målen om den ligger på ett ovanligt ställe |

Övriga alternativ (`--profile`, `--app`, `--check`, `--throttle`, `--timeout`, `--output` m.fl.) fungerar
som för WinRM, och resultatet blir detsamma: en rapport per dator plus `fleet-report.html`, se
[REMOTE-SCANNING.md](REMOTE-SCANNING.md#resultatet).

**Vad som händer på varje dator:** ssh öppnar en anslutning utan lösenordsfrågor (`BatchMode`), verktyget
(zip) skickas över anslutningen till en privat temporär mapp (`mktemp`, rättigheter 700), PowerShell packar upp
det och kör skanningen, resultatet skickas tillbaka som en rad och mappen tas bort när anslutningen stängs.
Ingenting installeras och inga filer lämnas kvar. Saknas PowerShell 7 rapporteras datorn som *NoPwsh*, och en
dator som inte svarar som *Unreachable*.

### Ett eget konto för skanningen (rekommenderas)

```bash
# På varje mål (eller via Ansible, se nedan)
sudo useradd -m -s /bin/sh wcaudit
sudo install -d -m 700 -o wcaudit ~wcaudit/.ssh
echo 'from="10.0.0.10",no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty ssh-ed25519 AAAA... wincompliance' \
  | sudo tee ~wcaudit/.ssh/authorized_keys
# Lösenordsfri sudo bara för PowerShell (sökvägen enligt "command -v pwsh"):
echo 'wcaudit ALL=(root) NOPASSWD: /usr/bin/pwsh' | sudo tee /etc/sudoers.d/wincompliance && sudo chmod 440 /etc/sudoers.d/wincompliance
```

Observera att lösenordsfri sudo för pwsh i praktiken ger kontot root-behörighet. Skydda nyckeln därefter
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

```bash
# Skapa verktygspaketet en gång (på valfri dator med repot)
pwsh ./wincompliance.ps1 package --output ./wincompliance-tool.zip

# Leverera till en monterad SMB/NFS-resurs, varje måndag 09:00 + upp till 4 timmars slumpfördröjning
sudo sh deploy/register-wincompliance-scan.sh --tool ./wincompliance-tool.zip --result-path /mnt/wincompliance/results

# Leverera till Azure Blob (SAS med bara create/write), dagligen, baseline-profilen, kör en gång direkt
sudo sh deploy/register-wincompliance-scan.sh --tool ./wincompliance-tool.zip \
     --upload-url 'https://konto.blob.core.windows.net/wincompliance?sv=...&sp=cw&sig=...' \
     --schedule daily --at 07:30 --scan-args '--profile baseline' --run-now

# Ta bort schemat och /opt/wincompliance
sudo sh deploy/register-wincompliance-scan.sh --unregister
```

Alla alternativ: `sh deploy/register-wincompliance-scan.sh --help`. Inställningarna (inklusive SAS-adressen)
sparas i `/opt/wincompliance/wincompliance.conf` som bara root kan läsa, och senaste körningens logg i
`/opt/wincompliance/last-run.log`. Filerna som levereras heter `<dator>.json`, `<dator>.html` och
`<dator>.status.json`, precis som från Windows-datorerna, så samma `merge` bygger en gemensam flottrapport:

```bash
pwsh ./wincompliance.ps1 merge --input /mnt/wincompliance/results --computers alla-datorer.txt --max-age 14
```

### Jamf Pro och Intune (macOS)

1. Dela ut PowerShell 7 (pkg) som ett vanligt paket.
2. Lägg `wincompliance-tool.zip` i ett paket som installeras till t.ex. `/Library/Application Support/WinCompliance/`.
3. Kör ett skript som root (Jamf: *Scripts* i en policy, Intune: *macOS shell script*, kör som *root*):

   ```bash
   #!/bin/sh
   Z="/Library/Application Support/WinCompliance/wincompliance-tool.zip"
   T=$(mktemp -d) && /usr/bin/unzip -q "$Z" -d "$T" && \
   /bin/sh "$T/deploy/register-wincompliance-scan.sh" --tool "$Z" --upload-url 'https://...?sv=...' --run-now
   rc=$?; rm -rf "$T"; exit $rc
   ```

4. Hämta resultaten från blob-containern (t.ex. `azcopy copy` eller Azure Storage Explorer) och kör `merge`.

### Ansible (Linux och macOS)

`deploy/ansible/wincompliance.yml` är ett exempel som antingen skannar direkt och hämtar resultatfilerna till
kontrollerdatorn, eller installerar den schemalagda självskanningen:

```bash
# Skanna alla värdar i inventariet nu och bygg flottrapporten
ansible-playbook -i inventory deploy/ansible/wincompliance.yml -e wincompliance_mode=scan
pwsh ./wincompliance.ps1 merge --input ./wincompliance-results

# Installera veckovis självskanning som levererar till Azure Blob
ansible-playbook -i inventory deploy/ansible/wincompliance.yml -e wincompliance_mode=schedule \
    -e wincompliance_upload_url='https://konto.blob.core.windows.net/wincompliance?sv=...'
```

Playbooken förutsätter att PowerShell 7 redan är installerat (lägg till en uppgift för det i er egen
baslinje om det behövs).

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
| `NoPwsh` | PowerShell 7 saknas på målet eller ligger på en ovanlig plats (`--pwsh-path`) |
| `Failed` med `sudo needs a password` | `--sudo` kräver lösenordsfri sudo för pwsh, se *Ett eget konto* |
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
