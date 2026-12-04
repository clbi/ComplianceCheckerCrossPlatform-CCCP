# Skanna många datorer och samla in resultatet

Den här guiden beskriver hur du kör WinCompliance på en större mängd servrar och klienter och samlar
resultatet centralt i en gemensam rapport. Skanningen är som vanligt **skrivskyddad**: inget ändras på
datorerna som skannas (undantaget är `deploy-pwsh`, som du kör uttryckligen för att installera PowerShell 7).

**Ingenting behöver installeras på Windows-datorerna.** Skanningen körs i den inbyggda Windows PowerShell 5.1
som finns i alla Windows-versioner som stöds. Finns PowerShell 7 (`pwsh`) installerat används det i stället.

Det finns två sätt att samla in, och de kan kombineras:

| Sätt | Passar för | Hur |
|---|---|---|
| **A. Push över WinRM** | Servrar och klienter i nätverket som nås med PowerShell remoting | `wincompliance.ps1 remote` från en administrationsdator |
| **B. Schemalagd självskanning** | Bärbara datorer, DMZ, andra nät, datorer utan WinRM | Schemalagd uppgift (GPO, Intune, SCCM) som levererar till en filresurs eller Azure Blob; `wincompliance.ps1 merge` bygger rapporten |

Mac- och Linuxdatorer samlas in på motsvarande sätt: push över **SSH** (`remote --transport ssh`) eller
schemalagd självskanning med **launchd, systemd eller cron** (via Jamf, Intune, Ansible eller för hand). De
levererar samma filer, så en flottrapport kan innehålla alla tre operativsystemen. Inget behöver installeras på
Mac- och Linuxdatorerna (skanningen körs i deras egen sh och awk). Se
[MAC-LINUX.md](MAC-LINUX.md).

Båda sätten ger samma resultat: en rapport per dator plus en **flottrapport** (`fleet-report.html`) med alla
datorer, de vanligaste avvikelserna och ISO 27002-kontrollerna sammanställda.

```
                          ┌──────────── A: WinRM (push) ────────────┐
 Administrationsdator     │  zip av verktyget + Invoke-WCHostScan  │      Server/klient
 (PowerShell 5.1 eller 7)─┼───────────────────────────────────────►│  Windows PowerShell 5.1 packar upp,
 wincompliance.ps1 remote │◄────── JSON-resultat (gzip) ────────────┤  skannar (i pwsh om det finns), städar
                          └─────────────────────────────────────────┘
         │
         ▼  reports/fleet-<tid>/fleet-report.html, hosts/<dator>.html, CSV

                          ┌──────────── B: schemalagd uppgift ──────┐
 Klient (SYSTEM)  ────────┤  Invoke-WCHostScan.ps1 → \\srv\WinCompliance$\results\<DATOR>.json
                          └─────────────────────────────────────────┘
 wincompliance.ps1 merge --input \\srv\WinCompliance$\results   →  fleet-report.html
```

## Förutsättningar

**Administrationsdatorn** (där du startar skanningen)

- Windows med en kopia av WinCompliance, t.ex. installerad med
  `irm https://raw.githubusercontent.com/clbi/ComplianceCheckerCrossPlatform-CCCP/main/install.ps1 | iex` (då fungerar `wincompliance
  remote ...` i stället för `pwsh -File .\wincompliance.ps1 remote ...`). Den inbyggda Windows PowerShell 5.1 räcker (`powershell.exe`);
  PowerShell 7.2 eller senare (`pwsh`) fungerar också. Exemplen nedan använder `pwsh`, men
  `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\wincompliance.ps1 ...` fungerar likadant.
- Nätverksåtkomst till målen på WinRM-porten (5985 för HTTP, 5986 för HTTPS).

**Målen**

- WinRM aktiverat (standard på Windows Server 2012 och senare; på klienter: `Enable-PSRemoting` eller GPO).
- **Ingen PowerShell 7 behövs.** Anslutningen görs mot Windows PowerShell 5.1 som finns överallt, och skanningen
  körs där om `pwsh` saknas. Är PowerShell 7 installerat (PATH, `%ProgramFiles%\PowerShell\7` eller
  `%ProgramData%\WinCompliance\pwsh`) används det i stället.
- Ett konto som är **lokal administratör** på målen (t.ex. via en AD-grupp i den lokala Administratörer-gruppen).
  Utan administratörsrättigheter hoppas kontroller av säkerhetspolicy, granskningspolicy, BitLocker m.m. över.

Testa att ett mål fungerar:

```powershell
Test-WSMan srv-app01
Invoke-Command -ComputerName srv-app01 { $PSVersionTable.PSVersion }
```

## A. Skanna över WinRM

### 1. Lista datorerna

En textfil med ett namn per rad (`#` är kommentar), en CSV-fil med kolumnen `ComputerName` (eller
`DNSHostName`/`Name`), namn direkt på kommandoraden – eller en OU i Active Directory:

```text
# servers.txt
srv-app01.corp.example
srv-app02.corp.example
srv-sql01.corp.example   # databas
```

#### Bygg listan ur Active Directory: `targets`

`targets` frågar AD efter lämpliga datorer och skriver `servers.txt` (eller en .csv-fil). Det använder ADSI, som
finns i Windows PowerShell 5.1 och PowerShell 7 på Windows, så **varken RSAT eller ActiveDirectory-modulen behövs**.
Kör det på en domänansluten Windowsdator som vanlig domänanvändare (alla autentiserade användare får läsa
datorobjekt), eller ange `--ad-server` och `--credential` från en dator utanför domänen. Ingenting ändras i AD.

```powershell
# Alla aktiverade Windowsservrar (inkl. domänkontrollanter) som varit aktiva de senaste 90 dagarna
pwsh -File .\wincompliance.ps1 targets --kind servers --output servers.txt

# Servrar utom domänkontrollanter, bara Windows Server 2016-2025, utan testmaskiner
pwsh -File .\wincompliance.ps1 targets --kind member-servers --os "*2016*,*2019*,*2022*,*2025*" --exclude "TEST*,*-LAB*" -o servers.txt

# Klienter i två OU:er som varit aktiva senaste 30 dagarna, som CSV med OS och senaste inloggning
pwsh -File .\wincompliance.ps1 targets --kind clients --active-days 30 --ad-searchbase "OU=Klienter,DC=corp,DC=example;OU=Bärbara,DC=corp,DC=example" -o clients.csv

# AD-anslutna Linux- och Macdatorer i en egen lista, eftersom de skannas över SSH
pwsh -File .\wincompliance.ps1 targets --platform linux,macos -o unix.txt

# Lägg till nya datorer i en befintlig lista utan att skriva över handgjorda rader
pwsh -File .\wincompliance.ps1 targets --kind servers -o servers.txt --append
```

Resultatet är en vanlig lista med operativsystem, typ och senaste aktivitet som kommentar, så den går att granska
och justera för hand innan skanningen:

```text
# WinCompliance target list - written 2026-12-03 18:40 by: wincompliance.ps1 targets --kind servers
# Active Directory: whole domain; kind: Server; platform: Windows; active within 90 days
# 3 computer(s). Lines starting with # and text after # are ignored; add or remove names by hand if needed.
dc01.corp.example       # Windows Server 2022 Standard; DomainController; last seen 2026-11-28
srv-app01.corp.example  # Windows Server 2019 Datacenter; Server; last seen 2026-11-25
srv-pwd01.corp.example  # Windows Server 2016 Standard; Server; last seen 2026-11-15
```

Konsolen visar också hur många konton som valdes bort och varför (inaktiva, utan operativsystem, annan typ ...).

**Vilka datorer kommer med?**

- Bara **aktiverade** datorkonton.
- Bara datorer som varit **aktiva** de senaste `--active-days` dagarna (standard 90): `lastLogonTimestamp` eller
  `pwdLastSet` (datorer byter sitt lösenord var 30:e dag) är nyare än så. `lastLogonTimestamp` replikeras bara var
  9–14:e dag, så sätt inte gränsen under ungefär 30 dagar. `--active-days 0` stänger av kontrollen.
- Konton **utan operativsystem** (klusternamn, platshållare, datorer som aldrig anslöts) lämnas bort om du inte
  anger `--include-unknown-os`.
- `--platform windows` är standard, eftersom `remote` använder WinRM. Linux (realmd/sssd/adcli) och macOS i AD
  hamnar i en egen fil med `--platform linux,macos` och skannas med `--transport ssh`. Linuxdatorer räknas som
  servrar och Macar som klienter, eftersom AD inte säger vad de används till.
- Namnet i listan är DNS-namnet (`dNSHostName`), annars kontonamnet.

| Alternativ | Beskrivning |
|---|---|
| `-o, --output <fil>` | `.txt` (ett namn per rad, kommentarer med OS och aktivitet) eller `.csv` (standard `servers.txt`) |
| `--kind <lista>` | `all` (standard), `servers` (inkl. domänkontrollanter), `member-servers`, `clients`, `dc` |
| `--platform <lista>` | `windows` (standard), `linux`, `macos`, `other` eller `all` |
| `--active-days <n>` | Bara datorer som varit aktiva senaste n dagarna (standard 90, 0 = alla aktiverade) |
| `--ad-searchbase <dn>` | Bara under dessa OU:er, flera separerade med `;` (standard: hela domänen) |
| `--ad-server <dc>` | Domänkontrollant eller domännamn att fråga (standard: datorns egen domän) |
| `--ad-filter <ldap>` | Extra LDAP-filter, t.ex. `"(!(description=*lab*))"` |
| `--os <mönster>` / `--exclude-os <mönster>` | Ta med/lämna bort operativsystem (jokertecken, kommaseparerade) |
| `--exclude <mönster>` | Lämna bort datornamn (jokertecken), t.ex. `"TEST*,*-OLD"` |
| `--include-unknown-os` | Ta med konton utan `operatingSystem` |
| `--resolve` | Lämna bort namn som inte finns i DNS |
| `--credential` | Fråga efter ett konto att läsa AD med (standard: inloggad användare) |
| `--append` | Lägg till nya datorer i en befintlig .txt-fil i stället för att skriva om den |

Schemalägg gärna `targets` (t.ex. en gång per dygn före skanningen) så att nya servrar kommer med automatiskt och
avvecklade försvinner. Samma lista fungerar för `merge --computers`, som då visar datorer som inte levererat något
resultat som *Missing*.

### 2. Kör skanningen

```powershell
cd C:\Verktyg\WinCompliance

# Alla datorer i filen, 32 åt gången, med baseline-profilen
pwsh -File .\wincompliance.ps1 remote --computers servers.txt --profile baseline

# Alla aktiverade datorkonton i en OU direkt från AD (ADSI, ingen RSAT; använd targets för fler filter)
pwsh -File .\wincompliance.ps1 remote --ad-searchbase "OU=Servers,DC=corp,DC=example" --ad-filter "(operatingSystem=*Server*)"

# Annat konto, fler parallella, HTTPS och längre tidsgräns per dator
pwsh -File .\wincompliance.ps1 remote --computers servers.txt,clients.csv --credential --throttle 64 --use-ssl --timeout 3600
```

Under körningen skrivs en rad per dator när den blir klar:

```
Scanning 120 computer(s), 32 at a time (max 1800 s per computer). Results: C:\...\reports\fleet-20261202-091500
[1/120] srv-app01.corp.example        Completed    score 87.5%, 12 failed
[3/120] pc-1044.corp.example          Unreachable  WinRM cannot complete the operation ...
```

Alla vanliga skanningsfilter fungerar: `--profile`, `--app`, `--skip-os`, `--check`, `--control`,
`--category`, `--severity`, `--no-manual`, `--checks-path` och `--fail-on`. Egna kontroller (`--checks-path`)
och en egen profilfil (`--profile minprofil.json`) packas automatiskt med och skickas till målen.

### Alternativ för remote

| Alternativ | Beskrivning |
|---|---|
| `--computers <namn\|fil>` | Datornamn (kommaseparerade) och/eller .txt/.csv-filer |
| `--ad-searchbase <dn>` / `--ad-filter <ldap>` / `--ad-server <dc>` | Hämta alla aktiverade datorkonton under OU:n från AD (ADSI, ingen RSAT). `targets` har fler filter |
| `--credential` | Fråga efter användarnamn/lösenord (annars används inloggad användare via Kerberos) |
| `--throttle <n>` | Antal datorer som skannas samtidigt (standard 32) |
| `--timeout <sek>` | Max skanningstid per dator, sedan avbryts den (standard 1800) |
| `--use-ssl`, `--port`, `--authentication`, `--configuration-name` | WinRM-inställningar |
| `--pwsh-path <sökväg>` | Vilken PowerShell som skannar på målen (`pwsh.exe` eller `powershell.exe`). Standard: pwsh om det finns, annars Windows PowerShell 5.1 |
| `--keep-remote-files` | Behåll den tillfälliga mappen på målen (felsökning) |
| `-f, --format` | Format för rapporten per dator (standard `json,html`; även `csv`, `sarif`) |
| `-o, --output <mapp>` | Var resultatet sparas (standard `.\reports`) |

### Vad som händer på varje dator

1. Administrationsdatorn packar verktyget (≈130 kB zip, utan tester och dokumentation) och skickar det
   tillsammans med `deploy/Invoke-WCHostScan.ps1` via `Invoke-Command`.
2. På målet körs skriptet i Windows PowerShell 5.1. Det packar upp verktyget i `%TEMP%` och startar skanningen
   med tidsgräns: i `pwsh.exe` om PowerShell 7 finns (PATH, `%ProgramFiles%\PowerShell\7`,
   `%ProgramData%\WinCompliance\pwsh`), annars i den inbyggda `powershell.exe` (Windows PowerShell 5.1).
3. JSON-resultatet komprimeras och skickas tillbaka. Den tillfälliga mappen tas bort. Inget installeras och
   inga tjänster ändras.

Eftersom verktyget skickas med anropet behövs ingen filresurs och inget "double hop" (CredSSP behövs inte).

## Resultatet

```
reports\fleet-20261202-091500\
├── fleet-report.html       Interaktiv översikt över alla datorer (öppna i webbläsaren)
├── fleet-summary.json      Allt i maskinläsbar form
├── fleet-hosts.csv         En rad per dator: status, poäng, antal avvikelser per allvarlighetsgrad, OS ...
├── fleet-checks.csv        En rad per kontroll: hur många datorer som klarar/inte klarar den, och vilka
├── fleet-findings.csv      En rad per avvikelse per dator (bra för Excel/Power BI)
└── hosts\
    ├── srv-app01.corp.example.json
    ├── srv-app01.corp.example.html   Den vanliga detaljrapporten för datorn
    └── srv-app01.corp.example.cdx.json   SBOM (bara med --format ...,cyclonedx / --sbom; .spdx.json med spdx)
```

Lägg till `cyclonedx` och/eller `spdx` i `--format` (eller `-Format` för `Register-WCScheduledScan.ps1`) för att
också samla in en SBOM – en förteckning över all installerad programvara – från varje dator. Se
[SBOM.md](SBOM.md).

**fleet-report.html** har tre flikar:

- **Computers** – alla datorer med insamlingsstatus, resultat (compliant/non-compliant enligt `--fail-on`),
  viktad poäng och antal avvikelser per allvarlighetsgrad. Klicka på en dator för att öppna dess rapport.
- **Checks across computers** – kontrollerna sorterade efter hur många datorer som inte klarar dem. Klicka
  på en kontroll för att se vilka datorer det gäller och hur det åtgärdas. Bra för att prioritera
  GPO-ändringar som rättar många datorer på en gång.
- **ISO 27002 controls** – hur många datorer som är compliant/non-compliant per kontroll.

Insamlingsstatus per dator:

| Status | Betydelse | Vad du gör |
|---|---|---|
| Completed (Scanned) | Skannad, resultat finns | – |
| Unreachable | Gick inte att ansluta (nätverk, brandvägg, WinRM avstängt, behörighet) | Se felsökning nedan |
| NoPwsh | Ansluten, men ingen PowerShell hittades (bara om `--pwsh-path` pekar fel) | Rätta `--pwsh-path` |
| Timeout | Skanningen tog längre än `--timeout` | Öka tidsgränsen eller kontrollera datorn |
| Failed | Skanningen startade men gav inget resultat (meddelandet säger varför) | Läs meddelandet |
| Missing | (merge) Datorn finns i listan men har aldrig levererat något | Kontrollera den schemalagda uppgiften |
| Stale | (merge) Senaste resultatet är äldre än `--max-age` dagar | Kontrollera den schemalagda uppgiften |

**Exitkoder**: 0 = alla datorer skannade och compliant, 1 = minst en dator har avvikelser på eller över
`--fail-on`, 2 = inga avvikelser men någon dator kunde inte skannas (eller hade fel). Användbart i schemalagda
körningar och pipelines.

## B. Schemalagd självskanning (GPO, Intune, SCCM)

För datorer som inte nås med WinRM – eller om du hellre vill att datorerna rapporterar själva – låter du
varje dator skanna sig själv med en schemalagd uppgift som körs som SYSTEM och lämnar resultatet på en
filresurs eller i Azure Blob Storage. Även här räcker den inbyggda Windows PowerShell 5.1.

### 1. Förbered en filresurs (domänmiljö)

```powershell
# På filservern
New-Item -ItemType Directory D:\WinCompliance\tool, D:\WinCompliance\results
New-SmbShare -Name 'WinCompliance$' -Path D:\WinCompliance -ReadAccess 'CORP\Domain Computers' -FullAccess 'CORP\Säkerhetsadmin'
```

Sätt NTFS-behörigheter så att datorkontona kan **läsa** `tool` och **skapa/skriva filer** i `results`, men
inte läsa andras resultat (resultaten beskriver svagheter och ska skyddas):

```powershell
icacls D:\WinCompliance\tool    /grant "CORP\Domain Computers:(OI)(CI)RX"
# Datorkonton: lista mappen och skapa filer, men bara läsa/ändra sina egna filer (CREATOR OWNER)
icacls D:\WinCompliance\results /inheritance:r /grant "SYSTEM:(OI)(CI)F" "CORP\Säkerhetsadmin:(OI)(CI)F" `
    "CORP\Domain Computers:(RX,WD,AD)" "CREATOR OWNER:(OI)(CI)(IO)M"
```

Lägg verktyget på resursen – antingen en kopia av mappen eller en zip:

```powershell
pwsh -File .\wincompliance.ps1 package --output \\srv\WinCompliance$\tool\wincompliance-tool.zip
# eller: Copy-Item -Recurse .\* \\srv\WinCompliance$\tool\
```

### 2. Skapa den schemalagda uppgiften

`deploy/Register-WCScheduledScan.ps1` skapar uppgiften *WinCompliance scan* som körs som SYSTEM, med
slumpmässig fördröjning så att inte alla datorer skannar samtidigt. Skriptet fungerar i Windows PowerShell 5.1.

```powershell
# Varje måndag 09:00 + upp till 4 timmars slumpfördröjning. Verktyget läses från resursen vid varje körning,
# så en uppdatering av resursen uppdaterar alla datorer.
.\deploy\Register-WCScheduledScan.ps1 -ToolPath \\srv\WinCompliance$\tool\wincompliance-tool.zip `
    -ResultPath \\srv\WinCompliance$\results -ScanArguments '--profile','baseline' -RunNow

# Ta bort uppgiften
.\deploy\Register-WCScheduledScan.ps1 -Unregister
```

Viktiga parametrar: `-Schedule Daily|Weekly`, `-DayOfWeek`, `-At '09:00'`, `-RandomDelayMinutes`,
`-TimeoutSeconds`, `-CopyTool` (kopiera verktyget lokalt till `%ProgramData%\WinCompliance\tool` så att
uppgiften inte behöver resursen), `-UploadUrl` (Azure Blob, se nedan).

Varje körning lämnar `<DATOR>.json` och `<DATOR>.html` (senaste resultatet skrivs över) och
`<DATOR>.status.json` (skrivs även när skanningen misslyckas, så att du ser *varför*). Loggen från senaste
körningen finns i `%ProgramData%\WinCompliance\last-run.log` på datorn.

**Distribuera med GPO**: kopiera mappen `deploy` till `\\srv\WinCompliance$\tool\deploy` och lägg till ett startskript under *Datorkonfiguration > Principer > Windows-inställningar >
Skript > Start*:

- Skript: `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`
- Parametrar: `-NoProfile -ExecutionPolicy Bypass -File \\srv\WinCompliance$\tool\deploy\Register-WCScheduledScan.ps1 -ToolPath \\srv\WinCompliance$\tool\wincompliance-tool.zip -ResultPath \\srv\WinCompliance$\results`

(Alternativt kan uppgiften skapas med *Inställningar > Kontrollpanelen > Schemalagda aktiviteter* i GPO och
köra `Invoke-WCHostScan.ps1` direkt.)

**Distribuera med Intune**: bäst som Win32-app (`.intunewin`) som innehåller `wincompliance-tool.zip` och
mappen `deploy`, med installationskommandot

```
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\deploy\Register-WCScheduledScan.ps1 -ToolPath .\wincompliance-tool.zip -CopyTool -UploadUrl "https://<konto>.blob.core.windows.net/wincompliance?<SAS>"
```

avinstallationskommandot `... Register-WCScheduledScan.ps1 -Unregister` och identifieringsregeln "fil finns:
`%ProgramData%\WinCompliance\Invoke-WCHostScan.ps1`". PowerShell 7 behövs inte; vill ni ändå använda det kan
det distribueras som en egen app (MSI) och läggas som beroende.

**Azure Blob Storage** (för datorer utanför företagsnätet): skapa en container och en SAS-token med
behörigheterna **Create** och **Write** (inte Read/List) och lång giltighetstid, och ange container-URL:en med
token som `-UploadUrl`. Hämta sedan filerna till en mapp (t.ex. `azcopy copy "https://<konto>.blob.core.windows.net/wincompliance?<SAS med read/list>" C:\WinCompliance\results --recursive`)
och kör `merge` på mappen.

### 3. Bygg flottrapporten

```powershell
# Alla resultat på resursen; datorer i clients.txt som inte levererat något visas som Missing,
# resultat äldre än 14 dagar som Stale
pwsh -File .\wincompliance.ps1 merge --input \\srv\WinCompliance$\results --computers clients.txt --max-age 14 --output C:\Rapporter
```

`merge` läser alla `*.json` i mapparna (även undermappar), behåller det senaste resultatet per dator och
ignorerar andra filer. Du kan blanda resultat från `remote`-körningar, filresursen och Azure i samma rapport
genom att ange flera mappar: `--input \\srv\WinCompliance$\results,C:\reports\fleet-20261202-091500\hosts`.

Med `-f json,html` (standard är `html`) skrivs även rapporter per dator i `hosts\`.

### Skicka till CCCP Server

Med `-ServerUrl https://cccp.example.com -EnrollmentToken <token>` skickar varje dator sin rapport (och SBOM med
`-Format json,cyclonedx`) till [CCCP Server](https://github.com/clbi/CCCP-Server) efter skanningen, i stället för
eller tillsammans med `-ResultPath`. Token sparas i `<InstallPath>\enrollment-token` (bara SYSTEM och
administratörer) och behövs bara första gången; sedan används datorns egen nyckel. Se
[CCCP-SERVER.md](CCCP-SERVER.md).

## Installera PowerShell 7 på målen (valfritt)

Det här behövs inte längre: skanningen fungerar i den inbyggda Windows PowerShell 5.1. Vill ni ändå skanna
med PowerShell 7 (t.ex. för att det redan är standard hos er) är det rekommenderat att distribuera PowerShell 7 (MSI) med det verktyg ni redan använder: Intune, SCCM/MECM,
GPO-programinstallation eller `winget install Microsoft.PowerShell`. För mindre miljöer finns `deploy-pwsh`,
som kopierar paketet över WinRM och installerar det på de datorer som saknar PowerShell 7:

```powershell
# Ladda ner paketet från https://github.com/PowerShell/PowerShell/releases (win-x64)
# MSI: vanlig installation (hamnar i Program Files, uppdateras via Microsoft Update om det är påslaget)
pwsh -File .\wincompliance.ps1 deploy-pwsh --computers servers.txt --package .\PowerShell-7.4.6-win-x64.msi

# ZIP: portabel kopia i %ProgramData%\WinCompliance\pwsh som bara WinCompliance använder – inget läggs i
# Program Files, PATH eller registret. Ta bort mappen för att avinstallera.
pwsh -File .\wincompliance.ps1 deploy-pwsh --computers servers.txt --package .\PowerShell-7.4.6-win-x64.zip
```

`deploy-pwsh` ändrar målen och frågar därför om bekräftelse (hoppa över med `--yes`). Datorer som redan har
PowerShell 7 hoppas över. Kom ihåg att hålla PowerShell 7 uppdaterat – en portabel kopia uppdateras inte
automatiskt (kör `deploy-pwsh` igen med ett nyare paket).

## Säkerhet

- **Konto**: använd ett dedikerat konto/grupp som är lokal administratör på målen, gärna med begränsad
  inloggning (t.ex. *Deny log on locally*) och Windows LAPS för lokala administratörskonton. Undvik
  domänadministratör.
- **Autentisering**: Kerberos (standard i domän) eller HTTPS (`--use-ssl`). Använd inte CredSSP – det behövs
  inte eftersom verktyget skickas med anropet. Lägg inte till `*` i `TrustedHosts`.
- **Lokala konton på målen**: om du ansluter med ett lokalt konto (inte domänkonto) filtrerar UAC bort
  administratörsrättigheterna vid fjärranslutning. Använd domänkonto, eller Windows LAPS-kontot med
  `--credential`.
- **Resultaten är känsliga** – de beskriver exakt vilka svagheter varje dator har. Skydda
  rapportmappen och filresursen (endast säkerhetsfunktionen ska kunna läsa), och ge datorkontona
  skriv- men inte läsrätt till resultatmappen.
- **Körpolicy**: skripten startas med `-ExecutionPolicy Bypass`. Om er GPO tvingar `AllSigned`
  (MachinePolicy) måste `wincompliance.ps1`, modulen och `deploy\*.ps1` signeras med ert kodsigneringscertifikat.
- **Skrivskyddat**: `remote`, `merge` och den schemalagda skanningen gör inga ändringar. `--remediate`
  stöds inte över remote med avsikt – åtgärder ska gå via GPO/Intune så att de dokumenteras och kan rullas tillbaka.

## Felsökning

| Symptom | Trolig orsak och åtgärd |
|---|---|
| `Unreachable: WinRM cannot complete the operation` | WinRM är inte aktiverat, brandväggen blockerar 5985/5986, eller namnet går inte att slå upp. Testa med `Test-WSMan <dator>`. Aktivera med `Enable-PSRemoting -Force` eller GPO (*Windows Remote Management > Allow remote server management through WinRM*). |
| `Unreachable: Access is denied` | Kontot är inte lokal administratör på målet, eller lokalt konto med UAC-filtrering (se Säkerhet). |
| `Unreachable: ... Kerberos ... TrustedHosts` | Du använder IP-adress eller en dator utanför domänen. Använd FQDN, `--use-ssl`, eller lägg till just den datorn i TrustedHosts. |
| `NoPwsh` | Ingen PowerShell hittades på målet. Händer bara om `--pwsh-path` pekar på en fil som inte finns – rätta sökvägen eller ta bort alternativet. |
| `Timeout` | Datorn är långsam eller har många installerade program. Öka `--timeout`. |
| `Failed: ... Cannot invoke method. Method invocation is supported only on core types in this language mode` | Målet kör PowerShell i *Constrained Language Mode* (AppLocker/WDAC). Tillåt WinCompliance-skripten i er policy (t.ex. signera dem), eller använd schemalagd självskanning med ett tillåtet skript. |
| Många kontroller `Skipped` | Skanningen körde utan administratörsrättigheter (se *not elevated* i rapporten). |
| Inget resultat från schemalagd uppgift | Läs `%ProgramData%\WinCompliance\last-run.log` på datorn och `<DATOR>.status.json` på resursen. Kontrollera att datorkontot får skriva till resultatmappen. |

Behåll de tillfälliga filerna på målet för felsökning med `--keep-remote-files` (mappen
`%TEMP%\WinCompliance-<guid>` i det anslutande kontots profil).

## Använda modulen direkt

```powershell
Import-Module .\WinCompliance.psd1
$datorer = Get-WCTargetList -ComputerName .\servers.txt -SearchBase 'OU=Servers,DC=corp,DC=example'
# Eller med filter: aktiva Windowsservrar senaste 60 dagarna, utan domänkontrollanter
$datorer = (Get-WCADComputer -Kind MemberServer -Platform Windows -ActiveDays 60).Target
$fleet = Invoke-WCRemoteScan -ComputerName $datorer -ProfileName baseline -ThrottleLimit 50 -Credential (Get-Credential)
$fleet.Hosts | Where-Object Critical -gt 0 | Select-Object Name, WeightedScore, Critical, High
$fleet.Checks | Select-Object -First 10 Id, Title, Fail

# Från filresursen
$fleet = Invoke-WCFleetMerge -Path \\srv\WinCompliance$\results -ComputerName (Get-WCTargetList clients.txt) -MaxAgeDays 14
Get-WCFleetExitCode -FleetSummary $fleet
```

Funktioner: `Get-WCTargetList`, `Get-WCADComputer`, `Export-WCTargetFile`, `New-WCToolPackage`, `Invoke-WCRemoteScan`, `Install-WCRemotePwsh`,
`Import-WCFleetResult`, `Invoke-WCFleetMerge`, `ConvertTo-WCFleetSummary`, `Export-WCFleetReport`,
`Get-WCFleetExitCode`, `New-WCFleetHost`.
