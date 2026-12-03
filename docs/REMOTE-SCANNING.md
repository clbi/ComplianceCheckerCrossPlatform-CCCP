# Skanna många datorer och samla in resultatet

Den här guiden beskriver hur du kör WinCompliance på en större mängd servrar och klienter och samlar
resultatet centralt i en gemensam rapport. Skanningen är som vanligt **skrivskyddad**: inget ändras på
datorerna som skannas (undantaget är `deploy-pwsh`, som du kör uttryckligen för att installera PowerShell 7).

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
 (PowerShell 7)  ─────────┼───────────────────────────────────────►│  Windows PowerShell 5.1 packar upp,
 wincompliance.ps1 remote │◄────── JSON-resultat (gzip) ────────────┤  startar pwsh 7, skannar, städar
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

- Windows med PowerShell 7.2 eller senare och en kopia av WinCompliance.
- Nätverksåtkomst till målen på WinRM-porten (5985 för HTTP, 5986 för HTTPS).

**Målen**

- WinRM aktiverat (standard på Windows Server 2012 och senare; på klienter: `Enable-PSRemoting` eller GPO).
- **PowerShell 7** installerat. Själva anslutningen görs mot Windows PowerShell 5.1 som finns överallt, men
  skanningen körs i `pwsh`. Mål som saknar PowerShell 7 markeras som *No PowerShell 7* i rapporten –
  se [Installera PowerShell 7 på målen](#installera-powershell-7-på-målen).
- Ett konto som är **lokal administratör** på målen (t.ex. via en AD-grupp i den lokala Administratörer-gruppen).
  Utan administratörsrättigheter hoppas kontroller av säkerhetspolicy, granskningspolicy, BitLocker m.m. över.

Testa att ett mål fungerar:

```powershell
Test-WSMan srv-app01
Invoke-Command -ComputerName srv-app01 { $PSVersionTable.PSVersion; Get-Command pwsh -ErrorAction SilentlyContinue }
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

### 2. Kör skanningen

```powershell
cd C:\Verktyg\WinCompliance

# Alla datorer i filen, 32 åt gången, med baseline-profilen
pwsh -File .\wincompliance.ps1 remote --computers servers.txt --profile baseline

# Alla aktiva servrar i en OU (kräver RSAT/ActiveDirectory-modulen)
pwsh -File .\wincompliance.ps1 remote --ad-searchbase "OU=Servers,DC=corp,DC=example" --ad-filter "(operatingSystem=*Server*)"

# Annat konto, fler parallella, HTTPS och längre tidsgräns per dator
pwsh -File .\wincompliance.ps1 remote --computers servers.txt,clients.csv --credential --throttle 64 --use-ssl --timeout 3600
```

Under körningen skrivs en rad per dator när den blir klar:

```
Scanning 120 computer(s), 32 at a time (max 1800 s per computer). Results: C:\...\reports\fleet-20261202-091500
[1/120] srv-app01.corp.example        Completed    score 87.5%, 12 failed
[2/120] srv-old03.corp.example        NoPwsh       PowerShell 7 (pwsh) was not found. Looked in: ...
[3/120] pc-1044.corp.example          Unreachable  WinRM cannot complete the operation ...
```

Alla vanliga skanningsfilter fungerar: `--profile`, `--app`, `--skip-os`, `--check`, `--control`,
`--category`, `--severity`, `--no-manual`, `--checks-path` och `--fail-on`. Egna kontroller (`--checks-path`)
och en egen profilfil (`--profile minprofil.json`) packas automatiskt med och skickas till målen.

### Alternativ för remote

| Alternativ | Beskrivning |
|---|---|
| `--computers <namn\|fil>` | Datornamn (kommaseparerade) och/eller .txt/.csv-filer |
| `--ad-searchbase <dn>` / `--ad-filter <ldap>` | Hämta aktiva datorkonton från AD |
| `--credential` | Fråga efter användarnamn/lösenord (annars används inloggad användare via Kerberos) |
| `--throttle <n>` | Antal datorer som skannas samtidigt (standard 32) |
| `--timeout <sek>` | Max skanningstid per dator, sedan avbryts den (standard 1800) |
| `--use-ssl`, `--port`, `--authentication`, `--configuration-name` | WinRM-inställningar |
| `--pwsh-path <sökväg>` | Var pwsh.exe finns på målen om den inte ligger på standardplats |
| `--keep-remote-files` | Behåll den tillfälliga mappen på målen (felsökning) |
| `-f, --format` | Format för rapporten per dator (standard `json,html`; även `csv`, `sarif`) |
| `-o, --output <mapp>` | Var resultatet sparas (standard `.\reports`) |

### Vad som händer på varje dator

1. Administrationsdatorn packar verktyget (≈130 kB zip, utan tester och dokumentation) och skickar det
   tillsammans med `deploy/Invoke-WCHostScan.ps1` via `Invoke-Command`.
2. På målet körs skriptet i Windows PowerShell 5.1. Det letar efter `pwsh.exe` (PATH,
   `%ProgramFiles%\PowerShell\7`, `%ProgramData%\WinCompliance\pwsh`), packar upp verktyget i `%TEMP%` och startar
   skanningen med tidsgräns.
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
    └── srv-app01.corp.example.html   Den vanliga detaljrapporten för datorn
```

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
| NoPwsh | Ansluten, men PowerShell 7 saknas | Installera PowerShell 7 |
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
filresurs eller i Azure Blob Storage. PowerShell 7 måste finnas på datorerna även här.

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
`%ProgramData%\WinCompliance\Invoke-WCHostScan.ps1`". PowerShell 7 distribueras som en egen app (MSI) och
läggs som beroende.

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

## Installera PowerShell 7 på målen

Rekommenderat är att distribuera PowerShell 7 (MSI) med det verktyg ni redan använder: Intune, SCCM/MECM,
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
| `NoPwsh` | PowerShell 7 saknas. Installera (se ovan) eller ange `--pwsh-path` om det ligger på annan plats. |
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
$fleet = Invoke-WCRemoteScan -ComputerName $datorer -ProfileName baseline -ThrottleLimit 50 -Credential (Get-Credential)
$fleet.Hosts | Where-Object Critical -gt 0 | Select-Object Name, WeightedScore, Critical, High
$fleet.Checks | Select-Object -First 10 Id, Title, Fail

# Från filresursen
$fleet = Invoke-WCFleetMerge -Path \\srv\WinCompliance$\results -ComputerName (Get-WCTargetList clients.txt) -MaxAgeDays 14
Get-WCFleetExitCode -FleetSummary $fleet
```

Funktioner: `Get-WCTargetList`, `New-WCToolPackage`, `Invoke-WCRemoteScan`, `Install-WCRemotePwsh`,
`Import-WCFleetResult`, `Invoke-WCFleetMerge`, `ConvertTo-WCFleetSummary`, `Export-WCFleetReport`,
`Get-WCFleetExitCode`, `New-WCFleetHost`.
