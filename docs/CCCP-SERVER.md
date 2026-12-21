# CCCP Server – skicka rapporter och SBOM till en central server

[CCCP Server](https://github.com/clbi/CCCP-Server) samlar skanningsrapporter och SBOM:er från alla datorer i en
installation: historik, trender, sårbarheter och prioritering av vad som ska patchas först. WinCompliance skickar
till servern över HTTPS. Allt som går att leverera till en filresurs går också att skicka till servern, och båda
sätten kan användas samtidigt (servern kan även läsa in en filresurs själv).

## Hur en dator registreras

1. Servern har en gemensam **registreringstoken** (`CCCP_ENROLLMENT_TOKEN` på servern).
2. Första gången en dator skickar något registrerar den sig med token och får en **egen uppladdningsnyckel**.
3. Nyckeln sparas i en **nyckelfil** på datorn och används för alla senare uppladdningar. Token behövs inte mer.
4. En nyckel kan spärras på servern. Om datorn har token kvar registrerar den sig automatiskt igen vid nästa
   uppladdning; annars får den svaret 401 och skickar inget.

Servern känner igen datorn på dess **maskin-id**, och på namn + domän (FQDN) för rapporter som saknar maskin-id
(äldre versioner). Maskin-id finns i rapportens `Host.MachineId` och i CycloneDX-SBOM:ens egenskap
`wincompliance:machineId`:

| Plattform | Maskin-id |
|---|---|
| Windows | SMBIOS-UUID (`Win32_ComputerSystemProduct`), annars `MachineGuid` i registret |
| macOS | `IOPlatformUUID` |
| Linux | `/etc/machine-id` (eller `/var/lib/dbus/machine-id`) |
| Microsoft 365-tenant | Tenant-id |

En rapport kan bara skickas med nyckeln för den dator den beskriver: servern svarar 403 om maskin-id inte stämmer.

## Skicka från kommandoraden

```powershell
# Skanna och skicka rapporten (och en SBOM) direkt. Token behövs bara första gången.
pwsh -File .\wincompliance.ps1 scan --server https://cccp.example.com --enrollment-token $token --sbom

# Skicka färdiga filer eller mappar (rapporter och SBOM:er; fleet-, status-, SARIF- och summary-filer hoppas över)
pwsh -File .\wincompliance.ps1 upload .\reports\srv01.json .\reports\srv01.cdx.json --server https://cccp.example.com
pwsh -File .\wincompliance.ps1 upload \\srv\WinCompliance$\results --server https://cccp.example.com

# SBOM eller tenant direkt till servern
pwsh -File .\wincompliance.ps1 sbom --server https://cccp.example.com
pwsh -File .\wincompliance.ps1 tenant --tenant contoso.onmicrosoft.com --server https://cccp.example.com
```

```sh
# macOS och Linux (bara sh, awk och curl – eller GNU wget)
sudo WINCOMPLIANCE_ENROLLMENT_TOKEN="$TOKEN" sh unix/wincompliance.sh scan --server https://cccp.example.com --sbom
sh unix/wincompliance.sh upload /tmp/wc --server https://cccp.example.com
```

| Alternativ | Betydelse |
|---|---|
| `--server <url>` | Serverns adress. Även `WINCOMPLIANCE_SERVER` för `upload`. |
| `--enrollment-token <token>` | Registreringstoken. Även `WINCOMPLIANCE_ENROLLMENT_TOKEN` eller filen `enrollment-token` bredvid nyckelfilen. |
| `--key-file <fil>` | Annan nyckelfil. Även `WINCOMPLIANCE_KEY_FILE`. |
| `--ca-file <fil>` | Bara macOS/Linux: lita på serverns certifikat via denna CA (PEM), t.ex. företagets egen CA som inte finns i systemets förtroendelager. Även `WINCOMPLIANCE_CA_FILE`. Ges till curl som `--cacert` och till wget som `ca_certificate`. På Windows används datorns certifikatlager. |
| `--sbom` | `scan` skickar också en CycloneDX-SBOM av datorn. |

`scan` med `--server` skriver JSON-rapporten som vanligt och skickar den sedan. Lyckas inte uppladdningen blir
slutkoden **3** (rapporten finns kvar lokalt och kan skickas senare med `upload`). En rapport som redan finns på
servern räknas som lyckad (`already on the server`). Slutkod 2 betyder som vanligt fel i anropet eller verktyget
(t.ex. fel URL eller en CA-fil som inte går att läsa), så ett schemalagt jobb kan försöka igen just vid 3.

### Nyckelfilen

| Plattform | Standardplats |
|---|---|
| Windows, som administratör eller SYSTEM | `%ProgramData%\WinCompliance\server-keys` |
| Windows, vanlig användare | `%LOCALAPPDATA%\WinCompliance\server-keys` |
| macOS/Linux som root | `/etc/wincompliance/server-keys` |
| macOS/Linux, vanlig användare | `~/.config/wincompliance/server-keys` |

En rad per server och dator (server, maskin, nyckel, tillgångs-id, tabbseparerat). Filen och `enrollment-token`
är läsbara bara för ägaren (SYSTEM och administratörer på Windows, `chmod 600` på macOS/Linux).

### Säkerhet

- Token och nycklar skickas bara över **https**. Vanlig http tillåts bara till den egna datorn (`localhost`,
  `127.0.0.1`, `[::1]`, med en valfri portsiffra och inget annat före första `/`) eller med
  `WINCOMPLIANCE_ALLOW_HTTP=1` för en testserver.
- Uppladdningsnycklar står aldrig på någon kommandorad, och sh-klienten ger token och nyckel till curl i en fil som
  bara ägaren kan läsa. Token som ges med `--enrollment-token` syns däremot i processlistan för wincompliance-anropet
  självt; använd `WINCOMPLIANCE_ENROLLMENT_TOKEN` eller filen `enrollment-token` där andra användare kan se
  processer. Schemalagda skanningar läser token från fil.
- Rapporterna skickas gzip-komprimerade.

## Schemalagda skanningar

```powershell
# Windows (schemalagd aktivitet som SYSTEM). Token sparas i <InstallPath>\enrollment-token (bara SYSTEM och administratörer).
.\deploy\Register-WCScheduledScan.ps1 -ToolPath \\srv\WinCompliance$\tool\wincompliance-tool.zip `
    -ServerUrl https://cccp.example.com -EnrollmentToken $token -Format json,cyclonedx
```

```sh
# macOS och Linux (launchd, systemd-timer eller cron). Token sparas i /etc/wincompliance/enrollment-token (600).
sudo sh deploy/register-wincompliance-scan.sh --tool ./wincompliance-tool.tar.gz \
    --server https://cccp.example.com --enrollment-token "$TOKEN" --format json,cyclonedx
```

`-ServerUrl`/`--server` kan kombineras med `-ResultPath`/`--result-path` och Azure Blob: rapporten levereras då
till alla ställen. Misslyckas uppladdningen till servern får status-filen `Failed` med orsaken.

## Felsökning

| Meddelande | Orsak |
|---|---|
| `no upload key for ... yet` | Datorn har inte registrerats på den servern. Ange registreringstoken en gång. |
| `401 unknown or revoked key` | Nyckeln är spärrad på servern. Ange token igen så registreras datorn på nytt. |
| `403` | Rapporten beskriver en annan dator än nyckeln hör till. |
| `413` | Filen är större än serverns gräns. |
| `refusing to send keys over plain http` | Använd https. |
| `could not reach ...` | Nätverk, brandvägg, proxy eller certifikat. Kontrollera med `curl -v https://<server>/healthz`. |
