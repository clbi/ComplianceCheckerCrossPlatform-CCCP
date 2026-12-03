# SBOM – förteckning över installerad programvara

`sbom` är ett eget steg, skilt från skanningen. Det skriver en *software bill of materials* (SBOM) för datorn
som verktyget körs på: operativsystemet och alla installerade program och paket, i ett standardformat som andra
verktyg kan läsa. Precis som skanningen är det skrivskyddat och kräver inget extra på datorerna.

| Format | Fil | Används av |
|---|---|---|
| **CycloneDX 1.6 JSON** (standard) | `<namn>.cdx.json` | OWASP Dependency-Track, Grype, Trivy, de flesta SBOM- och sårbarhetsverktyg |
| **SPDX 2.3 JSON** | `<namn>.spdx.json` | Verktyg och upphandlingskrav som kräver SPDX (ISO/IEC 5962) |

Båda filerna valideras i CI mot de officiella JSON-scheman (CycloneDX 1.6 och SPDX 2.3).

## Skapa en SBOM för en dator

```powershell
# Windows (inbyggda Windows PowerShell 5.1 räcker), CycloneDX i .\reports
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\wincompliance.ps1 sbom

# Båda formaten, eget namn och egen mapp
pwsh -File .\wincompliance.ps1 sbom --format cyclonedx,spdx --output C:\Reports --name srv-app01
```

```sh
# macOS och Linux (bara sh och awk; som root för att se alla paket och program)
sudo sh unix/wincompliance.sh sbom --format all --output /tmp/wc
```

| Alternativ | Betydelse |
|---|---|
| `-f, --format <lista>` | `cyclonedx`, `spdx` eller `all` (standard `cyclonedx`) |
| `-o, --output <mapp>` | Mapp för filerna (standard `./reports`) |
| `--name <namn>` | Filnamn utan ändelse (standard `sbom-<dator>-<tid>`) |
| `--data <fil.json>` | SBOM för en maskinbeskrivning i stället för datorn (tester, demo) |

`wincompliance.ps1 sbom` på en Mac eller Linuxdator lämnar över till `unix/wincompliance.sh`, så samma kommando
fungerar överallt.

## Vad som kommer med

| System | Källa | Package URL (purl) |
|---|---|---|
| Windows | Programlistan i registret (Uninstall-nycklarna: 64- och 32-bitars för hela datorn, samt den inloggade användarens) – samma lista som "Program och funktioner" och kontrollen av end-of-life-programvara använder | – (Windows-program har ingen purl-typ) |
| Debian, Ubuntu m.fl. | `dpkg-query` (installerade paket med arkitektur) | `pkg:deb/ubuntu/openssl@3.0.13-0ubuntu3?arch=amd64&distro=ubuntu-24.04` |
| RHEL, Rocky, Alma, Fedora, SUSE, Amazon Linux | `rpm -qa` (med epoch och arkitektur) | `pkg:rpm/rocky/openssl@3.0.7-27.el9?arch=x86_64&epoch=1&distro=rocky-9.4` |
| Alpine | `apk info -v` | `pkg:apk/alpine/...` |
| Arch | `pacman -Q` | `pkg:alpm/arch/...` |
| Linux (alla) | `snap list`, `flatpak list` (om de finns) | – |
| macOS | Programmen i `/Applications`, `/Applications/Utilities` och `/Library/Application Support` (version och bundle-id från `Info.plist`) | – |

Varje SBOM har dessutom:

- **datorn** som `metadata.component` (CycloneDX-typ `device`; SPDX-paketet `SPDXRef-Host`) med OS, arkitektur
  och domän,
- **operativsystemet** som en egen komponent (typ `operating-system`) med version och build,
- för varje program: namn, version, utgivare/leverantör och – där det finns – arkitektur, installationsmapp och
  källa som `wincompliance:*`-egenskaper i CycloneDX respektive `comment` i SPDX.

Package URL:erna gör att sårbarhetsverktyg kan matcha Linuxpaketen mot distributionens säkerhetsmeddelanden.
För Windows- och macOS-program matchar verktygen på namn och version.

## SBOM för många datorer

SBOM-formaten läggs till i rapportformaten, så det fungerar på samma sätt för alla insamlingsvägar. SBOM:en tas
fram efter skanningen; misslyckas den påverkas inte skanningsresultatet.

```powershell
# WinRM (Windows) – hosts\<dator>.cdx.json och .spdx.json bredvid rapporterna
pwsh -File .\wincompliance.ps1 remote --computers servers.txt --format json,html,cyclonedx,spdx
pwsh -File .\wincompliance.ps1 remote --computers servers.txt --sbom          # samma som att lägga till cyclonedx

# SSH (macOS och Linux)
pwsh -File ./wincompliance.ps1 remote --transport ssh --computers linux.txt --ssh-user wcaudit --sudo --format json,html,cyclonedx
```

```powershell
# Schemalagd självskanning på Windows (GPO, Intune, SCCM): <DATOR>.cdx.json levereras till resursen
.\deploy\Register-WCScheduledScan.ps1 -ToolPath \\srv\WinCompliance$\tool\wincompliance-tool.zip -ResultPath \\srv\WinCompliance$\results -Format json,html,cyclonedx
```

```sh
# Schemalagd självskanning på macOS och Linux (launchd, systemd, cron)
sudo sh deploy/register-wincompliance-scan.sh --tool ./wincompliance-tool.tar.gz --result-path /mnt/wincompliance/results --format json,html,cyclonedx
```

I Ansible-playbooken (`deploy/ansible/wincompliance.yml`) sätter du `wincompliance_formats: "json,html,cyclonedx"`.

`merge` bryr sig inte om SBOM-filerna på resursen (de läses inte som skanningsresultat), så de kan ligga i samma
mapp. Ladda upp dem till t.ex. Dependency-Track (ett projekt per dator) för löpande sårbarhetsbevakning.

## Använda modulen direkt (Windows)

```powershell
Import-Module .\WinCompliance.psd1
Export-WCSbom -Format cyclonedx,spdx -OutputDirectory C:\Reports
$bom = New-WCSbom -Format CycloneDX          # ordnad hashtable, t.ex. | ConvertTo-Json -Depth 12
(Get-WCSoftwareInventory).Components | Sort-Object Publisher | Format-Table Name, Version, Publisher
```

## Begränsningar

- Windows: program som inte registrerar sig i programlistan (t.ex. kopierade/portabla program, Microsoft Store-appar
  och Windows-funktioner och serverroller som IIS eller AD DS) kommer inte med. Andra användares
  HKCU-installationer syns bara när den användaren kör verktyget.
- macOS: bara program i mapparna ovan; Homebrew-paket och Apples egna program i `/System/Applications` kommer
  inte med.
- Ingen fil- eller biblioteksnivå: SBOM:en beskriver installerade program och paket, inte innehållet i dem.
