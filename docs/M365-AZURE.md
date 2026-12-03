# Microsoft 365, Entra ID och Azure

WinCompliance kan granska en **Microsoft 365-/Entra ID-/Azure-tenant** och redovisa den i samma rapportformat
som en dator: samma HTML-, JSON-, CSV- och SARIF-rapporter, samma ISO/IEC 27002-koppling och samma fleet-rapport.
Tenanten blir en rad bland datorerna, så hela miljön syns på ett ställe.

```powershell
pwsh -File .\wincompliance.ps1 tenant --tenant contoso.onmicrosoft.com --device-code
```

## Varför API:er och inte skript?

Inställningarna för Microsoft 365, Entra ID och Azure finns inte på någon dator utan i Microsofts moln. De kan bara
läsas genom Microsofts API:er. Kommandot `tenant` frågar därför tenanten direkt, och bara med läsbehörighet:

| Källa | Vad som läses |
|---|---|
| Microsoft Graph | Entra ID-inställningar, villkorsstyrd åtkomst (Conditional Access), roller, konton, MFA-registrering, appar, Secure Score, domäner, SharePoint-inställningar, Intune |
| Exchange Online | Organisations- och transportinställningar, vidarebefordran, DKIM, skadeprogramfilter, delade postlådor (endast `Get-*`-cmdletar) |
| Azure Resource Manager | Prenumerationer, lagringskonton, nätverkssäkerhetsgrupper, Defender for Cloud, Key Vault, SQL, App Service, ägare, aktivitetslogg |
| Publik DNS | SPF och DMARC för e-postdomänerna |

Verktyget skickar bara GET-anrop (och för Exchange Online bara `Get-*`-cmdletar), ändrar aldrig något och kräver
inga PowerShell-moduler: det fungerar i inbyggda Windows PowerShell 5.1 och i PowerShell 7 på Windows, macOS och Linux.
`--remediate` finns inte för en tenant.

## Vad som kontrolleras (60 kontroller)

Kontrollerna följer **CIS Microsoft 365 Foundations Benchmark** och **CIS Microsoft Azure Foundations Benchmark**
där det finns en motsvarande rekommendation, och varje kontroll är kopplad till ISO/IEC 27002:2022.

| Område | Id | Exempel |
|---|---|---|
| Entra ID – inställningar | `WC-ENTRA-001`–`010` | användare kan inte registrera appar eller samtycka till appar, gästinbjudningar och gäståtkomst, SMS/röstsamtal avstängt, Authenticator visar app och plats |
| Entra ID – Conditional Access | `WC-ENTRA-011`–`017` | MFA för alla och för administratörer (eller säkerhetsstandarder), äldre autentisering blockerad, nätfiskeresistent MFA för administratörer, inloggnings- och användarrisk, enhetskodflöde blockerat |
| Entra ID – privilegierad åtkomst | `WC-ENTRA-018`–`021` | 2–4 globala administratörer, administratörer är molnkonton, MFA-registrering för administratörer och användare |
| Entra ID – konton | `WC-ENTRA-022`–`024` | inaktiva gäster och medlemmar, livslängd på klienthemligheter |
| Microsoft 365 | `WC-TENANT-001`, `WC-EXO-003` | Microsoft Secure Score, enhetlig granskningslogg |
| Exchange Online (`--app exchange-online`) | `WC-EXO-001`–`014` | SMTP AUTH av, granskning av postlådor, extern vidarebefordran blockerad, modern autentisering, extern-tagg, DKIM, SPF, DMARC, bilagefilter, Customer Lockbox, delade postlådor kan inte loggas in på |
| SharePoint Online och OneDrive (`--app sharepoint-online`) | `WC-SPO-001`–`006` | inga ”Alla”-länkar, gäster kan inte dela vidare, äldre autentisering blockerad, domänbegränsning, utloggning vid inaktivitet |
| Intune (`--app intune`) | `WC-INTUNE-001`–`003` | enheter utan efterlevnadsprincip räknas som icke-kompatibla, efterlevnadsprinciper finns, andel icke-kompatibla enheter |
| Azure (`--app azure`) | `WC-AZ-001`–`012` | ingen anonym blob-åtkomst, HTTPS/TLS 1.2, RDP/SSH och databasportar inte öppna mot Internet, Defender for Cloud-planer, säkerhetskontakt, Key Vault-rensningsskydd, SQL-brandvägg, få ägare, export av aktivitetsloggen |

Exchange Online, SharePoint, Intune och Azure är moduler som bara körs när tjänsten används (licens finns, eller
prenumerationer syns). Tröskelvärden finns i profilerna: `MinGlobalAdmins`, `MaxGlobalAdmins`,
`MinMfaRegisteredPercent`, `MinSecureScorePercent`, `MaxAppSecretDays`, `MaxNonCompliantDevicePercent`,
`MaxSubscriptionOwners`, `AzureDefenderPlans` och `InactiveAccountDays`.

`wincompliance.ps1 list --os tenant` visar alla kontroller.

## Inloggning

Välj ett av sätten:

| Sätt | När | Flaggor |
|---|---|---|
| **Certifikat** (rekommenderas) | Schemalagda skanningar, inget lösenord att läcka | `--client-id <appId> --certificate <tumavtryck \| fil.pfx>` |
| Klienthemlighet | När certifikat inte går | `--client-id <appId> --client-secret-env <VARIABEL>` (hemligheten läses från en miljövariabel, aldrig från kommandoraden) |
| Enhetskod (interaktivt) | Engångsgranskning av en administratör | `--device-code` |
| Färdiga åtkomsttoken | Pipelines som redan har token | `WINCOMPLIANCE_GRAPH_TOKEN`, `WINCOMPLIANCE_ARM_TOKEN`, `WINCOMPLIANCE_EXO_TOKEN` |

**Enhetskod** använder Microsofts egen app *Microsoft Graph Command Line Tools* och ber om läsbehörigheter i
Graph. Det räcker för Entra ID, SharePoint, Intune och Secure Score. Azure- och Exchange Online-kontrollerna kräver
en egen appregistrering (eller `--client-id` med en egen app som tillåter offentliga klientflöden), annars markeras
de *Skipped* med en förklaring.

### Skapa en appregistrering (en gång)

Kör som Global Administrator (eller Privileged Role Administrator + Application Administrator) med modulen
Microsoft.Graph. Skriptet skapar en app med ett certifikat och **bara läsbehörigheter**:

```powershell
# 1. Certifikat (Windows). macOS/Linux: openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 730 -nodes -subj "/CN=WinCompliance"
#    och openssl pkcs12 -export -inkey key.pem -in cert.pem -out wincompliance.pfx
$cert = New-SelfSignedCertificate -Subject 'CN=WinCompliance tenant scan' -CertStoreLocation Cert:\CurrentUser\My `
    -KeyExportPolicy NonExportable -KeySpec Signature -KeyLength 2048 -NotAfter (Get-Date).AddYears(2)

# 2. App och tjänsthuvudnamn
Connect-MgGraph -Scopes Application.ReadWrite.All, AppRoleAssignment.ReadWrite.All, RoleManagement.ReadWrite.Directory
$app = New-MgApplication -DisplayName 'WinCompliance tenant scan' -SignInAudience AzureADMyOrg `
    -KeyCredentials @(@{ Type = 'AsymmetricX509Cert'; Usage = 'Verify'; Key = $cert.RawData })
$sp = New-MgServicePrincipal -AppId $app.AppId

# 3. Läsbehörigheter i Microsoft Graph (programbehörigheter, administratörsmedgivande ges här)
$graph = Get-MgServicePrincipal -Filter "appId eq '00000003-0000-0000-c000-000000000000'"
$perms = 'Directory.Read.All', 'Policy.Read.All', 'RoleManagement.Read.Directory', 'AuditLog.Read.All', 'Reports.Read.All',
    'UserAuthenticationMethod.Read.All', 'SecurityEvents.Read.All', 'SharePointTenantSettings.Read.All',
    'DeviceManagementConfiguration.Read.All', 'DeviceManagementManagedDevices.Read.All', 'Application.Read.All',
    'Domain.Read.All', 'Organization.Read.All'
foreach ($p in $perms) {
    $role = $graph.AppRoles | Where-Object { $_.Value -eq $p -and $_.AllowedMemberTypes -contains 'Application' }
    New-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $sp.Id -PrincipalId $sp.Id -ResourceId $graph.Id -AppRoleId $role.Id | Out-Null
}

# 4. Exchange Online: Exchange.ManageAsApp + rollen Global Reader (läsbehörighet i Exchange Online och Entra ID)
$exo = Get-MgServicePrincipal -Filter "appId eq '00000002-0000-0ff1-ce00-000000000000'"
$role = $exo.AppRoles | Where-Object Value -EQ 'Exchange.ManageAsApp'
New-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $sp.Id -PrincipalId $sp.Id -ResourceId $exo.Id -AppRoleId $role.Id | Out-Null
New-MgRoleManagementDirectoryRoleAssignment -PrincipalId $sp.Id -RoleDefinitionId 'f2ef992c-3afb-46b9-b7cf-a126ee74c451' -DirectoryScopeId '/' | Out-Null

"Tenant: $((Get-MgContext).TenantId)  Client id: $($app.AppId)  Certificate: $($cert.Thumbprint)"
```

**Azure:** ge appen rollen **Reader** på de prenumerationer som ska granskas, eller på rotgruppen för
hanteringsgrupper så att alla prenumerationer ingår:

```powershell
az role assignment create --assignee <client id> --role Reader --scope /providers/Microsoft.Management/managementGroups/<tenant id>
```

Behörigheter som saknas ger inga fel i rapporten: kontrollen markeras **Skipped** och meddelandet säger vilket anrop
som nekades. Några kontroller kräver också licens: inloggningsaktivitet (`WC-ENTRA-022`/`023`) och MFA-registrering
(`WC-ENTRA-020`/`021`) kräver Entra ID P1, riskprinciper (`WC-ENTRA-015`/`016`) kräver Entra ID P2 och
Customer Lockbox kräver Microsoft 365 E5 eller tillägget.

## Köra en skanning

```powershell
# Certifikat i certifikatarkivet (Windows)
pwsh -File .\wincompliance.ps1 tenant --tenant contoso.onmicrosoft.com --client-id <appId> --certificate <tumavtryck>

# .pfx-fil (macOS, Linux, Windows); lösenordet i en miljövariabel
WC_PFX_PASSWORD='...' pwsh -File ./wincompliance.ps1 tenant --tenant contoso.onmicrosoft.com --client-id <appId> \
    --certificate ./wincompliance.pfx --certificate-password-env WC_PFX_PASSWORD

# Bara vissa delar, bara vissa prenumerationer
pwsh -File .\wincompliance.ps1 tenant --tenant contoso.onmicrosoft.com --device-code --app none          # bara Entra ID
pwsh -File .\wincompliance.ps1 tenant ... --app azure --skip-os --subscriptions "Produktion,Test"

# Med token från Azure CLI (t.ex. i en pipeline)
$env:WINCOMPLIANCE_ARM_TOKEN = az account get-access-token --resource https://management.azure.com --query accessToken -o tsv
pwsh -File .\wincompliance.ps1 tenant --tenant contoso.onmicrosoft.com --app azure --skip-os
```

Alla vanliga skanningsflaggor fungerar: `--profile`, `--app`, `--check`, `--control`, `--severity`, `--format`,
`--output`, `--name`, `--fail-on`. Utan `--name` heter rapporten `wincompliance-<standarddomän>-<tid>`.

### Prova utan tenant

```powershell
pwsh -File .\wincompliance.ps1 tenant --data tests/fixtures/tenant-weak.json --format console,html
```

`tests/fixtures/tenant-hardened.json` och `tenant-weak.json` är beskrivningar av en tenant i samma form som API:erna
svarar. Alla kontroller går igenom på den första och fallerar på den andra.

## Tenanten i fleet-rapporten

En tenantskanning skriver samma JSON som en dator. Lägg den där datorernas resultat samlas, så tar `merge` med den:

```powershell
pwsh -File .\wincompliance.ps1 tenant --tenant contoso.onmicrosoft.com --client-id <appId> --certificate <tumavtryck> `
    --format json,html --output \\srv\WinCompliance$\results\tenant --name contoso-tenant
pwsh -File .\wincompliance.ps1 merge --input \\srv\WinCompliance$\results --max-age 14
```

I fleet-rapporten visas tenanten med operativsystemsfamiljen **Tenant** (filtret *All operating systems*), plattform
*Tenant* och tenant-id i stället för build-nummer. Vanligaste avvikelser och ISO 27002-vyn räknar tenanten precis som
en dator.

**Schemalägg** tenantskanningen på en server (Schemaläggaren i Windows, cron eller en pipeline) med
certifikatinloggning, till exempel en gång per dygn före `merge`.

## Exchange Online

Exchange Online-inställningarna finns inte i Microsoft Graph. Verktyget läser dem genom samma REST-gränssnitt som
Microsofts modul ExchangeOnlineManagement (v3) använder (`https://outlook.office365.com/adminapi/beta/<tenant>/InvokeCommand`)
och tillåter bara `Get-*`-cmdletar. Gränssnittet är inte officiellt dokumenterat. Microsofts nya Exchange Online
Admin API (förhandsversion 2025) täcker ännu bara ett fåtal cmdletar; kontrollerna flyttas dit när det räcker.
Om Microsoft ändrar gränssnittet blir Exchange-kontrollerna *Error* eller *Skipped* medan resten av skanningen fungerar.

## Begränsningar

- Endast det globala Microsoft-molnet (inte GCC High, DoD eller 21Vianet).
- Teams-inställningar och Defender for Office 365-principer (Safe Links, Safe Attachments) granskas inte ännu.
- Antalet globala administratörer räknar aktiva tilldelningar; berättigade (PIM) tilldelningar räknas inte.
- Kontrollerna är en ögonblicksbild av konfigurationen; de ersätter inte Secure Score, Defender for Cloud eller
  loggövervakning.
