# AD CS checks that read the configuration of the active CA (its registry key is named after the CA).
$common = @{ Category = 'AD Certificate Services'; Platforms = @('Server', 'DomainController') }

@{
    Id          = 'WC-ADCS-001'
    Title       = 'The CA does not accept subject alternative names from requests (ESC6)'
    Severity    = 'Critical'
    Description = 'Checks that the CA policy module EditFlags do not contain EDITF_ATTRIBUTESUBJECTALTNAME2 (0x40000).'
    Rationale   = 'With this flag anyone who can enroll in any template can request a certificate for any user, including domain admins (ESC6).'
    Remediation = 'certutil -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2, then restart the CA service (net stop certsvc && net start certsvc).'
    References  = @{ Iso27002 = @('8.24', '8.5', '8.2'); CisControls = @('4.1'); Nist = @('SC-17', 'IA-5(2)'); Other = @('SpecterOps "Certified Pre-Owned" ESC6') }
    Test        = {
        param($Provider, $Context, $Check)
        Get-WCCertificateAuthorityResult -Provider $Provider -SubKey 'PolicyModules\CertificateAuthority_MicrosoftDefault.Policy' -Name 'EditFlags' `
            -Test { param($v) ([int64]$v -band 0x40000) -eq 0 } -Expected 'EDITF_ATTRIBUTESUBJECTALTNAME2 (0x40000) not set'
    }
} + $common

@{
    Id          = 'WC-ADCS-002'
    Title       = 'The CA requires encrypted certificate requests over RPC (ESC11)'
    Severity    = 'High'
    Description = 'Checks that the CA InterfaceFlags contain IF_ENFORCEENCRYPTICERTREQUEST (0x200, the default).'
    Rationale   = 'Without it NTLM authentication to the CA RPC interface can be relayed to request certificates (ESC11).'
    Remediation = 'certutil -setreg CA\InterfaceFlags +IF_ENFORCEENCRYPTICERTREQUEST and restart the CA service.'
    References  = @{ Iso27002 = @('8.24', '8.21'); CisControls = @('3.10'); Nist = @('SC-8', 'SC-23') }
    Test        = {
        param($Provider, $Context, $Check)
        Get-WCCertificateAuthorityResult -Provider $Provider -Name 'InterfaceFlags' -Test { param($v) ([int64]$v -band 0x200) -ne 0 } `
            -Expected 'IF_ENFORCEENCRYPTICERTREQUEST (0x200) set'
    }
} + $common

@{
    Id          = 'WC-ADCS-003'
    Title       = 'The CA audits all events'
    Severity    = 'Medium'
    Description = 'Checks that the CA AuditFilter is 127 (start/stop, backup/restore, issued and pending requests, revocation, security and configuration changes, key archival). Also enable "Audit Certification Services" in the audit policy.'
    Rationale   = 'Certificate issuance and CA configuration changes are key evidence when certificate-based attacks are investigated.'
    Remediation = 'certutil -setreg CA\AuditFilter 127; auditpol /set /subcategory:"Certification Services" /success:enable /failure:enable; restart the CA service.'
    References  = @{ Iso27002 = @('8.15', '8.24'); CisControls = @('8.2'); Nist = @('AU-2', 'AU-12') }
    Test        = {
        param($Provider, $Context, $Check)
        Get-WCCertificateAuthorityResult -Provider $Provider -Name 'AuditFilter' -Test { param($v) [int64]$v -eq 127 } -Expected '127 (all events)' -Default 0
    }
} + $common

@{
    Id          = 'WC-ADCS-004'
    Title       = 'CA role separation is enforced'
    Severity    = 'Low'
    Level       = 'high'
    Description = 'Checks that RoleSeparationEnabled = 1 on the CA, so one person cannot hold both the CA administrator and certificate manager roles.'
    Rationale   = 'Role separation stops a single administrator from both reconfiguring the CA and approving certificates.'
    Remediation = 'Assign the CA Administrator and Certificate Manager roles to different groups, then certutil -setreg CA\RoleSeparationEnabled 1 and restart the CA service.'
    References  = @{ Iso27002 = @('5.3', '8.2'); CisControls = @('6.8'); Nist = @('AC-5') }
    Test        = {
        param($Provider, $Context, $Check)
        Get-WCCertificateAuthorityResult -Provider $Provider -Name 'RoleSeparationEnabled' -Test { param($v) [int64]$v -eq 1 } -Expected '1' -Default 0
    }
} + $common

@{
    Id          = 'WC-ADCS-007'
    Title       = 'The CA adds the SID security extension to certificates (ESC16)'
    Severity    = 'High'
    Description = 'Checks that the CA policy module DisableExtensionList does not contain szOID_NTDS_CA_SECURITY_EXT (1.3.6.1.4.1.311.25.2).'
    Rationale   = 'Without the SID extension every certificate the CA issues falls back to weak UPN/DNS mapping on the domain controllers, so an attacker who controls an account UPN can obtain a certificate that authenticates as another user (ESC16, the CA-wide form of ESC9).'
    Remediation = 'certutil -setreg policy\DisableExtensionList -1.3.6.1.4.1.311.25.2, restart the CA service (net stop certsvc && net start certsvc) and keep StrongCertificateBindingEnforcement = 2 on the domain controllers (WC-ADDS-006).'
    References  = @{ Iso27002 = @('8.24', '8.5'); CisControls = @('4.1'); Nist = @('SC-17', 'IA-5(2)'); Other = @('Certipy ESC16', 'Microsoft KB5014754') }
    Test        = {
        param($Provider, $Context, $Check)
        Get-WCCertificateAuthorityResult -Provider $Provider -SubKey 'PolicyModules\CertificateAuthority_MicrosoftDefault.Policy' -Name 'DisableExtensionList' `
            -Test { param($v) -not (@($v | ForEach-Object { ([string]$_).Trim() }) -contains '1.3.6.1.4.1.311.25.2') } -Expected '1.3.6.1.4.1.311.25.2 not disabled' -Default ''
    }
} + $common
