# Script check: NetBIOS over TCP/IP is disabled on every network adapter.
@{
    Id          = 'WC-NET-031'
    Title       = 'NetBIOS over TCP/IP is disabled on all network adapters'
    Severity    = 'Medium'
    Level       = 'high'
    Category    = 'Network security'
    Description = 'Checks NetbiosOptions = 2 (disabled) for every adapter under HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces.'
    Rationale   = 'NetBIOS name service (NBT-NS) answers can be spoofed to capture NTLM hashes, and NetBIOS session service (TCP 139) exposes SMB over a legacy transport. WC-NET-017 (P-node) stops broadcasts; disabling NetBIOS over TCP/IP removes the protocol entirely.'
    Remediation = 'Set NetBIOS over TCP/IP = Disabled on each adapter (adapter properties > IPv4 > Advanced > WINS), DHCP option 001 (Microsoft vendor class) = 0x2, or NetbiosOptions = 2 under each Tcpip_{GUID} key by script or Intune.'
    References  = @{ Iso27002 = @('8.20', '8.21'); CisControls = @('4.8'); Nist = @('CM-7', 'SC-20') }
    Test        = {
        param($Provider, $Context, $Check)
        $root = 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces'
        $ifs = @($Provider.GetRegistrySubKeys($root) | Where-Object { $_ -like 'Tcpip_*' })
        if ($ifs.Count -eq 0) { return New-WCTestResult -Status NotApplicable -Message 'NetBIOS over TCP/IP has no adapter bindings (NetBT not installed)' }
        $state = foreach ($i in $ifs) {
            $v = $Provider.GetRegistryValue("$root\$i", 'NetbiosOptions')
            [pscustomobject]@{ Adapter = $i.Substring(6); Value = $(if ($null -eq $v) { 0 } else { [int]$v }) }
        }
        $bad = @($state | Where-Object { $_.Value -ne 2 })
        $actual = @($state | ForEach-Object { "$($_.Adapter)=$($_.Value)" })
        if ($bad.Count) {
            return New-WCTestResult -Status Fail -Actual $actual -Expected 'NetbiosOptions = 2 on every adapter' `
                -Message "NetBIOS over TCP/IP is not disabled on $($bad.Count) of $($ifs.Count) adapter(s): $(@($bad | ForEach-Object { $_.Adapter }) -join ', ') (0 = DHCP default, 1 = enabled)"
        }
        New-WCTestResult -Status Pass -Actual $actual -Expected 'NetbiosOptions = 2 on every adapter' -Message "Disabled on all $($ifs.Count) adapter(s)"
    }
}
