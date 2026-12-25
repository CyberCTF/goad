# A DC's promotion. The forest root creates its forest; a child domain's DC points its DNS at the
# parent DC, waits for the forest to answer (DNS and AD Web Services), then creates its domain.
# Either way the restart that follows is Ansible's. Ends with whether a restart is due.
. "$PSScriptRoot\common.ps1"

$reboot = $false
$password = $MyDomainData.domain_password
$parentDomain = ($MyDomain -split '\.', 2)[1]
$isChild = $Lab.domains.PSObject.Properties.Name -contains $parentDomain

if ((Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4) {
    Write-Step "already a DC of $((Get-CimInstance Win32_ComputerSystem).Domain)"
} elseif (-not $isChild) {
    Write-Step "creating the forest $MyDomain"
    $result = Install-ADDSForest -DomainName $MyDomain -DomainNetbiosName $MyDomainData.netbios_name `
        -SafeModeAdministratorPassword (ConvertTo-SecureString $password -AsPlainText -Force) `
        -InstallDns:$true -SkipPreChecks -NoRebootOnCompletion -Confirm:$false -Force -WarningAction SilentlyContinue
    if ($result.Status -ne 'Success') { throw "forest creation failed: $($result.Message)" }
    try { Start-Service Netlogon } catch { Write-Step "Netlogon not started yet: $($_.Exception.Message)" }
    Set-Changed "forest $MyDomain"
    $reboot = $true
} else {
    $parentDc = $Lab.domains.$parentDomain.dc
    $parentIp = $Run.ips.$parentDc
    $parentFqdn = "$($Lab.hosts.$parentDc.hostname).$parentDomain"

    # The parent DC is the only DNS from here, on both adapters: the NAT one keeps the
    # hypervisor's resolvers otherwise, which don't know the parent domain (dcpromo 8524).
    foreach ($adapter in @(Get-LabAdapter) + @(Get-NatAdapter)) {
        if (-not $adapter) { continue }
        $have = @((Get-DnsClientServerAddress -InterfaceIndex $adapter.InterfaceIndex -AddressFamily IPv4).ServerAddresses)
        if (($have -join ',') -ne $parentIp) {
            Set-DnsClientServerAddress -InterfaceIndex $adapter.InterfaceIndex -ServerAddresses $parentIp
            Set-Changed "DNS server of $($adapter.Name): $parentIp"
        }
    }
    Clear-DnsClientCache

    $parentCred = New-Credential "$AdminUser@$parentDomain" $Lab.domains.$parentDomain.domain_password
    # No credentials in the poll (a bad one would count toward a lockout); the promotion checks them.
    # The DC locator test (nltest /dsgetdc) is the one Install-ADDSDomain makes: DNS and LDAP can
    # answer before the parent DC's netlogon does.
    Wait-Until "forest $parentDomain on $parentFqdn (DNS, LDAP, DC locator)" -Minutes $OtherMachineMinutes {
        Resolve-DnsName -Name "_ldap._tcp.dc._msdcs.$parentDomain" -Type SRV -DnsOnly -ErrorAction Stop | Out-Null
        if (-not (Test-DomainLdap $parentFqdn)) { return $false }
        Test-DcLocator $parentDomain
    }

    $newName = ($MyDomain -split '\.')[0]
    $tries = 0
    while ($true) {
        # A failed earlier attempt leaves its database behind, which the next one refuses ("the
        # database has been replaced"): not a DC yet, so nothing there is in use.
        foreach ($d in 'C:\Windows\NTDS', 'C:\Windows\SYSVOL') {
            if (Test-Path $d) { Remove-Item -Recurse -Force $d; Write-Step "removed a failed attempt's $d" }
        }
        Remove-Item C:\Windows\Logs\edb*, C:\Windows\Logs\res*.jrs -Force -ErrorAction SilentlyContinue

        Write-Step "creating the child domain $MyDomain under $parentDomain"
        # Install-ADDSDomain reports a failed promotion in its result, or throws for a parent it
        # can't reach yet (a DC just promoted, restarting its DNS): three tries, a minute apart.
        try {
            $result = Install-ADDSDomain -Credential $parentCred -SkipPreChecks -NewDomainName $newName `
                -NewDomainNetbiosName $MyDomainData.netbios_name -ParentDomainName $parentDomain `
                -ReplicationSourceDC $parentFqdn -DatabasePath 'C:\Windows\NTDS' -SYSVOLPath 'C:\Windows\SYSVOL' `
                -LogPath 'C:\Windows\Logs' -SafeModeAdministratorPassword (ConvertTo-SecureString $password -AsPlainText -Force) `
                -Force -NoRebootOnCompletion -WarningAction SilentlyContinue
            $message = if ($result.Status -ne 'Success') { "$($result.Message)" } else { '' }
        } catch { $message = $_.Exception.Message }
        if (-not $message) { break }
        $tries++
        $message = $message -replace '\s+', ' '
        if ($tries -ge 3) { throw "child domain promotion failed $tries times, last: $message" }
        Write-Step "promotion failed, trying again in 60 s: $message"
        Start-Sleep -Seconds 60
    }
    Set-Changed "child domain $MyDomain"
    $reboot = $true
}

Complete-Phase
[pscustomobject]@{ reboot_required = $reboot }
