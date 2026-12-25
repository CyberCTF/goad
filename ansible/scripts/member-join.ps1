# A member server joins its domain: the lab adapter first for routing and pointed at its DC's
# DNS, then a wait for the domain to answer (DNS, then an LDAP bind as its admin), then the join.
# The restart that follows is Ansible's. Ends with whether a restart is due.
. "$PSScriptRoot\common.ps1"

$reboot = $false
$labNic = Get-LabAdapter
$ipif = Get-NetIPInterface -InterfaceIndex $labNic.InterfaceIndex -AddressFamily IPv4
if ($ipif.InterfaceMetric -ne 10 -or $ipif.AutomaticMetric -eq 'Enabled') {
    Set-NetIPInterface -InterfaceIndex $labNic.InterfaceIndex -InterfaceMetric 10
    Set-Changed "$($labNic.Name) routes first (metric 10)"
}
$have = @((Get-DnsClientServerAddress -InterfaceIndex $labNic.InterfaceIndex -AddressFamily IPv4).ServerAddresses)
if (($have -join ',') -ne $Run.dns_ip) {
    Set-DnsClientServerAddress -InterfaceIndex $labNic.InterfaceIndex -ServerAddresses $Run.dns_ip
    Clear-DnsClientCache
    Set-Changed "DNS server of $($labNic.Name): $($Run.dns_ip)"
}

$cs = Get-CimInstance Win32_ComputerSystem
if ($cs.PartOfDomain -and $cs.Domain -eq $MyDomain) {
    Write-Step "member of $MyDomain already"
} else {
    $user = "$AdminUser@$MyDomain"
    $password = $Lab.domains.$MyDomain.domain_password
    # The DC locator is what Add-Computer asks: DNS and LDAP answer before a new DC advertises itself.
    Wait-Until "domain $MyDomain (DNS, LDAP, DC locator)" -Minutes $OtherMachineMinutes {
        # LDAP from the DC the SRV record names, not by the domain's name: that binding asks the DC
        # locator, whose negative cache (a lookup before the DC advertised) can hold a ready
        # domain back for minutes. Test-DcLocator forces a fresh lookup.
        $dc = Resolve-DnsName -Name "_ldap._tcp.dc._msdcs.$MyDomain" -Type SRV -DnsOnly -ErrorAction Stop | Where-Object Type -eq 'SRV' | Select-Object -First 1
        if (-not $dc -or -not (Test-DomainLdap $dc.NameTarget)) { return $false }
        Test-DcLocator $MyDomain
    }
    # A DC that has just come up can still refuse a join for a short while (Netlogon, SYSVOL). Each
    # try may count as a bad logon (5 lock the account in this lab): 3 tries, a minute apart.
    $cred = New-Credential $user $password
    $tries = 0
    while ($true) {
        try {
            Add-Computer -DomainName $MyDomain -Credential $cred -Force -WarningAction SilentlyContinue
            break
        } catch {
            $tries++
            if ($tries -ge 3) { throw "joining $MyDomain as $user failed $tries times: $($_.Exception.Message)" }
            Write-Step "join refused ($tries/3), trying again in 60 s: $($_.Exception.Message)"
            Start-Sleep -Seconds 60
        }
    }
    Set-Changed "joined $MyDomain"
    $reboot = $true
}

Complete-Phase
[pscustomobject]@{ reboot_required = $reboot }
