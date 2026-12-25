# A forest root's DC (the trust group) and the other forest: the other forest's domains are
# forwarded to their own DCs, by zones kept in this forest's DNS partition (so that a child
# domain's DNS server has them too: castelblack finds braavos through winterfell). Then it waits
# for the forest it trusts to answer: DNS, LDAP, the DC locator. The trust itself is trust.ps1's.
. "$PSScriptRoot\common.ps1"

$trusted = $MyDomainData.trust
$parentDomain = ($MyDomain -split '\.', 2)[1]

foreach ($d in $Lab.domains.PSObject.Properties) {
    # This domain's own zone, its parent's (dc-dns) and its children's (parent-child-dns) aside.
    if ($d.Name -in $MyDomain, $parentDomain -or ($d.Name -split '\.', 2)[1] -eq $MyDomain) { continue }
    $ip = $Run.ips.($d.Value.dc)
    # The forest's DNS partition may still be being made on a DC just promoted.
    Wait-Until "conditional forwarder $($d.Name)" -Minutes 10 {
        if (Get-DnsServerZone -Name $d.Name -ErrorAction SilentlyContinue) { return $true }
        Add-DnsServerConditionalForwarderZone -Name $d.Name -MasterServers $ip -ReplicationScope Forest
        Set-Changed "conditional forwarder $($d.Name) -> $ip"
        $true
    }
}

if ($trusted) {
    $trustedFqdn = "$($Lab.hosts.($Lab.domains.$trusted.dc).hostname).$trusted"
    # No credentials in the poll: a bad one would count toward a lockout.
    Wait-Until "forest $trusted on $trustedFqdn (DNS, LDAP, DC locator)" -Minutes $OtherMachineMinutes {
        Resolve-DnsName -Name "_ldap._tcp.dc._msdcs.$trusted" -Type SRV -DnsOnly -ErrorAction Stop | Out-Null
        if (-not (Test-DomainLdap $trustedFqdn)) { return $false }
        Test-DcLocator $trusted
    }
}

Complete-Phase
