# The forest root's DNS knows its child domains: once a child's DC answers, its zone is delegated to
# it and forwarded to it.
. "$PSScriptRoot\common.ps1"

foreach ($child in $Lab.domains.PSObject.Properties | Where-Object { ($_.Name -split '\.', 2)[1] -eq $MyDomain }) {
    $childDc = $child.Value.dc
    $childIp = $Run.ips.$childDc
    $nameServer = "$($Lab.hosts.$childDc.hostname).$($child.Name)"
    $zone = ($child.Name -split '\.')[0]

    Wait-Until "child domain $($child.Name) on $childIp (LDAP)" -Minutes $OtherMachineMinutes {
        Test-DomainLdap $childIp
    }

    $delegation = Get-DnsServerZoneDelegation -Name $MyDomain -ChildZoneName $zone -ErrorAction SilentlyContinue
    $glue = @($delegation | ForEach-Object { $_.IPAddress } | ForEach-Object { "$($_.RecordData.IPv4Address)" })
    # The promotion already created the delegation, to the DC's name in capitals (WINTERFELL.north...).
    # GOAD then added it again under the lab's name, which DNS keeps as written: so does this.
    $names = @($delegation | ForEach-Object { "$($_.NameServer.RecordData.NameServer)" })
    if ($glue -notcontains $childIp -or $names -cnotcontains "$nameServer.") {
        Add-DnsServerZoneDelegation -Name $MyDomain -ChildZoneName $zone -NameServer $nameServer -IPAddress $childIp | Out-Null
        Set-Changed "delegation of $zone.$MyDomain to $nameServer ($childIp)"
    } else { Write-Step "delegation in place: $zone.$MyDomain" }

    if (-not (Get-DnsServerZone -Name $child.Name -ErrorAction SilentlyContinue)) {
        Add-DnsServerConditionalForwarderZone -Name $child.Name -MasterServers $childIp
        Set-Changed "conditional forwarder $($child.Name) -> $childIp"
    } else { Write-Step "zone in place: $($child.Name)" }
}

Complete-Phase
