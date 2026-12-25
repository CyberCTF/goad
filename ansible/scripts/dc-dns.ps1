# A DC's DNS server, right after its promotion's restart: it answers on the lab address only,
# forwards to the lab's forwarder (no root hints). A child domain's DC also forwards its parent's
# zone to the parent DC and starts AD Web Services on its own (GOAD issue 156). It first waits for
# the DC to advertise itself (Wait-DcAdvertising): every later phase, and every other machine, needs it.
. "$PSScriptRoot\common.ps1"

Wait-DcAdvertising

$ip = $Run.ips.$HostKey
$listen = @((Get-DnsServerSetting -All).ListeningIPAddress | ForEach-Object { "$_" })
if (($listen -join ',') -ne $ip) {
    $null = Invoke-Native dnscmd ., /resetlistenaddresses, $ip -Quiet
    Set-Changed "DNS listens on $ip only"
}

$fwd = Get-DnsServerForwarder
if ((@($fwd.IPAddress | ForEach-Object { "$_" }) -join ',') -ne $Run.dns_forwarder -or $fwd.UseRootHint) {
    Set-DnsServerForwarder -IPAddress $Run.dns_forwarder -UseRootHint $false
    Set-Changed "DNS forwarder $($Run.dns_forwarder), no root hints"
}

$parentDomain = ($MyDomain -split '\.', 2)[1]
if ($Lab.domains.PSObject.Properties.Name -contains $parentDomain) {
    if ((Get-CimInstance Win32_Service -Filter "Name='adws'").StartMode -ne 'Auto') {
        Set-Service -Name adws -StartupType Automatic
        Set-Changed 'AD Web Services start automatically'
    }
    $parentIp = $Run.ips.($Lab.domains.$parentDomain.dc)
    if (-not (Get-DnsServerZone -Name $parentDomain -ErrorAction SilentlyContinue)) {
        Add-DnsServerConditionalForwarderZone -Name $parentDomain -MasterServers $parentIp
        Set-Changed "conditional forwarder $parentDomain -> $parentIp"
    }

    # The configuration and schema partitions come from the parent DC. Their first pulls fail
    # while this DC restarts after its promotion (no parent DC found yet, error 1908), and
    # replication in a site then waits for the parent's next change. Without them, ESC1's
    # template (in the configuration) is missing here, and this DNS server can't enlist in the
    # forest's DNS partition (the naming master is out of its reach, error 9906): the forest's
    # _msdcs zone never reaches it. So pull them from the parent DC by name (repadmin /replicate:
    # this DC's own account may; /syncall is refused, 8440), then restart the DNS server, which
    # enlists as it starts. All of it is best effort: a failure is said and the lab finishes.
    $rootDse = [ADSI]'LDAP://RootDSE'
    $config = "$($rootDse.configurationNamingContext)"
    $forestRoot = ("$($rootDse.rootDomainNamingContext)" -replace '^DC=', '') -replace ',DC=', '.'
    $forestDp = "ForestDnsZones.$forestRoot"
    $enlisted = { param($Name) @(Get-DnsServerDirectoryPartition | Where-Object { "$($_.Flags)" -notmatch 'Not-Enlisted' }).DirectoryPartitionName -contains $Name }
    try {
        $parentDc = "$(([ADSI]"LDAP://$parentIp/RootDSE").dnsHostName)"
        if (-not $parentDc) { throw "the parent DC at $parentIp gave no host name" }
        Wait-Until "the configuration and schema partitions from $parentDc" -Minutes 5 {
            foreach ($nc in "CN=Schema,$config", $config) { $null = Invoke-Native repadmin /replicate, $env:COMPUTERNAME, $parentDc, $nc -Quiet }
            $true
        }
        if (-not (& $enlisted $forestDp)) {
            Restart-Service -Name DNS -Force
            Wait-Until "DNS partition $forestDp" -Minutes 3 { & $enlisted $forestDp }
            Set-Changed "DNS server restarted: enlisted in $forestDp"
        }
    } catch {
        Write-Step "WARNING: the forest's partitions are not here yet, replication will bring them: $($_.Exception.Message)"
    }
    # This domain's own DNS partition needs the forest's admin: domain-dns-partition, next.
}

Complete-Phase
