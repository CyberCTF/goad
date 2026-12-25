# A child domain's DNS partition (DomainDnsZones.<domain>), then the domain's zone stored in it.
# This DC's DNS server makes the partition itself as it starts, through the forest's domain naming
# master (the parent DC). The naming master refuses it until it has this DC's side of the
# configuration: event 4512 in this DNS server's log, error 9906. It has no link to pull that from
# yet: its KCC (the replication topology) makes one on its own schedule, every 15 minutes, and in
# a GOAD-Light build the partition came about 45 minutes after the promotion, long after the lab
# was handed over. So: the parent DC's KCC runs now, the parent DC pulls this DC's configuration
# (by this DC's DSA GUID: by name it fails, 8419), and this DNS server makes the partition on its
# next try or on a restart (event 4500). Both are made on the parent DC: Ansible runs this step as
# the forest's admin. Best effort: if the partition never comes, said, and the zone stays in the
# domain partition, which reaches the same servers.
. "$PSScriptRoot\common.ps1"

$parentDomain = ($MyDomain -split '\.', 2)[1]
if ($Lab.domains.PSObject.Properties.Name -notcontains $parentDomain) { Complete-Phase; return }

# This DC's own RootDSE (localhost): this step runs as the parent domain's admin, whose serverless
# RootDSE is the parent DC's, and the parent DC asked to pull from itself refuses (8452).
$rootDse = [ADSI]'LDAP://localhost/RootDSE'
$config = "$($rootDse.configurationNamingContext)"
$partition = "DomainDnsZones.$MyDomain"
$thisDsa = ([Guid]([ADSI]"LDAP://localhost/$($rootDse.dsServiceName)").objectGUID.Value).ToString()
$parentIp = $Run.ips.($Lab.domains.$parentDomain.dc)
$enlisted = { @(Get-DnsServerDirectoryPartition | Where-Object { "$($_.Flags)" -notmatch 'Not-Enlisted' }).DirectoryPartitionName -contains $partition }

try {
    if (-not (& $enlisted)) {
        $parentDc = "$(([ADSI]"LDAP://$parentIp/RootDSE").dnsHostName)"
        if (-not $parentDc) { throw "the parent DC at $parentIp gave no host name" }
        $rounds = 0
        Wait-Until "DNS partition $partition" -Minutes 5 -Every 15 {
            $script:rounds++
            # Each best effort: a failure is said, and tried again next round.
            try { $null = Invoke-Native repadmin /kcc, $parentDc -Quiet } catch { Write-Step "  the parent DC's KCC run failed this round: $($_.Exception.Message)" }
            try { $null = Invoke-Native repadmin /replicate, $parentDc, $thisDsa, $config -Quiet } catch { Write-Step "  the parent DC's pull failed this round: $($_.Exception.Message)" }
            # The DNS server tries again on its own too (event 4500 without a restart).
            if (& $enlisted) { return $true }
            Restart-Service -Name DNS -Force
            Start-Sleep -Seconds 5
            & $enlisted
        }
        Set-Changed "DNS partition $partition made ($rounds round$(if ($rounds -ne 1) { 's' })): $parentDc pulled this DC's configuration first"
    }
    if ((Get-DnsServerZone -Name $MyDomain).ReplicationScope -ne 'Domain') {
        Set-DnsServerPrimaryZone -Name $MyDomain -ReplicationScope Domain
        Set-Changed "zone $MyDomain stored in $partition"
    }
} catch {
    Write-Step "WARNING: zone $MyDomain kept in the domain partition: $partition can't be made yet ($($_.Exception.Message))"
}

Complete-Phase
