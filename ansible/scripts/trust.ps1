# The two-way forest trust. Ansible runs it as the domain admin (become), as GOAD did, on both
# forests' DCs, but one call makes both sides: the DC that comes first in the lab does it, the
# other finds the trust (groups-domains.ps1 waits for it there). forest-dns.ps1 has run before, so
# the other forest answers.
. "$PSScriptRoot\common.ps1"

$trusted = $MyDomainData.trust
if (-not $trusted -or [string]::CompareOrdinal($HostKey, $Lab.domains.$trusted.dc) -gt 0) {
    Write-Step "the trust with $trusted is made by $($Lab.domains.$trusted.dc)"
    Complete-Phase
    return
}

$forestType = [System.DirectoryServices.ActiveDirectory.Forest]
$both = [System.DirectoryServices.ActiveDirectory.TrustDirection]::Bidirectional
$context = New-Object System.DirectoryServices.ActiveDirectory.DirectoryContext('Forest', $trusted, "$AdminUser@$trusted", $Lab.domains.$trusted.domain_password)

# Each try with a bad password would count toward a lockout: few tries, a minute apart.
$tries = 0
while ($true) {
    try {
        $local = $forestType::GetCurrentForest()
        $remote = $forestType::GetForest($context)
        $there = $true
        try { $null = $local.GetTrustRelationship($trusted) }
        catch {
            if ($_.Exception.GetBaseException() -isnot [System.DirectoryServices.ActiveDirectory.ActiveDirectoryObjectNotFoundException]) { throw }
            $there = $false
        }
        if (-not $there) {
            $local.CreateTrustRelationship($remote, $both)
            Set-Changed "forest trust with $trusted, both ways"
        }
        # Both sides, checked: a creation that was cut can leave one side alone, or two passwords.
        $local.VerifyTrustRelationship($remote, $both)
        Write-Step "the trust with $trusted works both ways"
        break
    } catch {
        $tries++
        $message = $_.Exception.GetBaseException().Message -replace '\s+', ' '
        if ($tries -ge 4) { throw "the trust with $trusted failed $tries times, last: $message" }
        Write-Step "the trust doesn't work yet, trying again in 60 s: $message"
        Start-Sleep -Seconds 60
        # Netlogon may only need that minute. After it failed twice, the trust is made again.
        if ($tries -ge 2) {
            try { $local.DeleteTrustRelationship($remote); Write-Step 'removed the trust that did not work' } catch { Write-Step "nothing removed: $($_.Exception.GetBaseException().Message)" }
        }
    }
}

Complete-Phase
