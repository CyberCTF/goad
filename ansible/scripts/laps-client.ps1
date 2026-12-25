# A member server that uses LAPS (the laps_server group): the client extension, then, once its DC
# has moved this computer to the LAPS OU (laps-dc.ps1's last step), the group policy: LAPS gives
# the local Administrator a random password and writes it in the directory.
. "$PSScriptRoot\common.ps1"

Install-Laps 'CSE'

$dcIp = $Run.ips.($MyDomainData.dc)
$base = 'DC=' + ($MyDomain -replace '\.', ',DC=')
function Get-MyComputer {
    $root = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dcIp/$base", "$MyDomain\$AdminUser", $MyDomainData.domain_password)
    try {
        $found = (New-Object System.DirectoryServices.DirectorySearcher($root, "(sAMAccountName=$($Me.hostname)`$)", [string[]]@('distinguishedName', 'ms-Mcs-AdmPwd'))).FindOne()
        if (-not $found) { throw "$($Me.hostname) not found in $MyDomain" }
        [pscustomobject]@{ Dn = "$($found.Properties['distinguishedname'][0])"; HasPassword = $found.Properties['ms-mcs-admpwd'].Count -gt 0 }
    } finally { $root.psbase.Dispose() }
}
Wait-Until "this computer in $($MyDomainData.laps_path)" -Minutes $OtherMachineMinutes { (Get-MyComputer).Dn -like "*,$($MyDomainData.laps_path)" }

if ((Get-MyComputer).HasPassword) { Write-Step 'LAPS has set the local Administrator password' }
else {
    try {
        Wait-Until 'LAPS to set the local Administrator password' -Minutes 5 -Every 15 {
            $null = Invoke-Native gpupdate /target:computer, /force -Quiet
            (Get-MyComputer).HasPassword
        }
        Set-Changed 'the local Administrator password is LAPS'' now'
    } catch { Write-Step "WARNING: not yet, the restart at the end applies the policy again: $($_.Exception.Message)" }
}

Complete-Phase
