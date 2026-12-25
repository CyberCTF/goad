# Members from other domains (config.json's multi_domain_groups_member) in this domain's groups,
# once the trust is there and the other domain has its users. Each is looked up in its own domain,
# then added by SID, which makes its foreign security principal here.
. "$PSScriptRoot\common.ps1"
Import-AdModule

$trusted = $MyDomainData.trust
$dn = (Get-ADDomain).DistinguishedName
if ($trusted) {
    Wait-Until "the trust with $trusted" -Minutes $OtherMachineMinutes {
        [bool](Get-ADObject -SearchBase "CN=System,$dn" -LDAPFilter "(&(objectClass=trustedDomain)(name=$trusted))")
    }
}

# An account's SID, asked to its own domain's DC, as that domain's admin.
function Get-DomainSid {
    param([string]$Domain, [string]$Name)
    $base = 'DC=' + ($Domain -replace '\.', ',DC=')
    $root = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$($Run.ips.($Lab.domains.$Domain.dc))/$base", "$Domain\$AdminUser", $Lab.domains.$Domain.domain_password)
    try {
        $found = (New-Object System.DirectoryServices.DirectorySearcher($root, "(sAMAccountName=$Name)", [string[]]@('objectSid'))).FindOne()
        if (-not $found) { throw "$Domain\$Name does not exist yet" }
        return (New-Object System.Security.Principal.SecurityIdentifier([byte[]]$found.Properties['objectsid'][0], 0)).Value
    } finally { $root.psbase.Dispose() }
}

foreach ($g in Get-Entries $MyDomainData.multi_domain_groups_member) {
    $groupDn = (Get-ADGroup -Identity $g.Key).DistinguishedName
    foreach ($m in @($g.Value)) {
        $domain, $name = $m -split '\\', 2
        Wait-Until "$m in $($g.Key)" -Minutes $OtherMachineMinutes {
            $sid = Get-DomainSid $domain $name
            $members = @((Get-ADGroup -Identity $groupDn -Properties Members).Members)
            $have = @($members | ForEach-Object { (Get-ADObject -Identity $_ -Properties objectSid).objectSid.Value })
            if ($have -contains $sid) { return $true }
            $group = New-Object System.DirectoryServices.DirectoryEntry("LDAP://localhost/$groupDn", "$MyDomain\$AdminUser", $MyDomainData.domain_password)
            try {
                $null = $group.psbase.Properties['member'].Add("<SID=$sid>")
                $group.psbase.CommitChanges()
            } finally { $group.psbase.Dispose() }
            Set-Changed "$m in $($g.Key)"
            $true
        }
    }
}

Complete-Phase
