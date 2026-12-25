# A DC's domain, from config.json, in one pass: the password policy, OUs, groups, users (their
# attributes, SPNs, groups), managers, group members, then this DC's security settings, its
# local groups and the RDP logon right (the ACLs come after, in acls.ps1). The users come early: the member servers wait for them.
#
# Who creates what matters (an AD object's owner is its creator): as GOAD's modules did, groups
# are created as the connecting user, users with the domain admin's credential, OUs by DSC
# (as SYSTEM).
. "$PSScriptRoot\common.ps1"
Import-AdModule

$adminCred = Get-DomainAdminCredential $MyDomain
$isParent = $Lab.domains.PSObject.Properties.Name -notcontains (($MyDomain -split '\.', 2)[1])

function Get-ByName {
    param([string]$Name)
    Get-ADObject -Filter "SamAccountName -eq '$Name'" -Properties objectSid, member, managedBy, servicePrincipalName
}

# --- Password policy (GOAD: 5 tries, 5 characters, 5 minutes, no complexity) ----------------------
# History and minimum age, which GOAD left alone, as its lab ended: Windows' defaults (24, 1 day) in
# the forest root, the box's own local policy (0, 0) in a child domain. Left alone, the forest
# root's came out as either, depending on how soon after the promotion this phase ran.
$history = if ($isParent) { 24 } else { 0 }
$minAge = if ($isParent) { '1.00:00:00' } else { '00:00:00' }
$policy = Get-ADDefaultDomainPasswordPolicy -Identity $MyDomain
$want = @{ LockoutThreshold = 5; MinPasswordLength = 5; LockoutDuration = '00:05:00'; LockoutObservationWindow = '00:05:00'; ComplexityEnabled = $false; ReversibleEncryptionEnabled = $false; MaxPasswordAge = '10675199.00:00:00'; PasswordHistoryCount = $history; MinPasswordAge = $minAge }
$same = $policy.LockoutThreshold -eq 5 -and $policy.MinPasswordLength -eq 5 -and "$($policy.LockoutDuration)" -eq '00:05:00' -and
    "$($policy.LockoutObservationWindow)" -eq '00:05:00' -and -not $policy.ComplexityEnabled -and -not $policy.ReversibleEncryptionEnabled -and
    $policy.MaxPasswordAge -eq [TimeSpan]::Parse('37201.00:00:00') -and $policy.PasswordHistoryCount -eq $history -and $policy.MinPasswordAge -eq [TimeSpan]::Parse($minAge)
if (-not $same) {
    Set-ADDefaultDomainPasswordPolicy -Identity $MyDomain -AuthType Negotiate @want
    Set-Changed 'password policy'
} else { Write-Step 'password policy in place' }

# --- Administrator in the admin groups (no-ops after a promotion, kept as GOAD checks them) ------
$adminGroups = @('Domain Admins'); if ($isParent) { $adminGroups = @('Enterprise Admins', 'Domain Admins') }
foreach ($g in $adminGroups) {
    if (-not (Get-ADGroupMember -Identity $g | Where-Object SamAccountName -eq 'Administrator')) {
        Add-ADGroupMember -Identity $g -Members Administrator; Set-Changed "Administrator in $g"
    }
}

# --- OUs, by DSC as SYSTEM, as win_dsc did ---------------------------------------------------------
$ous = Get-Entries $MyDomainData.organisation_units
if ($ous) {
    Install-ModuleTooling
    Install-PsModule ActiveDirectoryDsc
    foreach ($ou in $ous) {
        Set-DscState ADOrganizationalUnit ActiveDirectoryDsc @{ Name = $ou.Key; Path = $ou.Value.path } "OU $($ou.Key)"
    }
}

# --- Groups ----------------------------------------------------------------------------------------
$groupScopes = @{ universal = 'Universal'; global = 'Global'; domainlocal = 'DomainLocal' }
foreach ($scope in 'universal', 'global', 'domainlocal') {
    foreach ($g in Get-Entries $MyDomainData.groups.$scope) {
        if (Get-ADGroup -Filter "Name -eq '$($g.Key)'") { continue }
        New-ADGroup -Name $g.Key -GroupScope $groupScopes[$scope] -Path $g.Value.path
        Set-Changed "group $($g.Key)"
    }
}

# --- Users -----------------------------------------------------------------------------------------
foreach ($u in Get-Entries $MyDomainData.users) {
    $d = $u.Value
    $surname = if ($d.surname) { $d.surname } else { $d.firstname }
    $description = if ($d.description) { $d.description } else { '-' }
    $city = if ($d.city) { $d.city } else { '-' }
    $user = Get-ADUser -Filter "SamAccountName -eq '$($u.Key)'" -Properties GivenName, Surname, City, Description, PasswordNeverExpires, Enabled, ServicePrincipalName, MemberOf
    if (-not $user) {
        New-ADUser -Name $u.Key -Path $d.path -AccountPassword (ConvertTo-SecureString $d.password -AsPlainText -Force) `
            -Enabled $true -PasswordNeverExpires $true -GivenName $d.firstname -Surname $surname -City $city `
            -Description $description -Credential $adminCred
        Set-Changed "user $($u.Key)"
        $user = Get-ADUser -Identity $u.Key -Properties GivenName, Surname, City, Description, PasswordNeverExpires, Enabled, ServicePrincipalName, MemberOf
    } else {
        $set = @{}
        if ($user.GivenName -cne $d.firstname) { $set.GivenName = $d.firstname }
        if ($user.Surname -cne $surname) { $set.Surname = $surname }
        if ($user.City -cne $city) { $set.City = $city }
        if ($user.Description -cne $description) { $set.Description = $description }
        if (-not $user.PasswordNeverExpires) { $set.PasswordNeverExpires = $true }
        if (-not $user.Enabled) { $set.Enabled = $true }
        if ($set.Count) { Set-ADUser -Identity $user.ObjectGUID -Credential $adminCred @set; Set-Changed "user $($u.Key): $($set.Keys -join ', ')" }
    }
    $missingSpns = @($d.spns | Where-Object { $_ -and $user.ServicePrincipalName -notcontains $_ })
    if ($missingSpns) {
        Set-ADUser -Identity $user.ObjectGUID -ServicePrincipalNames @{ Add = $missingSpns } -Credential $adminCred
        Set-Changed "SPNs of $($u.Key): $($missingSpns -join ', ')"
    }
    foreach ($gName in @($d.groups)) {
        if (-not $gName) { continue }
        $group = Get-ADGroup -Identity $gName
        if ($user.MemberOf -contains $group.DistinguishedName) { continue }
        Add-ADGroupMember -Identity $group -Members $user.ObjectGUID -Credential $adminCred
        Set-Changed "$($u.Key) in $gName"
    }
}
Write-Step 'users in place'

# --- Managers and members --------------------------------------------------------------------------
foreach ($scope in 'domainlocal', 'universal', 'global') {
    foreach ($g in Get-Entries $MyDomainData.groups.$scope) {
        $group = Get-ADGroup -Identity $g.Key -Properties ManagedBy, Members
        if ($g.Value.managed_by) {
            $manager = Get-ADUser -Identity $g.Value.managed_by
            if ($group.ManagedBy -ne $manager.DistinguishedName) {
                Set-ADGroup -Identity $group -ManagedBy $g.Value.managed_by; Set-Changed "$($g.Key) managed by $($g.Value.managed_by)"
            }
        }
        foreach ($m in @($g.Value.members)) {
            if (-not $m) { continue }
            # Some are written with their domain (ESSOS\Dragons): it is this one.
            $member = Get-ADObject -Filter "SamAccountName -eq '$(($m -split '\\')[-1])'"
            if (-not $member) { throw "no $m to put in $($g.Key)" }
            if ($group.Members -contains $member.DistinguishedName) { continue }
            Add-ADGroupMember -Identity $group -Members $member.ObjectGUID; Set-Changed "$m in $($g.Key)"
        }
    }
}

# --- This DC's security settings (security_vars) ----------------------------------------------------
foreach ($s in @($Me.security)) {
    if (-not $s) { continue }
    foreach ($v in Get-Entries $Me.security_vars.$s) {
        switch ($s) {
            'account_is_sensitive' {
                $acct = Get-ADUser -Identity $v.Value.account -Properties AccountNotDelegated
                if (-not $acct.AccountNotDelegated) { Set-ADUser -Identity $acct -AccountNotDelegated $true; Set-Changed "$($v.Value.account) is sensitive and cannot be delegated" }
            }
            default { throw "unknown security setting $s" }
        }
    }
}

# --- Local groups (the domain's builtin groups on a DC) and the RDP logon right ---------------------
foreach ($lg in Get-Entries $Me.local_groups) { Add-LocalGroupMembers $lg.Key @($lg.Value) }
Set-UserRight SeRemoteInteractiveLogonRight @('Administrators', 'Remote Desktop Users') -Action set

Complete-Phase
