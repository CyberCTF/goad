# The domain's ACLs (config.json's acls), as GOAD's acl role sets them. Ansible runs this one as
# the domain admin (become) last on a DC, as GOAD's role ran: the objects the ACLs name (users, braavos'
# account, the service account, ESC4's template) exist by then, and the domain admin's logon leaves the profile GOAD's lab has.
. "$PSScriptRoot\common.ps1"
Import-AdModule

$aclValues = 'AccessSystemSecurity', 'CreateChild', 'Delete', 'DeleteChild', 'DeleteTree', 'ExtendedRight', 'GenericAll', 'GenericExecute', 'GenericRead', 'GenericWrite', 'ListChildren', 'ListObject', 'ReadControl', 'ReadProperty', 'Self', 'Synchronize', 'WriteDacl', 'WriteOwner', 'WriteProperty'
$aclExtended = @{
    'Ext-User-Force-Change-Password' = @('ExtendedRight', '00299570-246d-11d0-a768-00aa006e0529')
    'Ext-Write-Self-Membership'      = @('WriteProperty', 'bf9679c0-0de6-11d0-a285-00aa003049e2')
    'Ext-Self-Self-Membership'       = @('Self', 'bf9679c0-0de6-11d0-a285-00aa003049e2')
    'Ext-ManageCA'                   = @('ExtendedRight', '18e470eb-9b98-47c5-896e-146c5c77100d')
    'Ext-Write-SPN'                  = @('WriteProperty', 'f3a64788-5306-11d1-a9c5-0000f80367c1')
}
Push-Location AD:
try {
    foreach ($a in Get-Entries $MyDomainData.acls) {
        $for = $a.Value.for; $to = $a.Value.to; $right = $a.Value.right
        if ($for.StartsWith('NT AUTHORITY')) {
            $forId = New-Object System.Security.Principal.NTAccount $for
        } else {
            $forId = New-Object System.Security.Principal.SecurityIdentifier (Get-ADObject -Filter "SamAccountName -eq '$for'" -Properties objectSID).objectSID
        }
        $forSid = $forId.Translate([System.Security.Principal.SecurityIdentifier])
        $path = $to
        if (-not (Test-Path -LiteralPath "AD:\$to")) {
            $extra = @{}
            if ($to -match '\\') { $extra.Server = $to.Split('\')[0]; $to = $to.Split('\')[1] }
            $path = (Get-ADObject -Filter "SamAccountName -eq '$to'" @extra).DistinguishedName
        }
        if (-not $path) { throw "ACL $($a.Key): no $to in $MyDomain" }
        $objAcl = Get-Acl -Path "AD:\$path"
        $inherit = [System.DirectoryServices.ActiveDirectorySecurityInheritance] $a.Value.inheritance
        $type = [System.Security.AccessControl.AccessControlType] 'Allow'
        $guid = [guid]::Empty
        if ($aclValues -contains $right) {
            $adRight = [System.DirectoryServices.ActiveDirectoryRights] $right
            $ace = New-Object System.DirectoryServices.ActiveDirectoryAccessRule $forId, $adRight, $type, $inherit
        } elseif ($aclExtended.ContainsKey($right)) {
            $adRight = [System.DirectoryServices.ActiveDirectoryRights] $aclExtended[$right][0]
            $guid = [guid] $aclExtended[$right][1]
            $ace = New-Object System.DirectoryServices.ActiveDirectoryAccessRule $forId, $adRight, $type, $guid, $inherit
        } else {
            Write-Step "skipped ACL $($a.Key): unknown right $right"; continue
        }
        # AD merges ACEs that differ only in their rights (anonymous_rpc and anonymous_rpc2 end as one
        # ReadProperty, GenericExecute ACE), so an ACE that holds these rights among others counts.
        $present = $objAcl.Access | Where-Object {
            -not $_.IsInherited -and $_.AccessControlType -eq 'Allow' -and ($_.ActiveDirectoryRights -band $adRight) -eq $adRight -and
            $_.ObjectType -eq $guid -and $_.InheritanceType -eq $inherit -and
            $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -eq $forSid
        }
        if ($present) { continue }
        $objAcl.AddAccessRule($ace)
        Set-Acl -AclObject $objAcl -Path "AD:\$path"
        Set-Changed "ACL $($a.Key): $for $right on $path"
    }
} finally { Pop-Location }
Write-Step 'ACLs in place'

# The protected accounts and groups (adminCount 1: Administrator, Domain Admins...) take
# AdminSDHolder's ACL from SDProp, which runs every hour: in GOAD's hour-long build it had run by
# the end. Run now (on this domain's PDC, which this DC is), so the lab ends the same from the start.
$rootDse = [ADSI]"LDAP://$env:COMPUTERNAME/RootDSE"
$rootDse.Put('runProtectAdminGroupsTask', 1)   # ADSI's own Put and SetInfo (not under psbase)
$rootDse.SetInfo()
Write-Step 'asked SDProp to apply AdminSDHolder to the protected accounts now'

Complete-Phase
