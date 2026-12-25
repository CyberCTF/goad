# LAPS on the domain's DC (the laps_dc group): its OU, its management tools, its two attributes in
# the schema, the rights on the OU (the computers write their password, laps_readers read it), the
# group policy that turns it on, then the computers that use it moved to the OU, last, once all of
# it is ready for them (laps-client.ps1 waits for that). Ansible runs it as the domain admin
# (become): the schema and the group policies are the admin's to change.
. "$PSScriptRoot\common.ps1"
Import-AdModule

$ouDn = $MyDomainData.laps_path
$gpoName = 'ansible-laps'   # GOAD's name for it
$computerClass = [guid]'bf967a86-0de6-11d0-a285-00aa003049e2'

# --- The OU, by DSC as SYSTEM, as GOAD's win_dsc did ------------------------------------------------
$name, $parent = $ouDn -split ',', 2
Set-DscState ADOrganizationalUnit ActiveDirectoryDsc @{ Name = ($name -split '=', 2)[1]; Path = $parent } "OU $ouDn"

# --- The management tools (their PowerShell module, the policy's templates) --------------------------
Install-Laps 'Management.PS,Management.ADMX'
$null = Install-Features GPMC

# --- The schema: the password, its expiry, both allowed on a computer ----------------------------------
$schema = (Get-ADRootDSE).schemaNamingContext
function Update-SchemaCache {
    $dse = [ADSI]'LDAP://localhost/RootDSE'
    $dse.Put('schemaUpdateNow', 1)   # ADSI's own Put and SetInfo (not under psbase)
    $dse.SetInfo()
}
$attributes = [ordered]@{
    'ms-Mcs-AdmPwd' = @{
        adminDescription = 'LAPS Password Attribute'; attributeSyntax = '2.5.5.5'; oMSyntax = 19
        attributeID = '1.2.840.113556.1.8000.2554.50051.45980.28112.18903.35903.6685103.1224907.2.1'
        searchFlags = 904   # confidential, not on read-only DCs, never audited in clear, kept on deletion
    }
    'ms-Mcs-AdmPwdExpirationTime' = @{
        adminDescription = 'LAPS Password Expiration Time Attribute'; attributeSyntax = '2.5.5.16'; oMSyntax = 65
        attributeID = '1.2.840.113556.1.8000.2554.50051.45980.28112.18903.35903.6685103.1224907.2.2'
        searchFlags = 0
    }
}
foreach ($a in $attributes.Keys) {
    if (Get-ADObject -SearchBase $schema -Filter "lDAPDisplayName -eq '$a'") { Write-Step "in the schema: $a"; continue }
    $other = $attributes[$a] + @{ lDAPDisplayName = $a; adminDisplayName = $a; isSingleValued = $true; systemOnly = $false; isMemberOfPartialAttributeSet = $false; showInAdvancedViewOnly = $false }
    New-ADObject -Name $a -Path $schema -Type attributeSchema -OtherAttributes $other
    Update-SchemaCache
    Set-Changed "schema attribute $a"
}
$computerDn = "CN=Computer,$schema"
foreach ($a in $attributes.Keys) {
    if (@((Get-ADObject -Identity $computerDn -Properties mayContain).mayContain) -contains $a) { continue }
    Wait-Until "$a allowed on a computer" -Minutes 5 {
        Set-ADObject -Identity $computerDn -Add @{ mayContain = $a }
        $true
    }
    Update-SchemaCache
    Set-Changed "$a allowed on a computer"
}

# --- The rights on the OU ---------------------------------------------------------------------------------
$guids = @{}
foreach ($a in $attributes.Keys) {
    $guids[$a] = New-Object guid (, [byte[]](Get-ADObject -SearchBase $schema -Filter "lDAPDisplayName -eq '$a'" -Properties schemaIDGUID).schemaIDGUID)
}
# An allow ACE on the OU for the computers under it, on one attribute.
function Test-OuAce {
    param([string]$Sid, [System.DirectoryServices.ActiveDirectoryRights]$Rights, [string]$Attribute)
    $rules = ([ADSI]"LDAP://$ouDn").psbase.ObjectSecurity.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier])
    [bool]@($rules | Where-Object {
        $_.IdentityReference.Value -eq $Sid -and $_.AccessControlType -eq 'Allow' -and ($_.ActiveDirectoryRights -band $Rights) -eq $Rights -and
        $_.ObjectType -eq $guids[$Attribute] -and $_.InheritedObjectType -eq $computerClass
    }).Count
}
$self = 'S-1-5-10'
foreach ($want in @(@('ms-Mcs-AdmPwdExpirationTime', 'ReadProperty, WriteProperty'), @('ms-Mcs-AdmPwd', 'WriteProperty'))) {
    if (Test-OuAce $self $want[1] $want[0]) { continue }
    $ou = [ADSI]"LDAP://$ouDn"
    $sid = New-Object System.Security.Principal.SecurityIdentifier $self
    $rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($sid, $want[1], 'Allow', $guids[$want[0]], 'Descendents', $computerClass)
    $ou.psbase.ObjectSecurity.AddAccessRule($rule)
    $ou.psbase.CommitChanges()
    Set-Changed "the computers of ${ouDn}: $($want[1]) on their $($want[0])"
}
Import-Module AdmPwd.PS -Verbose:$false
foreach ($reader in @($MyDomainData.laps_readers)) {
    if (-not $reader) { continue }
    $account = "$($MyDomainData.netbios_name)\$reader"
    if (Test-OuAce (Get-Sid $account) 'ExtendedRight' 'ms-Mcs-AdmPwd') { continue }
    $null = Set-AdmPwdReadPasswordPermission -OrgUnit $ouDn -AllowedPrincipals $account
    if (-not (Test-OuAce (Get-Sid $account) 'ExtendedRight' 'ms-Mcs-AdmPwd')) { throw "$account still can't read the passwords of $ouDn" }
    Set-Changed "$account reads the passwords of $ouDn"
}

# --- The group policy ------------------------------------------------------------------------------------------
Import-Module GroupPolicy -Verbose:$false
$gpo = Get-GPO -Name $gpoName -ErrorAction SilentlyContinue
if (-not $gpo) { $gpo = New-GPO -Name $gpoName -Comment 'Setup by Ansible for LAPS'; Set-Changed "group policy $gpoName" }
$key = 'HKLM\Software\Policies\Microsoft Services\AdmPwd'
$values = [ordered]@{
    PasswordComplexity = @('DWord', 4); PasswordLength = @('DWord', 14); PasswordAgeDays = @('DWord', 30)
    AdminAccountName = @('String', ''); AdmPwdEnabled = @('DWord', 1)
}
foreach ($v in $values.Keys) {
    $type, $data = $values[$v]
    $now = Get-GPRegistryValue -Name $gpoName -Key $key -ValueName $v -ErrorAction SilentlyContinue
    if ($now -and "$($now.Value)".TrimEnd([char]0) -eq "$data") { continue }
    $null = Set-GPRegistryValue -Name $gpoName -Key $key -ValueName $v -Type $type -Value $data
    Set-Changed "${gpoName}: $v = $data"
}
# The client extension that reads the policy (AdmPwd's), beside the registry one: set after the
# values, whose cmdlet writes this attribute too.
$gpoDn = "$($gpo.Path)"
$extensions = '[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}][{D76B9641-3288-4F75-942D-087DE603E3EA}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]'
if ("$((Get-ADObject -Identity $gpoDn -Properties gPCMachineExtensionNames).gPCMachineExtensionNames)" -notlike '*D76B9641-3288-4F75-942D-087DE603E3EA*') {
    Set-ADObject -Identity $gpoDn -Replace @{ gPCMachineExtensionNames = $extensions }
    Set-Changed "$gpoName runs LAPS on the computers"
}
Copy-LabFile "$GoadRoot\files\laps\comment.cmtx" "C:\Windows\SYSVOL\domain\Policies\{$($gpo.Id)}\Machine\comment.cmtx"
if (-not ((Get-GPInheritance -Target $ouDn).GpoLinks | Where-Object DisplayName -eq $gpoName)) {
    $null = New-GPLink -Name $gpoName -Target $ouDn -LinkEnabled Yes -Enforced Yes
    Set-Changed "$gpoName linked to $ouDn"
}

# --- The computers that use it, in the OU ------------------------------------------------------------------------
foreach ($h in $Lab.hosts.PSObject.Properties | Where-Object { $_.Value.use_laps -and $_.Value.domain -eq $MyDomain }) {
    $computer = $h.Value.hostname
    Wait-Until "computer $computer in $MyDomain" -Minutes $OtherMachineMinutes { [bool](Get-ADComputer -Filter "Name -eq '$computer'") }
    $object = Get-ADComputer -Identity $computer
    if ($object.DistinguishedName -like "*,$ouDn") { Write-Step "$computer is in $ouDn"; continue }
    Move-ADObject -Identity $object.DistinguishedName -TargetPath $ouDn
    Set-Changed "$computer moved to $ouDn"
}

Complete-Phase
