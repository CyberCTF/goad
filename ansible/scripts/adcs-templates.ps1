# The vulnerable certificate templates, published on the forest's CA: the whole set (ESC1, 2, 3, 4,
# 9, 13) on the DC of the adcs_customtemplates group, or the ones config.json lists for this machine
# (adcs_templates). Then what ESC13 and ESC15 add. Ansible runs this one as the domain admin
# (become), as GOAD did: a template is created in the configuration partition by its owner.
#
# GOAD means Domain Users to enroll in each (that is the vulnerability: any user asks for a
# certificate): New-ADCSTemplate -Identity "<domain>\Domain Users" sets that right. But a lab built
# by GOAD's own playbook can end without it: its task skips a template that exists, and a failure
# in the module's rights step doesn't stop it, so once the rights are missing no later run puts
# them back. Here the rights are set on every run, granted by SID (the domain's SID + 513, Domain
# Users), through ADSI, Read and Enroll as the module's -Identity gives, and read back.
. "$PSScriptRoot\common.ps1"
Import-AdModule

$rootDse = [ADSI]'LDAP://RootDSE'
$services = "CN=Public Key Services,CN=Services,$($rootDse.configurationNamingContext)"
$templates = "CN=Certificate Templates,$services"

# The CA may be another machine's (braavos), set up meanwhile: a template is published on it.
Wait-Until "the forest's CA" -Minutes $OtherMachineMinutes {
    $ca = @(Get-ADObject -SearchBase "CN=Enrollment Services,$services" -LDAPFilter '(objectClass=pKIEnrollmentService)' -Properties dNSHostName)[0]
    if (-not $ca) { return $false }
    $null = Invoke-Native certutil '-config', "$($ca.dNSHostName)\$($ca.Name)", '-ping' -Quiet
    $true
}

$null = Invoke-Native gpupdate /force -Quiet
Write-Step 'group policy refreshed'

Copy-LabFile "$GoadRoot\files\ADCSTemplate" 'C:\Program Files\WindowsPowerShell\Modules\ADCSTemplate'
New-Directory 'c:\setup'
Import-Module ADCSTemplate -Force -Verbose:$false

$wanted = @(Get-Entries $Me.vulns_vars.adcs_templates | ForEach-Object { [pscustomobject]@{ Name = $_.Value.template_name; File = $_.Value.template_file } })
if ($Run.groups -contains 'adcs_customtemplates') {
    Copy-LabFile "$GoadRoot\files\$HostKey\templates" 'C:\setup'
    $wanted += @(Get-ChildItem "$GoadRoot\files\$HostKey\templates\*.json" | ForEach-Object { [pscustomobject]@{ Name = $_.BaseName; File = "C:\setup\$($_.Name)" } })
}
foreach ($t in $wanted) {
    if (Get-ADCSTemplate -DisplayName $t.Name) { Write-Step "template in place: $($t.Name)"; continue }
    New-ADCSTemplate -DisplayName $t.Name -JSON (Get-Content $t.File -Raw) -Publish
    Set-Changed "certificate template $($t.Name), published"
}

# Domain Users: Read and Enroll on each template (once: a later run finds them).
$domainSid = New-Object System.Security.Principal.SecurityIdentifier(([ADSI]"LDAP://$($rootDse.defaultNamingContext)").objectSid.Value, 0)
$domainUsers = New-Object System.Security.Principal.SecurityIdentifier("$($domainSid.Value)-513")
$enroll = [GUID]'0e10c968-78fb-11d2-90d4-00c04f79dc55'
$none = [GUID]::Empty
$enrollable = @($wanted | ForEach-Object { $_.Name })
# ESC15: they enroll in Web Server too, one of the CA's own (version 1) templates.
if (@($Me.vulns) -contains 'adcs_esc15') { $enrollable += 'Web Server' }
foreach ($name in $enrollable) {
    $path = "LDAP://CN=$($name.Replace(' ', '')),$templates"
    $entry = [ADSI]$path
    if (-not $entry.psbase.Guid) { throw "certificate template $name not found under $templates" }
    $acl = $entry.psbase.ObjectSecurity
    $rules = $acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier])
    $has = { param($Right, $Type) @($rules | Where-Object { $_.IdentityReference -eq $domainUsers -and $_.AccessControlType -eq 'Allow' -and ($_.ActiveDirectoryRights -band $Right) -eq $Right -and $_.ObjectType -eq $Type }).Count -gt 0 }
    $added = @()
    if (-not (& $has ([System.DirectoryServices.ActiveDirectoryRights]::GenericRead) $none)) {
        $acl.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule($domainUsers, 'GenericRead', 'Allow', $none, 'None', $none)))
        $added += 'Read'
    }
    if (-not (& $has ([System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight) $enroll)) {
        $acl.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule($domainUsers, 'ExtendedRight', 'Allow', $enroll, 'None', $none)))
        $added += 'Enroll'
    }
    if ($added) {
        $entry.psbase.ObjectSecurity = $acl
        $entry.psbase.CommitChanges()
        Set-Changed "certificate template ${name}: Domain Users may $($added -join ' and ')"
    } else {
        Write-Step "certificate template ${name}: Domain Users already enroll"
    }
    # Read back: the vulnerability is the right being there.
    $rules = ([ADSI]$path).psbase.ObjectSecurity.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier])
    if (-not (& $has ([System.DirectoryServices.ActiveDirectoryRights]::ExtendedRight) $enroll)) { throw "certificate template ${name}: Domain Users still can't enroll" }
}

# ESC13: the template carries an issuance policy linked to a group, so a certificate from it makes
# its holder a member (GOAD's esc13.ps1, from Ludus' ESC13 role, GPL-3.0; that script makes a new
# policy each time it runs, and its link step reads one letter of a lone policy's name).
foreach ($v in Get-Entries $Me.vulns_vars.adcs_esc13) {
    $groupDn = (Get-ADGroup -Identity $v.Value.adcs_esc13_group).DistinguishedName
    $templateDn = "CN=$($v.Value.adcs_esc13_template),$templates"
    $policyName = 'IssuancePolicyESC13'
    $find = { @(Get-ADObject -SearchBase "CN=OID,$services" -LDAPFilter "(&(objectClass=msPKI-Enterprise-Oid)(displayName=$policyName))" -Properties msPKI-Cert-Template-OID, msDS-OIDToGroupLink)[0] }
    $policy = & $find
    if (-not $policy) {
        $forestOid = (Get-ADObject -Identity "CN=OID,$services" -Properties msPKI-Cert-Template-OID).'msPKI-Cert-Template-OID'
        $part1 = Get-Random -Minimum 10000000 -Maximum 99999999
        $part2 = Get-Random -Minimum 10000000 -Maximum 99999999
        New-ADObject -Path "CN=OID,$services" -Type msPKI-Enterprise-Oid -Name "$part2.$([guid]::NewGuid().ToString('N').ToUpper())" `
            -OtherAttributes @{ displayName = $policyName; flags = 2; 'msPKI-Cert-Template-OID' = "$forestOid.$part1.$part2" }
        Set-Changed "issuance policy $policyName"
        $policy = & $find
    }
    if ("$($policy.'msDS-OIDToGroupLink')" -ne $groupDn) {
        Set-ADObject -Identity $policy.DistinguishedName -Replace @{ 'msDS-OIDToGroupLink' = $groupDn }
        Set-Changed "$policyName linked to $($v.Value.adcs_esc13_group)"
    }
    $oid = "$($policy.'msPKI-Cert-Template-OID')"
    if (@((Get-ADObject -Identity $templateDn -Properties msPKI-Certificate-Policy).'msPKI-Certificate-Policy') -notcontains $oid) {
        Set-ADObject -Identity $templateDn -Replace @{ 'msPKI-Certificate-Policy' = $oid }
        Set-Changed "certificate template $($v.Value.adcs_esc13_template) carries $policyName"
    }
}

Complete-Phase
