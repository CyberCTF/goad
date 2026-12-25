# The forest's enterprise CA on this machine (the adcs group: a DC, or a member server once joined):
# AD CS with web enrollment (ESC8), its CA named <NETBIOS>-CA. Then the vulnerabilities that are the
# CA's own settings: ESC6 and ESC11, listed on this machine, and ESC7, listed on its domain's DC.
. "$PSScriptRoot\common.ps1"

$null = Install-Features AD-Certificate -AllSubFeatures -ManagementTools
$null = Install-Features ADCS-Cert-Authority -ManagementTools
$webEnrollment = $true
if ($null -ne $MyDomainData.ca_web_enrollment) { $webEnrollment = [bool]$MyDomainData.ca_web_enrollment }
if ($webEnrollment) { $null = Install-Features ADCS-Web-Enrollment }

$caName = "$($MyDomainData.netbios_name)-CA"
$caConfigured = [bool](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration' -Name Active -ErrorAction SilentlyContinue)
if (-not $caConfigured) {
    Write-Step "configuring the enterprise root CA $caName"
    Install-AdcsCertificationAuthority -Credential (Get-DomainAdminCredential $MyDomain) -CAType EnterpriseRootCA `
        -CryptoProviderName 'RSA#Microsoft Software Key Storage Provider' -KeyLength 2048 -HashAlgorithmName SHA256 `
        -ValidityPeriod Years -ValidityPeriodUnits 5 -CACommonName $caName -Force | Out-Null
    Set-Changed "CA $caName"
} else { Write-Step "CA in place: $((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration').Active)" }

if ($webEnrollment) {
    Import-Module WebAdministration -Verbose:$false
    if (-not (Get-WebApplication -Site 'Default Web Site' -Name CertSrv)) {
        Install-AdcsWebEnrollment -Credential (Get-DomainAdminCredential $MyDomain) -Force | Out-Null
        Set-Changed 'CA web enrollment'
    } else { Write-Step 'CA web enrollment in place' }
}

if ($script:GoadChanged) { $null = Invoke-Native gpupdate /force -Quiet; Write-Step 'group policy refreshed' }

# --- The CA's own weaknesses ---------------------------------------------------------------------------
# In its registry, as certutil -setreg and the CA's console write them; one restart applies them.
$ca = Get-Item "HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\$caName"
$caPath = $ca.PSPath
$restart = $false
if (@($Me.vulns) -contains 'adcs_esc6') {
    $policy = "$caPath\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy"
    $flags = (Get-ItemProperty $policy).EditFlags
    if (-not ($flags -band 0x40000)) {
        Set-ItemProperty $policy -Name EditFlags -Value ($flags -bor 0x40000)   # EDITF_ATTRIBUTESUBJECTALTNAME2
        Set-Changed 'ESC6: the CA takes a subject alternative name from any request'
        $restart = $true
    }
}
if (@($Me.vulns) -contains 'adcs_esc11') {
    $flags = (Get-ItemProperty $caPath).InterfaceFlags
    if ($flags -band 0x200) {
        Set-ItemProperty $caPath -Name InterfaceFlags -Value ($flags -band -bnot 0x200)   # IF_ENFORCEENCRYPTICERTREQUEST
        Set-Changed 'ESC11: the CA takes requests over RPC without encryption'
        $restart = $true
    }
}
# GOAD's own task for ESC7 never ran: it skips when the PSPKI module is there, right after
# installing it. The right is an ACE in the CA's security descriptor, written here directly.
foreach ($h in $Lab.hosts.PSObject.Properties | Where-Object { $_.Value.domain -eq $MyDomain -and @($_.Value.vulns) -contains 'adcs_esc7' }) {
    foreach ($v in Get-Entries $h.Value.vulns_vars.adcs_esc7) {
        $account = $v.Value.ca_manager
        Wait-Until "account $account" -Minutes $OtherMachineMinutes { $script:managerSid = Get-Sid $account; $true }
        $manageCa = 1
        $sd = New-Object System.Security.AccessControl.RawSecurityDescriptor([byte[]](Get-ItemProperty $caPath).Security, 0)
        if (@($sd.DiscretionaryAcl | Where-Object { $_.SecurityIdentifier.Value -eq $managerSid -and $_.AceType -eq 'AccessAllowed' -and ($_.AccessMask -band $manageCa) }).Count) { continue }
        $sid = New-Object System.Security.Principal.SecurityIdentifier $managerSid
        $sd.DiscretionaryAcl.InsertAce($sd.DiscretionaryAcl.Count, (New-Object System.Security.AccessControl.CommonAce('None', 'AccessAllowed', $manageCa, $sid, $false, $null)))
        $bytes = New-Object byte[] $sd.BinaryLength
        $sd.GetBinaryForm($bytes, 0)
        Set-ItemProperty $caPath -Name Security -Value $bytes
        Set-Changed "ESC7: $account manages the CA"
        $restart = $true
    }
}
if ($restart) { Restart-Service certsvc -Force; Write-Step 'certsvc restarted' }

Complete-Phase
