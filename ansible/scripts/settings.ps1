# Every machine: the common settings (PowerShell modules, RDP and its firewall rule, Defender as
# its group says), then the vulnerabilities config.json lists for it that need no domain
# credentials: firewall, folders, files, shares, folder rights, NTLM, LLMNR, NBT-NS. The ones
# that do (stored credentials, autologon, certificate templates) are Ansible tasks of their own.
. "$PSScriptRoot\common.ps1"

$isDc = $Me.type -eq 'dc'

# --- PowerShell modules and RDP (GOAD's common role) ---------------------------------------------
Install-ModuleTooling
Install-PsModule ComputerManagementDsc
Install-PsModule xNetworking
if ($isDc) { Install-PsModule xDnsServer; Install-PsModule ActiveDirectoryDsc }

Set-DscState RemoteDesktopAdmin ComputerManagementDsc @{ IsSingleInstance = 'Yes'; Ensure = 'Present'; UserAuthentication = 'Secure' } 'Remote Desktop on, NLA'
Set-DscState xFirewall xNetworking @{
    Name = 'Administrator access for RDP (TCP-In)'; Ensure = 'Present'; Enabled = 'True'; Profile = [string[]]@('Domain')
    Direction = 'Inbound'; LocalPort = [string[]]@('3389'); Protocol = 'TCP'; Description = 'Opens the listener port for RDP'
} 'firewall rule for RDP'

# --- Defender: on for the DCs, off (real time) for the servers -----------------------------------
$defenderOff = $Run.groups -contains 'defender_off'
if ((Get-WindowsFeature Windows-Defender).InstallState -ne 'Installed') { $null = Install-Features Windows-Defender }
$mp = Get-MpPreference
if ($mp.MAPSReporting -ne 0) { Set-MpPreference -MAPSReporting 0; Set-Changed 'Defender sends no reports' }
if ($mp.SubmitSamplesConsent -ne 2) { Set-MpPreference -SubmitSamplesConsent 2; Set-Changed 'Defender sends no samples' }
if ($defenderOff) {
    if (-not $mp.DisableScanningMappedNetworkDrivesForFullScan) { Set-MpPreference -DisableScanningMappedNetworkDrivesForFullScan $true; Set-Changed 'Defender skips network drives' }
    if (-not $mp.DisableRealtimeMonitoring) { Set-MpPreference -DisableRealtimeMonitoring $true; Set-Changed 'Defender real-time monitoring off' }
}

# --- Vulnerabilities -------------------------------------------------------------------------------
foreach ($vuln in @($Me.vulns)) {
    $vars = Get-Entries $Me.vulns_vars.$vuln
    switch ($vuln) {
        'disable_firewall' {
            foreach ($p in Get-NetFirewallProfile -Profile Domain, Private, Public) {
                if ($p.Enabled) { Set-NetFirewallProfile -Profile $p.Name -Enabled False; Set-Changed "firewall profile $($p.Name) off" }
            }
        }
        'directory' { foreach ($v in $vars) { New-Directory $v.Value } }
        'files' {
            foreach ($v in $vars) {
                # As win_copy: a folder named without a trailing slash is copied into the
                # destination, with one its contents are.
                $src = Join-Path "$GoadRoot\files" ($v.Value.src -replace '/', '\')
                $dest = $v.Value.dest
                if ((Test-Path -LiteralPath $src -PathType Container) -and -not $v.Value.src.EndsWith('/')) {
                    $dest = Join-Path $dest (Split-Path -Leaf $src.TrimEnd('\'))
                }
                Copy-LabFile $src $dest
            }
        }
        'permissions' { foreach ($v in $vars) { Add-FolderAce $v.Value.path $v.Value.user $v.Value.rights } }
        'ntlmdowngrade' { Set-RegistryValue 'HKLM:\System\CurrentControlSet\Control\Lsa' 'LmCompatibilityLevel' 2 'DWord' }
        # Kerberos and Schannel accept a certificate mapped by its UPN alone.
        'adcs_esc10_case1' { Set-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Kdc' 'StrongCertificateBindingEnforcement' 0 'DWord' }
        'adcs_esc10_case2' { Set-RegistryValue 'HKLM:\System\CurrentControlSet\Control\SecurityProviders\Schannel' 'CertificateMappingMethods' 4 'DWord' }
        'enable_llmnr' { Set-RegistryValue 'HKLM:\Software\policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast' 1 'DWord' }
        'enable_nbt-ns' {
            $key = 'HKLM:\SYSTEM\CurrentControlSet\services\NetBT\Parameters\Interfaces'
            foreach ($i in Get-ChildItem $key) { Set-RegistryValue "$key\$($i.PSChildName)" 'NetbiosOptions' 0 'DWord' }
        }
        'openshares' {
            New-Directory 'C:\shares\public'
            if (-not (Get-SmbShare -Name public -ErrorAction SilentlyContinue)) {
                New-SmbShare -Name public -Path 'C:\shares\public' -Description 'Basic Read share for all domain users' `
                    -FolderEnumerationMode Unrestricted -FullAccess Administrators -ChangeAccess Users | Out-Null
                Set-Changed 'share public'
            }
            Set-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' 'AllowInsecureGuestAuth' 1 'DWord'
            if (-not (Get-LocalUser -Name Guest).Enabled) { $null = Invoke-Native net user, guest, /active:yes -Quiet; Set-Changed 'Guest account active' }
            New-Directory 'C:\shares\all'
            Add-FolderAce 'C:\shares\all' Everyone FullControl
            if (-not (Get-SmbShare -Name all -ErrorAction SilentlyContinue)) {
                New-SmbShare -Name all -Path 'C:\shares\all' -Description 'Basic RW share for all' `
                    -FolderEnumerationMode Unrestricted -FullAccess Everyone | Out-Null
                Set-Changed 'share all'
            }
        }
        'shares' {
            foreach ($v in $vars) {
                New-Directory $v.Value.path
                if (Get-SmbShare -Name $v.Key -ErrorAction SilentlyContinue) { continue }
                $access = @{}
                $full = if ($v.Value.full) { $v.Value.full } else { 'Administrators' }
                $access.FullAccess = @($full -split ',' | ForEach-Object Trim)
                if ($v.Value.change) { $access.ChangeAccess = @($v.Value.change -split ',' | ForEach-Object Trim) }
                if ($v.Value.read) { $access.ReadAccess = @($v.Value.read -split ',' | ForEach-Object Trim) }
                if ($v.Value.deny) { $access.NoAccess = @($v.Value.deny -split ',' | ForEach-Object Trim) }
                $desc = if ($v.Value.description) { $v.Value.description } else { $v.Key }
                New-SmbShare -Name $v.Key -Path $v.Value.path -Description $desc -FolderEnumerationMode Unrestricted @access | Out-Null
                Set-Changed "share $($v.Key)"
                foreach ($u in $access.FullAccess) { Add-FolderAce $v.Value.path $u FullControl }
                foreach ($u in @($access.ChangeAccess)) { if ($u) { Add-FolderAce $v.Value.path $u 'Read,Write,Modify,Delete' } }
                foreach ($u in @($access.ReadAccess)) { if ($u) { Add-FolderAce $v.Value.path $u 'Read' } }
                foreach ($u in @($access.NoAccess)) { if ($u) { Add-FolderAce $v.Value.path $u 'Read,Write,Modify,FullControl,Delete' -Type Deny } }
            }
        }
        { $_ -in 'credentials', 'autologon' } { }  # Ansible tasks of their own
        { $_ -in 'adcs_templates', 'adcs_esc13', 'adcs_esc15' } { }  # adcs-templates.ps1
        { $_ -in 'adcs_esc6', 'adcs_esc7', 'adcs_esc11' } { }  # adcs.ps1, on the domain's CA
        default { throw "unknown vulnerability $vuln" }
    }
}

Complete-Phase
