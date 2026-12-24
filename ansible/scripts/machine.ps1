# Every machine, first: what must be in place before its first restart. Keyboard layouts, the
# local Administrator, the time a service has to start, Windows Update (off where the lab has it off), the DCs'
# AD DS binaries and their NAT adapter kept out of DNS, then the hostname. Ends with whether a
# restart is due.
. "$PSScriptRoot\common.ps1"

$reboot = $false
$isDc = $Me.type -eq 'dc'
# A DC's first phase: the gallery's modules come meanwhile (a member server's come with its software).
$modules = if ($isDc) { Start-PsModuleJob }
$isPromoted = (Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4

# Keyboard layouts: the machine's list and, as the keyboard role wrote it, the same list under
# the connecting user's .DEFAULT key.
$i = 1
foreach ($layout in $Run.keyboard_layouts) {
    Set-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Keyboard Layouts\Preload' "$i" $layout
    Set-RegistryValue 'HKCU:\.DEFAULT\Keyboard Layout\Keyboard Layouts\Preload' "$i" $layout
    $i++
}

# The local Administrator, enabled, its password never expiring. A DC has none of its own: the
# domain's Administrator kept this password when the DC was promoted.
if (-not $isPromoted) {
    Add-Type -AssemblyName System.DirectoryServices.AccountManagement
    $ctx = New-Object System.DirectoryServices.AccountManagement.PrincipalContext('Machine')
    $admin = Get-LocalUser -Name Administrator
    if (-not $admin.Enabled) { Enable-LocalUser -Name Administrator; Set-Changed 'Administrator enabled' }
    # LAPS, once installed, gives this account its password.
    $laps = $Me.use_laps -and (Test-Path -LiteralPath "$env:ProgramFiles\LAPS")
    if (-not $laps -and -not $ctx.ValidateCredentials('Administrator', $Me.local_admin_password)) {
        Set-LocalUser -Name Administrator -Password (ConvertTo-SecureString $Me.local_admin_password -AsPlainText -Force)
        Set-Changed 'Administrator password'
    }
    if ($admin.PasswordExpires) { Set-LocalUser -Name Administrator -PasswordNeverExpires $true; Set-Changed 'Administrator password never expires' }
}

# Three minutes for a service to start, not Windows' 30 seconds. With every machine at work on one
# hard disk, a service took longer to answer after a restart and Windows gave it up (7009): MSSQL on
# srv02, DFS Replication on a DC just promoted (no SYSVOL, so no domain). Read at boot: from this
# phase's restart on.
Set-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control' 'ServicesPipeTimeout' 180000 'DWord'

# Windows Update off (the no_update group: the DCs and braavos), as GOAD's noupdate.ps1 does.
if ($Run.groups -contains 'no_update') {
    $wu = Get-CimInstance Win32_Service -Filter "Name='wuauserv'"
    if ($wu.StartMode -ne 'Disabled') { $null = Invoke-Native sc.exe config, wuauserv, start=disabled -Quiet; Set-Changed 'wuauserv disabled' }
    if ((Get-Service wuauserv).Status -ne 'Stopped') { Stop-Service wuauserv -Force; Set-Changed 'wuauserv stopped' }
    Set-RegistryValue 'HKLM:\Software\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoUpdate' 1 'DWord'
}

if ($isDc) {
    # Only the lab address goes into DNS: the NAT one would be handed to the other machines.
    $nat = Get-NatAdapter
    if ($nat -and (Get-DnsClient -InterfaceIndex $nat.InterfaceIndex).RegisterThisConnectionsAddress) {
        Set-DnsClient -InterfaceIndex $nat.InterfaceIndex -RegisterThisConnectionsAddress $false
        Set-Changed "DNS registration off on $($nat.Name)"
    }
    # The AD DS binaries now, so the promotion after the restart only promotes. The parent's
    # win_domain added them bare, the child's role with their management tools.
    $parent = $Lab.domains.PSObject.Properties.Name -notcontains (($MyDomain -split '\.', 2)[1])
    if ($parent) {
        $reboot = (Install-Features AD-Domain-Services, RSAT-ADDS) -or $reboot
    } else {
        $reboot = (Install-Features AD-Domain-Services -ManagementTools) -or $reboot
        $reboot = (Install-Features RSAT-ADDS -ManagementTools) -or $reboot
    }
}

if ($env:COMPUTERNAME -ne $Me.hostname -and -not (Test-PendingRename)) {
    Rename-Computer -NewName $Me.hostname -Force -WarningAction SilentlyContinue
    Set-Changed "hostname $($Me.hostname)"
}
if (Test-PendingRename) { $reboot = $true }
if ($modules) { Wait-PsModuleJob $modules }

Complete-Phase
[pscustomobject]@{ reboot_required = $reboot }
