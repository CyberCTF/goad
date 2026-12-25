# A member server once joined: it waits for the domain accounts it names (its local groups'
# members, MSSQL's accounts) to exist on its DC, then fills its local groups and sets the RDP
# logon right. Ends with whether a restart is due before MSSQL's install (its setup refuses a
# pending one).
. "$PSScriptRoot\common.ps1"

$names = @()
foreach ($lg in Get-Entries $Me.local_groups) { $names += @($lg.Value) }
if ($Me.mssql) {
    $nb = $MyDomainData.netbios_name
    $names += "$nb\$($Me.mssql.svcaccount)"
    $names += @($Me.mssql.sysadmins)
    foreach ($e in Get-Entries $Me.mssql.executeaslogin) { $names += $e.Key; if ($e.Value -match '\\') { $names += $e.Value } }
    foreach ($e in Get-Entries $Me.mssql.executeasuser) { $names += $e.Value.user }
}
$names = @($names | Where-Object { $_ } | Sort-Object -Unique)
Wait-Until "$($names.Count) domain accounts ($($names -join ', '))" -Minutes $OtherMachineMinutes -Every 5 {
    foreach ($n in $names) { $null = Get-Sid $n }
    $true
}

foreach ($lg in Get-Entries $Me.local_groups) { Add-LocalGroupMembers $lg.Key @($lg.Value) }
Set-UserRight SeRemoteInteractiveLogonRight @('Administrators', 'Remote Desktop Users') -Action set

# LSASS as a protected process (security: enable_run_as_ppl), last here: the restart that ends the
# lab's build turns it on, once everything is installed, as GOAD had it.
if (@($Me.security) -contains 'enable_run_as_ppl') { Set-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL' 1 'DWord' }

Complete-Phase
[pscustomobject]@{ reboot_required = [bool](Test-RebootPending) }
