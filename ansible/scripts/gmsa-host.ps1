# A member server that may use one of its domain's group managed service accounts installs it, once
# its DC has made it (gmsa.ps1). Ansible runs it as the domain admin (become), as GOAD did.
. "$PSScriptRoot\common.ps1"
Import-AdModule

foreach ($a in Get-Entries $MyDomainData.gmsa) {
    if (@($a.Value.gMSA_HostNames) -notcontains $Me.hostname) { continue }
    $name = $a.Value.gMSA_Name
    Wait-Until "service account $name in $MyDomain" -Minutes $OtherMachineMinutes { [bool](Get-ADServiceAccount -Filter "Name -eq '$name'") }
    if (Test-ADServiceAccount -Identity $name -WarningAction SilentlyContinue) { Write-Step "in place: $name"; continue }
    Install-ADServiceAccount -Identity $name
    Set-Changed "service account $name installed"
}

Complete-Phase
