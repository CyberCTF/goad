# The domain's group managed service accounts (config.json's gmsa), once the computers that may
# read their passwords have joined. Ansible runs it as the domain admin (become), as GOAD did.
. "$PSScriptRoot\common.ps1"
Import-AdModule

# The root key the accounts' passwords come from, usable at once: dated ten hours back, the time a
# key takes to be trusted (every DC must have it by then; here there is one).
if (-not (Get-KdsRootKey)) {
    $null = Add-KdsRootKey -EffectiveTime (Get-Date).AddHours(-10)
    Set-Changed 'KDS root key'
}

foreach ($a in Get-Entries $MyDomainData.gmsa) {
    $gmsa = $a.Value
    $hosts = @($gmsa.gMSA_HostNames)
    Wait-Until "computers $($hosts -join ', ') in $MyDomain" -Minutes $OtherMachineMinutes {
        foreach ($h in $hosts) { $null = Get-ADComputer -Identity $h }
        $true
    }
    if (Get-ADServiceAccount -Filter "Name -eq '$($gmsa.gMSA_Name)'") { Write-Step "in place: $($gmsa.gMSA_Name)"; continue }
    # The key distribution service may take a moment to see a new root key.
    Wait-Until "service account $($gmsa.gMSA_Name)" -Minutes 5 {
        New-ADServiceAccount -Name $gmsa.gMSA_Name -DNSHostName $gmsa.gMSA_FQDN -ServicePrincipalNames @($gmsa.gMSA_SPNs) `
            -PrincipalsAllowedToRetrieveManagedPassword @($hosts | ForEach-Object { Get-ADComputer -Identity $_ })
        $true
    }
    Set-Changed "service account $($gmsa.gMSA_Name), for $($hosts -join ', ')"
}

Complete-Phase
