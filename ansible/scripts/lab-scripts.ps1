# The lab's own scripts (ad/<lab>/scripts) config.json lists for this host, each once, in its own
# PowerShell as GOAD's ps role ran them. A script that sets up a computer account
# (Set-ADComputer -Identity "x$") waits for that computer to have joined.
. "$PSScriptRoot\common.ps1"
Import-AdModule

$done = Join-Path $GoadRoot 'done'
New-Item -ItemType Directory -Path $done -Force | Out-Null

# Those that wait for a computer run last, so the others don't wait with them.
$waits = { param($n) [regex]::IsMatch((Get-Content -LiteralPath (Join-Path "$GoadRoot\lab-scripts" $n) -Raw), 'Set-ADComputer\s+-Identity\s+"[^"]+\$"') }
$names = @(@($Me.scripts) | Where-Object { $_ })
$ordered = @($names | Where-Object { -not (& $waits $_) }) + @($names | Where-Object { & $waits $_ })
foreach ($name in $ordered) {
    $marker = Join-Path $done $name
    if (Test-Path -LiteralPath $marker) { Write-Step "ran already: $name"; continue }
    $path = Join-Path "$GoadRoot\lab-scripts" $name
    $text = Get-Content -LiteralPath $path -Raw
    foreach ($m in [regex]::Matches($text, 'Set-ADComputer\s+-Identity\s+"([^"]+\$)"')) {
        $computer = $m.Groups[1].Value
        Wait-Until "computer $computer in $MyDomain" -Minutes $OtherMachineMinutes {
            [bool](Get-ADComputer -Filter "SamAccountName -eq '$computer'")
        }
    }
    Write-Step "running $name"
    $null = Invoke-Native powershell.exe '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $path
    Set-Content -LiteralPath $marker -Value (Get-Date -Format o)
    Set-Changed "ran $name"
}

Complete-Phase
