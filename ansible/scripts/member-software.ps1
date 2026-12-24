# A member server, before it can join (its domain is still being created): everything that needs
# no domain. IIS with its management and IIS 6 tools (the iis group), the WebDAV client, the file
# server role, the CA's features (adcs), GOAD's picture, SSMS (mssql_ssms), and MSSQL's installer, media and configuration
# file (mssql). SSMS and MSSQL's media come in background jobs while the features install. Ends
# with whether a restart is due.
. "$PSScriptRoot\common.ps1"

$reboot = $false
$groups = @($Run.groups)
$mssql = $Me.mssql
$sqlDir = 'c:\setup\mssql'

# --- SSMS and MSSQL's media, in the background ---------------------------------------------------------
# Each in a job of its own while the features install: SSMS downloaded and installed (an MSI
# install, alongside DISM's), MSSQL's installer downloaded, then its media and their unpacking.
# Each job says what it changed; the phase repeats it once the features are in.
if ($groups -contains 'mssql_ssms' -or $groups -contains 'mssql') {
    foreach ($d in 'c:\setup', $sqlDir, "$sqlDir\media") { New-Directory $d }
}
$download = {
    param($url, $dest)
    if (Test-Path -LiteralPath $dest) { return }
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    (New-Object System.Net.WebClient).DownloadFile($url, "$dest.part")
    Move-Item -LiteralPath "$dest.part" -Destination $dest -Force
    "downloaded $dest"
}
# SSMS from its installer. An install can fail once on a busy disk (1335: a cabinet read as corrupt,
# though the installer had just verified it), so it gets three tries. A try that fails is rolled back
# all but the SQL drivers, which stay installed while their packages leave the installer's cache;
# the next try sees them present and doesn't fetch the packages again. MSSQL's setup then fails
# on them (1706), so they are looked for however SSMS came to be installed, and a repair puts them back.
$installSsms = {
    param($dest)
    $installed = {
        param($name)
        Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -like $name }
    }
    $orphans = {
        foreach ($driver in @(& $installed 'Microsoft O*DB* Driver*for SQL Server*')) {
            if ($driver.InstallSource -like '*\Package Cache\*' -and -not (Test-Path -Path (Join-Path $driver.InstallSource '*.msi'))) { $driver.DisplayName }
        }
    }
    if (-not (& $installed 'Microsoft SQL Server Management Studio*')) {
        for ($try = 1; ; $try++) {
            $p = Start-Process -FilePath $dest -ArgumentList '/install', '/quiet', '/norestart' -Wait -PassThru
            if ($p.ExitCode -in 0, 3010) { break }
            if ($try -ge 3) { throw "SSMS installer exited with $($p.ExitCode), $try times" }
            Start-Sleep -Seconds 60
        }
        "SSMS (exit $($p.ExitCode), try $try)"
    }
    $missing = @(& $orphans)
    if ($missing) {
        $p = Start-Process -FilePath $dest -ArgumentList '/repair', '/quiet', '/norestart' -Wait -PassThru
        if ($p.ExitCode -notin 0, 3010) { throw "SSMS repair exited with $($p.ExitCode)" }
        $still = @(& $orphans)
        if ($still) { throw "SSMS repair left no package for $($still -join ', ')" }
        "SSMS repaired: the packages of $($missing -join ', ') are back"
    }
}
$jobs = @()
$modules = Start-PsModuleJob
if ($groups -contains 'mssql_ssms') {
    Write-Step 'SSMS: download and install, in the background'
    $ssmsUrl = $Run.ssms_url; $dest = "$sqlDir\SSMS20_installer.exe"
    $jobs += Start-Job -Name SSMS -ScriptBlock {
        $ErrorActionPreference = 'Stop'
        $dest = $using:dest
        & ([scriptblock]::Create($using:download)) $using:ssmsUrl $dest
        & ([scriptblock]::Create($using:installSsms)) $dest
    }
}
if ($groups -contains 'mssql') {
    Write-Step "MSSQL's installer and media: download and unpack, in the background"
    $mssqlUrl = $Run.mssql_url
    $jobs += Start-Job -Name MSSQL -ScriptBlock {
        $ErrorActionPreference = 'Stop'
        $sqlDir = $using:sqlDir
        & ([scriptblock]::Create($using:download)) $using:mssqlUrl "$sqlDir\sql_installer.exe"
        # The Express package, downloaded and unpacked now; the install itself is mssql.ps1's.
        $media = "$sqlDir\media"
        $package = Get-ChildItem -LiteralPath $media -Filter '*.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $package) {
            $p = Start-Process -FilePath "$sqlDir\sql_installer.exe" -ArgumentList '/ACTION=Download', "/MEDIAPATH=$media", '/MEDIATYPE=Core', '/QUIET' -Wait -PassThru
            if ($p.ExitCode -ne 0) { throw "MSSQL media download exited with $($p.ExitCode)" }
            $package = Get-ChildItem -LiteralPath $media -Filter '*.exe' | Select-Object -First 1
            if (-not $package) { throw "no MSSQL package in $media after the download" }
            "MSSQL media $($package.Name)"
        }
        $extracted = Join-Path $media $package.BaseName
        if (-not (Test-Path "$extracted\setup.exe")) {
            $p = Start-Process -FilePath $package.FullName -ArgumentList '/q', "/x:$extracted" -Wait -PassThru
            if ($p.ExitCode -ne 0) { throw "MSSQL media unpacking exited with $($p.ExitCode)" }
            "MSSQL media unpacked in $extracted"
        }
    }
}

# --- Windows Update stays on here (the update group): started, automatic, as the iis role left it --
if ($groups -contains 'iis' -or $groups -contains 'update') {
    $wu = Get-CimInstance Win32_Service -Filter "Name='wuauserv'"
    # Started once, as GOAD did; it stops by itself when idle, so a later run leaves it be.
    if ($wu.StartMode -ne 'Auto') { Set-Service wuauserv -StartupType Automatic; Start-Service wuauserv; Set-Changed 'wuauserv automatic, started' }
}

# --- IIS, the WebDAV client, the file server role and the CA's features, in one feature install -------
# What GOAD's iis role and member_server installed in five calls (IIS's management and IIS 6 tools,
# Web-Server with all its sub-features and its tools, WebDAV, the file server with its tools): one
# DISM run for all of them is faster, and ends the same.
$features = @()
if ($groups -contains 'iis') {
    # SYSTEM's rights on the machine keys, which the IIS 6 components' install needs.
    Add-FolderAce 'C:\ProgramData\Microsoft\Crypto\RSA\MachineKeys' SYSTEM FullControl 'ContainerInherit, ObjectInherit' 'InheritOnly'
    $features += 'Web-Mgmt-Tools', 'Web-Mgmt-Console', 'Web-Scripting-Tools', 'Web-Mgmt-Service',
        'Web-Mgmt-Compat', 'Web-Metabase', 'Web-Lgcy-Mgmt-Console', 'Web-Lgcy-Scripting', 'Web-WMI'
    $features += Get-FeatureTree 'Web-Server'
}
if ($groups -contains 'webdav') { $features += 'WebDAV-Redirector' }
$features += 'File-Services', 'FS-FileServer'
# The CA's own set up comes after the join (adcs.ps1), its features now.
if ($groups -contains 'adcs') { $features += Get-FeatureTree 'AD-Certificate' }
if (@(Get-Entries $MyDomainData.gmsa | Where-Object { @($_.Value.gMSA_HostNames) -contains $Me.hostname }).Count) { $features += 'RSAT-AD-PowerShell' }
$reboot = (Install-Features ($features | Select-Object -Unique) -ManagementTools) -or $reboot
if ($groups -contains 'iis') {
    New-Directory 'C:\inetpub'
    New-Directory 'C:\inetpub\wwwroot'
    # GOAD's default page, only on a fresh IIS: the lab's own site (settings, files) replaces it.
    if (-not (Test-Path 'C:\inetpub\wwwroot\index.html')) { Copy-LabFile "$GoadRoot\files\iis-index.html" 'C:\inetpub\wwwroot\index.html' }
}

# GOAD's picture, on every member server (settings/copy_files).
New-Directory 'C:\tmp'
Copy-LabFile "$GoadRoot\files\GOAD.png" 'C:\tmp\GOAD.png'

# --- MSSQL's configuration file, byte for byte what GOAD's template renders -------------------------
if ($groups -contains 'mssql') {
    $svc = "$MyDomain\$($mssql.svcaccount)"
    $svcPassword = $Lab.domains.$MyDomain.users.($mssql.svcaccount).password
    $ini = @(
        ';SQL Server Configuration File', '[OPTIONS]', 'IACCEPTSQLSERVERLICENSETERMS="True"', 'ACTION="Install"', 'ENU="True"',
        'QUIET="True"', 'QUIETSIMPLE="False"', 'UpdateEnabled="False"', 'ERRORREPORTING="False"', 'USEMICROSOFTUPDATE="False"',
        'FEATURES=SQLENGINE,FULLTEXT', 'UpdateSource="MU"', 'HELP="False"', 'INDICATEPROGRESS="False"', 'X86="False"',
        'INSTALLSHAREDDIR="C:\Program Files\Microsoft SQL Server"', 'INSTALLSHAREDWOWDIR="C:\Program Files (x86)\Microsoft SQL Server"',
        "INSTANCENAME=`"$($Run.sql_instance)`"", 'SQMREPORTING="False"', "INSTANCEID=`"$($Run.sql_instance)`"",
        'RSINSTALLMODE="DefaultNativeMode"', 'INSTANCEDIR="C:\Program Files\Microsoft SQL Server"',
        'AGTSVCACCOUNT="NT AUTHORITY\NETWORK SERVICE"', 'AGTSVCSTARTUPTYPE="Automatic"', 'COMMFABRICPORT="0"',
        'COMMFABRICNETWORKLEVEL="0"', 'COMMFABRICENCRYPTION="0"', 'MATRIXCMBRICKCOMMPORT="0"', 'SQLSVCSTARTUPTYPE="Automatic"',
        'FILESTREAMLEVEL="0"', 'ENABLERANU="False"', 'SQLCOLLATION="SQL_Latin1_General_CP1_CI_AS"', "SQLSVCACCOUNT=`"$svc`""
    )
    if ($svcPassword) { $ini += "SQLSVCPASSWORD=`"$svcPassword`"" }
    $ini += @(
        "SAPWD=`"$($mssql.sa_password)`"", "SQLSYSADMINACCOUNTS=`"$svc`"", 'ADDCURRENTUSERASSQLADMIN="True"', 'TCPENABLED="1"',
        'NPENABLED="0"', 'BROWSERSVCSTARTUPTYPE="Disabled"', 'RSSVCSTARTUPTYPE="manual"', 'FTSVCACCOUNT="NT Service\MSSQLFDLauncher"'
    )
    $text = $ini -join "`r`n"
    $iniPath = "$sqlDir\sql_conf.ini"
    if (-not (Test-Path $iniPath) -or [IO.File]::ReadAllText($iniPath) -cne $text) {
        [IO.File]::WriteAllText($iniPath, $text, (New-Object System.Text.UTF8Encoding($false)))
        Set-Changed $iniPath
    }
}

# --- The background jobs' end ---------------------------------------------------------------------------
foreach ($j in $jobs) {
    $j | Wait-Job | Out-Null
    $said = @($j | Receive-Job -ErrorAction SilentlyContinue -ErrorVariable failed 2>&1)
    if ($j.State -ne 'Completed' -or $failed) { throw "$($j.Name) failed: $((@($said) + @($failed)) -join ' ')" }
    foreach ($line in $said) { Set-Changed "$line" }
    if (-not $said) { Write-Step "$($j.Name) in place" }
    if ($j.Name -eq 'SSMS' -and $said) { $reboot = $true }
}

Wait-PsModuleJob $modules
if (Test-PendingRename) { $reboot = $true }
Complete-Phase
[pscustomobject]@{ reboot_required = $reboot }
