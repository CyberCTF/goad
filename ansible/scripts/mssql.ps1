# MSSQL Express on a member server (the mssql group), from the media member-software.ps1 unpacked.
# Run twice. Before the join (the machine has its final name, which the instance keeps): the
# install, with the engine under its virtual account (NT Service\MSSQL$<instance>), and all that
# needs no domain: TCP 1433, the firewall rules, sa, SQL logins allowed. So the install overlaps
# the DCs' promotions. After the join: the engine moves to the lab's service account the supported
# way (SMO's ManagedComputer, which also sets the logon right, file and registry ACLs), restarts
# under it, and the domain's logins, sysadmins and impersonation grants follow, through sqlcmd.
# The end is what GOAD's install under the domain account left. Ansible runs it as the local
# connecting user (before) and with the domain admin's network credentials (after), as GOAD did:
# the local user is the one setup makes a sysadmin.
. "$PSScriptRoot\common.ps1"

$m = $Me.mssql
$instance = $Run.sql_instance
$service = if ($instance -eq 'MSSQLSERVER') { 'MSSQLSERVER' } else { "MSSQL`$$instance" }
$svcAccount = "$MyDomain\$($m.svcaccount)"
# Spelt as GOAD's install left it: setup names the engine's login after this string.
$virtualAccount = "NT SERVICE\$service"
$sqlDir = 'c:\setup\mssql'
$joined = (Get-CimInstance Win32_ComputerSystem).PartOfDomain

# --- Install ----------------------------------------------------------------------------------------
# A failed setup leaves the instance half there (service, master.mdf), and setup then refuses to
# install over it: such an instance (a feature setup did not mark configured) is removed first.
$ver = if ($Run.sql_version -eq 'MSSQL_2022') { 'MSSQL16' } else { 'MSSQL15' }
$instanceKey = "HKLM:\Software\Microsoft\Microsoft SQL Server\$ver.$instance"
$setup = Get-ChildItem -Path "$sqlDir\media\*\setup.exe" | Select-Object -First 1

function Test-SqlConfigured {
    if (-not (Get-Service -Name $service -ErrorAction SilentlyContinue)) { return $false }
    $state = Get-ItemProperty "$instanceKey\ConfigurationState" -ErrorAction SilentlyContinue
    if (-not $state) { return $false }
    $values = $state.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object Value
    return -not ($values | Where-Object { $_ -ne 1 })
}

function Remove-FailedSql {
    Write-Step "removing the half-installed MSSQL instance $instance"
    $null = Invoke-Native $setup.FullName '/ACTION=Uninstall', '/FEATURES=SQLENGINE,FULLTEXT', "/INSTANCENAME=$instance", '/QUIET' -Ok 0, 3010 -Quiet
    Remove-Item "C:\Program Files\Microsoft SQL Server\$ver.$instance" -Recurse -Force -ErrorAction SilentlyContinue
}

if (-not (Test-SqlConfigured)) {
    if (-not $setup) { throw "no unpacked MSSQL media under $sqlDir\media (member-software.ps1 prepares it)" }
    $tries = 0
    while ($true) {
        if ((Get-Service -Name $service -ErrorAction SilentlyContinue) -or (Test-Path "C:\Program Files\Microsoft SQL Server\$ver.$instance")) {
            Remove-FailedSql
        }
        # GOAD's configuration file (sql_conf.ini stays as GOAD wrote it), with the engine under its
        # virtual account and this user as the sysadmin: the domain's accounts come after the join.
        $conf = Join-Path $GoadRoot 'sql_conf_local.ini'
        $lines = Get-Content -LiteralPath "$sqlDir\sql_conf.ini" | Where-Object { $_ -notmatch '^SQLSVCPASSWORD=' } | ForEach-Object {
            if ($_ -match '^SQLSVCACCOUNT=') { "SQLSVCACCOUNT=`"$virtualAccount`"" }
            elseif ($_ -match '^SQLSYSADMINACCOUNTS=') { "SQLSYSADMINACCOUNTS=`"$env:COMPUTERNAME\$env:USERNAME`"" }
            else { $_ }
        }
        [IO.File]::WriteAllText($conf, ($lines -join "`r`n"), (New-Object System.Text.UTF8Encoding($false)))
        Write-Step "installing MSSQL ($instance, engine as $virtualAccount) from $($setup.FullName)"
        try {
            try { $rc = Invoke-Native $setup.FullName "/configurationfile=$conf", '/IACCEPTSQLSERVERLICENSETERMS', '/QUIET' -Ok 0, 3010 -Quiet }
            finally { Remove-Item -LiteralPath $conf -Force -ErrorAction SilentlyContinue }
            break
        } catch {
            $tries++
            $summary = Get-ChildItem 'C:\Program Files\Microsoft SQL Server\*\Setup Bootstrap\Log\Summary.txt' -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($summary) {
                Get-Content $summary.FullName -TotalCount 12 | Where-Object { $_ -match 'result|Exit|Next step' } | ForEach-Object { Write-Step "  summary> $($_.Trim())" }
            }
            $errorLog = "C:\Program Files\Microsoft SQL Server\$ver.$instance\MSSQL\Log\ERRORLOG"
            if (Test-Path $errorLog) { Get-Content $errorLog | Select-String 'Error:|failed' | Select-Object -Last 6 | ForEach-Object { Write-Step "  errorlog> $($_.Line.Trim())" } }
            if ($tries -ge 3) { throw }
            Write-Step "install failed, trying again in 60 s: $($_.Exception.Message)"
            Start-Sleep -Seconds 60
            # The unpacked files may be what is wrong (1335: one of them damaged): the next try has fresh
            # ones, from the package, whose signature says it is whole.
            $package = Get-ChildItem -Path "$sqlDir\media\*.exe" | Select-Object -First 1
            if ($package -and (Get-AuthenticodeSignature -LiteralPath $package.FullName).Status -eq 'Valid') {
                $unpacked = Split-Path $setup.FullName
                Remove-Item -LiteralPath $unpacked -Recurse -Force
                $null = Invoke-Native $package.FullName '/q', "/x:$unpacked" -Quiet
                Write-Step 'MSSQL media unpacked again'
            }
        }
    }
    Set-Changed "MSSQL $instance (exit $rc)"
}

# --- TCP 1433 on every address (a restart of the service applies it) ---------------------------------
$restart = $false
$ipAll = "HKLM:\Software\Microsoft\Microsoft SQL Server\$ver.$instance\MSSQLServer\SuperSocketNetLib\Tcp\IPAll"
if ((Get-ItemProperty $ipAll).TcpPort -ne '1433') {
    Set-ItemProperty $ipAll -Name TcpPort -Value '1433'
    Set-Changed 'MSSQL listens on TCP 1433'
    $restart = $true
}

# Set with Windows' own cmdlets, not a DSC resource: DSC goes through this machine's WinRM, which
# refuses the domain admin's credentials once the domain's gMSA holds HTTP/<this machine> (essos).
foreach ($r in @(
        @{ Protocol = 'TCP'; Port = '1433'; Description = 'Opens the listener port for MSSQL' },
        @{ Protocol = 'UDP'; Port = '1434'; Description = 'Opens the discover port for MSSQL' })) {
    $name = "Access for MSSQL ($($r.Protocol)-In)"
    if (Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue) { Write-Step "in place: firewall rule MSSQL $($r.Protocol) $($r.Port)"; continue }
    $null = New-NetFirewallRule -Name $name -DisplayName $name -Description $r.Description -Enabled True -Profile Domain `
        -Direction Inbound -Action Allow -Protocol $r.Protocol -LocalPort $r.Port
    Set-Changed "firewall rule MSSQL $($r.Protocol) $($r.Port)"
}

# --- After the join: the engine under the lab's service account ----------------------------------------
if ($joined) {
    Set-UserRight SeServiceLogonRight @($svcAccount) -Action add
    $startName = (Get-CimInstance Win32_Service -Filter "Name='$service'").StartName
    $netbiosAccount = "$($MyDomainData.netbios_name)\$($m.svcaccount)"
    if ($startName -ne $svcAccount -and $startName -ne $netbiosAccount) {
        # SMO's WMI provider, as SQL Server Configuration Manager does it (not sc.exe): the service
        # SID keeps the files' and registry's rights, and the service master key is re-encrypted.
        Add-Type -AssemblyName 'Microsoft.SqlServer.SqlWmiManagement, Version=15.0.0.0, Culture=neutral, PublicKeyToken=89845dcd8080cc91'
        $managed = New-Object Microsoft.SqlServer.Management.Smo.Wmi.ManagedComputer $env:COMPUTERNAME
        $managed.Services[$service].SetServiceAccount($svcAccount, $MyDomainData.users.($m.svcaccount).password)
        Set-Changed "$service runs as $svcAccount (was $startName)"
        $restart = $true
    }
}

function Wait-Sql {
    if ($restart) { Restart-Service -Name $service -Force; $script:restart = $false; Write-Step "restarted $service" }
    if ((Get-Service $service).Status -ne 'Running') { Start-Service $service; Set-Changed "started $service" }
    Wait-Until 'MSSQL on TCP 1433' -Minutes 5 -Every 3 {
        $c = New-Object Net.Sockets.TcpClient
        try { $c.Connect('127.0.0.1', 1433); $c.Connected } finally { $c.Dispose() }
    }
    # What the engine said about its keys and certificate at this start (33095: the service
    # account's DPAPI keys could not be used).
    $errorLog = "C:\Program Files\Microsoft SQL Server\$ver.$instance\MSSQL\Log\ERRORLOG"
    Get-Content -LiteralPath $errorLog -ErrorAction SilentlyContinue | Select-String 'Error: 33095|Error: 15466|Error: 17182|Error: 26014|Service Master Key' |
        ForEach-Object { Write-Step "  errorlog> $($_.Line.Trim())" }
}
Wait-Sql

# sqlcmd came with the install: this process's PATH predates it.
$env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User')
$server = if ($instance -eq 'MSSQLSERVER') { '.' } else { ".\$instance" }
function Invoke-Sql {
    param([string]$Query, [string]$Database = 'master')
    $eap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { $out = & sqlcmd -E -S $server -d $Database -b -h -1 -W -Q "SET NOCOUNT ON; $Query" 2>&1; $rc = $LASTEXITCODE } finally { $ErrorActionPreference = $eap }
    if ($rc -ne 0) { throw "sqlcmd failed ($rc): $Query`n$($out -join "`n")" }
    return @($out | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
}
function Test-Sql { param([string]$Query, [string]$Database = 'master') (Invoke-Sql "IF ($Query) SELECT 'yes' ELSE SELECT 'no'" $Database) -contains 'yes' }
function Q { param([string]$s) $s.Replace("'", "''") }

# --- sa, and SQL logins allowed ------------------------------------------------------------------------
if (Test-Sql "EXISTS (SELECT 1 FROM sys.sql_logins WHERE name = 'sa' AND is_disabled = 1)") {
    Invoke-Sql 'ALTER LOGIN sa ENABLE' | Out-Null; Set-Changed 'sa enabled'
}
if (-not (Test-Sql "EXISTS (SELECT 1 FROM sys.sql_logins WHERE name = 'sa' AND PWDCOMPARE(N'$(Q $m.sa_password)', password_hash) = 1 AND is_policy_checked = 0)")) {
    Invoke-Sql "ALTER LOGIN sa WITH PASSWORD = N'$(Q $m.sa_password)', CHECK_POLICY = OFF" | Out-Null; Set-Changed 'sa password'
}
$loginMode = (Get-ItemProperty "HKLM:\Software\Microsoft\Microsoft SQL Server\$ver.$instance\MSSQLServer").LoginMode
if ($loginMode -ne 2) {
    Invoke-Sql "EXEC xp_instance_regwrite N'HKEY_LOCAL_MACHINE', N'Software\Microsoft\MSSQLServer\MSSQLServer', N'LoginMode', REG_DWORD, 2" | Out-Null
    Set-Changed 'SQL and Windows logins'
    $restart = $true
}
if (-not $joined) {
    if ($restart) { Wait-Sql }
    Write-Step 'the domain logins wait for the join'
    Complete-Phase
    return
}

# --- Logins and grants ---------------------------------------------------------------------------------
# The service account is a sysadmin, as setup's SQLSYSADMINACCOUNTS made it under GOAD.
foreach ($admin in @($netbiosAccount) + @($m.sysadmins)) {
    if (-not (Test-Sql "EXISTS (SELECT 1 FROM sys.server_principals WHERE name = N'$(Q $admin)')")) {
        Invoke-Sql "CREATE LOGIN [$admin] FROM WINDOWS" | Out-Null; Set-Changed "login $admin"
    }
    if (-not (Test-Sql "IS_SRVROLEMEMBER('sysadmin', N'$(Q $admin)') = 1")) {
        Invoke-Sql "EXEC sp_addsrvrolemember N'$(Q $admin)', N'sysadmin'" | Out-Null; Set-Changed "$admin sysadmin"
    }
}
foreach ($e in Get-Entries $m.executeaslogin) {
    if (-not (Test-Sql "EXISTS (SELECT 1 FROM sys.server_principals WHERE name = N'$(Q $e.Key)')")) {
        Invoke-Sql "CREATE LOGIN [$($e.Key)] FROM WINDOWS" | Out-Null; Set-Changed "login $($e.Key)"
    }
    $granted = "EXISTS (SELECT 1 FROM sys.server_permissions p JOIN sys.server_principals g ON g.principal_id = p.grantee_principal_id JOIN sys.server_principals t ON t.principal_id = p.major_id WHERE p.class = 101 AND p.permission_name = 'IMPERSONATE' AND p.state = 'G' AND g.name = N'$(Q $e.Key)' AND t.name = N'$(Q $e.Value)')"
    if (-not (Test-Sql $granted)) {
        Invoke-Sql "GRANT IMPERSONATE ON LOGIN::[$($e.Value)] TO [$($e.Key)]" | Out-Null; Set-Changed "$($e.Key) may impersonate $($e.Value)"
    }
}
# GOAD's role also tried CREATE LOGIN [<entry name>] FROM WINDOWS here, which always failed (the
# entry names are no Windows accounts) and left nothing: not repeated.
foreach ($e in Get-Entries $m.executeasuser) {
    $u = $e.Value.user; $db = $e.Value.db
    if (-not (Test-Sql "EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'$(Q $u)')" $db)) {
        # GOAD's statement; a Windows account without a login of its own takes the plain form.
        try { Invoke-Sql "CREATE USER [$u] FOR LOGIN [$u]" $db | Out-Null }
        catch { Write-Step "FOR LOGIN refused, creating the Windows user without: $($_.Exception.Message -split "`n" | Select-Object -Last 1)"; Invoke-Sql "CREATE USER [$u]" $db | Out-Null }
        Set-Changed "user $u in $db"
    }
    $granted = "EXISTS (SELECT 1 FROM sys.database_permissions p JOIN sys.database_principals g ON g.principal_id = p.grantee_principal_id JOIN sys.database_principals t ON t.principal_id = p.major_id WHERE p.class = 4 AND p.permission_name = 'IMPERSONATE' AND p.state = 'G' AND g.name = N'$(Q $u)' AND t.name = N'$(Q $e.Value.impersonate)')"
    if (-not (Test-Sql $granted $db)) {
        Invoke-Sql "GRANT IMPERSONATE ON USER::[$($e.Value.impersonate)] TO [$u]" $db | Out-Null; Set-Changed "$u may impersonate $($e.Value.impersonate) in $db"
    }
}
# Linked servers: the link with RPC both ways, a login of its own for each mapping, and everyone
# else as themselves (what a new link starts with). No contact with the other server here.
foreach ($l in Get-Entries $m.linked_servers) {
    $n = Q $l.Key
    if (-not (Test-Sql "EXISTS (SELECT 1 FROM sys.servers WHERE is_linked = 1 AND name = N'$n')")) {
        Invoke-Sql "EXEC sp_addlinkedserver @server = N'$n', @srvproduct = N'', @provider = N'SQLOLEDB', @datasrc = N'$(Q $l.Value.data_src)'" | Out-Null
        Set-Changed "linked server $($l.Key) ($($l.Value.data_src))"
    }
    if (-not (Test-Sql "EXISTS (SELECT 1 FROM sys.servers WHERE name = N'$n' AND is_remote_login_enabled = 1 AND is_rpc_out_enabled = 1)")) {
        Invoke-Sql "EXEC sp_serveroption @server = N'$n', @optname = N'rpc', @optvalue = N'true'; EXEC sp_serveroption @server = N'$n', @optname = N'rpc out', @optvalue = N'true'" | Out-Null
        Set-Changed "linked server $($l.Key): RPC both ways"
    }
    foreach ($u in @($l.Value.users_mapping)) {
        $mapped = "EXISTS (SELECT 1 FROM sys.linked_logins x JOIN sys.servers s ON s.server_id = x.server_id JOIN sys.server_principals p ON p.principal_id = x.local_principal_id WHERE s.name = N'$n' AND p.name = N'$(Q $u.local_login)' AND x.remote_name = N'$(Q $u.remote_login)')"
        if (Test-Sql $mapped) { continue }
        Invoke-Sql "EXEC sp_addlinkedsrvlogin @rmtsrvname = N'$n', @locallogin = N'$(Q $u.local_login)', @useself = N'False', @rmtuser = N'$(Q $u.remote_login)', @rmtpassword = N'$(Q $u.remote_password)'" | Out-Null
        Set-Changed "linked server $($l.Key): $($u.local_login) is $($u.remote_login) there"
    }
    if (-not (Test-Sql "EXISTS (SELECT 1 FROM sys.linked_logins x JOIN sys.servers s ON s.server_id = x.server_id WHERE s.name = N'$n' AND x.local_principal_id = 0 AND x.uses_self_credential = 1)")) {
        Invoke-Sql "EXEC sp_addlinkedsrvlogin @rmtsrvname = N'$n', @locallogin = NULL, @useself = N'True'" | Out-Null
        Set-Changed "linked server $($l.Key): the other logins as themselves"
    }
}

if ($restart) { Wait-Sql }

Complete-Phase
