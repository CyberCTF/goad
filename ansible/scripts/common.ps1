# Shared by every phase script (dot-sourced first). Ansible copies ansible/scripts, the lab's
# config.json and run.json (the controller's own values: addresses, forwarder, layouts) to
# C:\Windows\Temp\goad, outside every folder the lab itself uses, then runs one phase script at a
# time through win_powershell. Each script is idempotent: a second run changes nothing and says so.
#
# Output: one line per step on the host stream (Ansible prints it after the task) and in
# C:\Windows\Temp\goad\provision.log. A step that changes the machine says "changed: ...".

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$GoadRoot = 'C:\Windows\Temp\goad'
$script:GoadChanged = $false
$script:GoadPhase = [IO.Path]::GetFileNameWithoutExtension($MyInvocation.PSCommandPath)
if (-not $script:GoadPhase) { $script:GoadPhase = 'goad' }

function Write-Step {
    param([string]$Message)
    $line = '{0} {1}: {2}' -f (Get-Date).ToString('HH:mm:ss'), $script:GoadPhase, $Message
    Write-Host $line
    # Shared with the controller's poll (which reads the last line) and a virus scan: a busy file
    # is retried, and a line that still can't be written is not worth failing the phase for.
    $bytes = [Text.Encoding]::UTF8.GetBytes("$line`r`n")
    for ($i = 0; $i -lt 20; $i++) {
        try {
            $f = [IO.File]::Open((Join-Path $GoadRoot 'provision.log'), 'Append', 'Write', 'ReadWrite')
            try { $f.Write($bytes, 0, $bytes.Length) } finally { $f.Dispose() }
            return
        } catch [IO.IOException] { Start-Sleep -Milliseconds 100 }
    }
}

# A step that changed the machine: said, and counted for Ansible's changed status.
function Set-Changed {
    param([string]$Message)
    $script:GoadChanged = $true
    Write-Step "changed: $Message"
}

# The end of every phase script: Ansible reports changed only when a step changed something.
function Complete-Phase {
    if (-not $script:GoadChanged) { Write-Step 'nothing to change' }
    if (Get-Variable -Name Ansible -ErrorAction SilentlyContinue) { $Ansible.Changed = $script:GoadChanged }
}

# One instance of a phase at a time: a run that was cut (the controller stopped, its connection
# dropped) can leave its PowerShell running on the machine, still polling and binding; the next
# run's instance stops it first.
$pidDir = Join-Path $GoadRoot 'running'
New-Item -ItemType Directory -Path $pidDir -Force | Out-Null
$pidFile = Join-Path $pidDir "$($script:GoadPhase).pid"
if (Test-Path -LiteralPath $pidFile) {
    $old = [int](Get-Content -LiteralPath $pidFile -Raw)
    $proc = Get-CimInstance Win32_Process -Filter "ProcessId=$old" -ErrorAction SilentlyContinue
    if ($old -ne $PID -and $proc -and $proc.Name -eq 'powershell.exe') {
        Stop-Process -Id $old -Force -ErrorAction SilentlyContinue
        Write-Step "stopped an earlier run of this phase still running (process $old)"
    }
}
Set-Content -LiteralPath $pidFile -Value $PID

# The lab's data (config.json's "lab") and the controller's values (run.json).
$Lab = (Get-Content -LiteralPath (Join-Path $GoadRoot 'config.json') -Raw | ConvertFrom-Json).lab
$Run = Get-Content -LiteralPath (Join-Path $GoadRoot 'run.json') -Raw | ConvertFrom-Json
$HostKey = $Run.host
$Me = $Lab.hosts.$HostKey
$MyDomain = $Me.domain
$MyDomainData = $Lab.domains.$MyDomain
$AdminUser = $Run.admin_user
# Read-only: PowerShell names are case-insensitive, so a phase's own $lab or $run would otherwise
# replace these silently.
foreach ($n in 'GoadRoot', 'Lab', 'Run', 'HostKey', 'Me', 'MyDomain', 'MyDomainData', 'AdminUser') { Set-Variable -Name $n -Option ReadOnly }

# A JSON object's entries as name/value pairs, in the file's order (config.json uses objects as maps).
function Get-Entries {
    param($Object)
    if ($null -eq $Object) { return @() }
    return @($Object.PSObject.Properties | ForEach-Object { [pscustomobject]@{ Key = $_.Name; Value = $_.Value } })
}

# A native program, waited for and its output said line by line (Start-Process: a GUI program
# such as a setup bootstrapper would otherwise return at once, with no exit code). The exit code
# decides (-Ok lists the good ones).
function Invoke-Native {
    param([string]$FilePath, [string[]]$ArgumentList = @(), [int[]]$Ok = @(0), [switch]$Quiet)
    $out = [IO.Path]::GetTempFileName(); $err = [IO.Path]::GetTempFileName()
    $quoted = @($ArgumentList | ForEach-Object { if ($_ -match '\s' -and $_ -notmatch '^".*"$') { "`"$_`"" } else { $_ } })
    $start = @{ FilePath = $FilePath; Wait = $true; PassThru = $true; NoNewWindow = $true; RedirectStandardOutput = $out; RedirectStandardError = $err }
    if ($quoted.Count) { $start.ArgumentList = $quoted }
    try {
        $p = Start-Process @start
        $rc = $p.ExitCode
        if (-not $Quiet) {
            foreach ($l in @(Get-Content $out, $err -ErrorAction SilentlyContinue)) { if ("$l".Trim()) { Write-Step "  $([IO.Path]::GetFileName($FilePath))> $l" } }
        }
    } finally { Remove-Item $out, $err -Force -ErrorAction SilentlyContinue }
    if ($Ok -notcontains $rc) { throw "$FilePath $($ArgumentList -join ' ') exited with $rc" }
    return $rc
}

function New-Credential {
    param([string]$User, [string]$Password)
    New-Object System.Management.Automation.PSCredential ($User, (ConvertTo-SecureString $Password -AsPlainText -Force))
}

# The domain admin of a lab domain, as the roles named it: <domain>\administrator.
function Get-DomainAdminCredential {
    param([string]$Domain)
    New-Credential "$Domain\$AdminUser" $Lab.domains.$Domain.domain_password
}

# How long to wait for something another machine sets up: it can be an hour behind on a slow disk.
$OtherMachineMinutes = 90

# Polls a real system until it answers: no fixed sleeps. Throws, with the last error, after
# $Minutes. Says it is still waiting once a minute.
function Wait-Until {
    param([string]$What, [scriptblock]$Test, [int]$Minutes = 30, [int]$Every = 10)
    $deadline = (Get-Date).AddMinutes($Minutes)
    $say = Get-Date
    $last = ''
    while ($true) {
        try {
            if (& $Test) { Write-Step "ready: $What"; return }
            $last = 'not yet'
        } catch {
            # A mistake in the test itself (a null index, an unknown method) never goes away: stop now.
            $id = ($_.FullyQualifiedErrorId -split ',')[0]
            if ($id -in 'NullArray', 'InvokeMethodOnNull', 'MethodNotFound', 'PropertyNotFound', 'CommandNotFoundException', 'ParameterBindingException', 'NamedParameterNotFound') {
                throw "the test for $What is broken: $($_.Exception.Message)"
            }
            $last = ($_.Exception.Message -replace '\s+', ' ').Trim()
        }
        if ((Get-Date) -gt $deadline) { throw "gave up after $Minutes min waiting for $What (last: $last)" }
        if ((Get-Date) -ge $say) { Write-Step "waiting for ${What}: $last"; $say = (Get-Date).AddMinutes(1) }
        Start-Sleep -Seconds $Every
    }
}

# The machine's two adapters: the lab one carries its lab address, the other is the NAT one.
# Whether a domain's DC serves LDAP: an anonymous read of its RootDSE (allowed without an account),
# its naming context set. No credentials, so polling it can't count bad logons toward a lockout.
# (PowerShell adapts DirectoryEntry: its own members are reached through psbase.)
# The ActiveDirectory module, with its AD: drive, which needs AD Web Services serving this DC: on a
# DC just promoted ADWS starts minutes after AD ("could not service it, will retry"), and the import
# fails meanwhile. A failed import is unloaded and tried again.
function Import-AdModule {
    Wait-Until 'AD Web Services (the ActiveDirectory module and its AD: drive)' -Minutes 15 -Every 10 {
        try {
            Import-Module ActiveDirectory -Verbose:$false -ErrorAction Stop
            Get-PSDrive -Name AD -ErrorAction Stop | Out-Null
            $true
        } catch {
            Remove-Module ActiveDirectory -Force -ErrorAction SilentlyContinue
            throw
        }
    }
}

# The DC locator's answer for a domain (what a promotion or a join asks first), without credentials.
function Test-DcLocator([string]$Domain) {
    $out = & nltest.exe "/dsgetdc:$Domain" /force 2>&1
    if ($LASTEXITCODE -ne 0) { throw "nltest /dsgetdc:${Domain}: $(($out | Select-Object -Last 1))" }
    return $true
}

# A DC just promoted doesn't advertise itself until DFS Replication has set up SYSVOL. DFSR's first
# try after the restart often comes before the DC's own DNS answers, and it waits 5 minutes for the
# next: asked to poll AD now (what dfsrdiag pollad does), it sets SYSVOL up within seconds. Nothing
# starts it again when Windows gave it up at the restart: started here when it is stopped.
function Wait-DcAdvertising {
    Wait-Until "this DC advertising (SYSVOL ready, DC locator)" -Minutes 20 -Every 10 {
        $ready = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters').SysvolReady -eq 1
        if (-not $ready) {
            if ((Get-Service DFSR).Status -eq 'Stopped') { Start-Service DFSR; Set-Changed 'DFS Replication started (it was stopped)' }
            $config = Get-CimInstance -Namespace root\microsoftdfs -ClassName DfsrConfig -ErrorAction SilentlyContinue
            if ($config) { $null = Invoke-CimMethod -InputObject $config -MethodName PollDsNow -ErrorAction SilentlyContinue }
            throw 'SYSVOL not ready yet (asked DFS Replication to poll AD)'
        }
        Test-DcLocator $MyDomain
    }
}

function Test-DomainLdap {
    param([string]$Server)
    $root = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$Server/RootDSE", $null, $null, [System.DirectoryServices.AuthenticationTypes]::Anonymous)
    try {
        $root.psbase.RefreshCache()
        return [bool]"$($root.psbase.Properties['defaultNamingContext'].Value)"
    } finally { $root.psbase.Dispose() }
}

function Get-LabAdapter {
    $ip = Get-NetIPAddress -AddressFamily IPv4 -IPAddress $Run.ips.$HostKey
    Get-NetAdapter -InterfaceIndex $ip.InterfaceIndex
}
function Get-NatAdapter {
    $labNic = Get-LabAdapter
    @(Get-NetAdapter | Where-Object { $_.InterfaceIndex -ne $labNic.InterfaceIndex -and $_.Status -eq 'Up' })[0]
}

function Install-Features {
    param([string[]]$Name, [switch]$ManagementTools, [switch]$AllSubFeatures)
    # InstallPending: installed, waiting for a restart (which is still due). With -AllSubFeatures
    # every sub-feature counts too: an earlier feature may have pulled in only the parent.
    $features = @(Get-WindowsFeature -Name $Name)
    if ($AllSubFeatures) {
        $queue = [Collections.Generic.Queue[object]]::new([object[]]$features)
        $seen = @{}
        $features = @(while ($queue.Count) {
            $f = $queue.Dequeue()
            if ($seen.ContainsKey($f.Name)) { continue }
            $seen[$f.Name] = $true
            $f
            if ($f.SubFeatures) { Get-WindowsFeature -Name $f.SubFeatures | ForEach-Object { $queue.Enqueue($_) } }
        })
    }
    $missing = @($features | Where-Object { $_.InstallState -notin 'Installed', 'InstallPending' })
    if (-not $missing) {
        $pending = @($features | Where-Object InstallState -eq 'InstallPending')
        Write-Step "features present: $($Name -join ', ')$(if ($pending) { ' (a restart pending)' })"
        return [bool]$pending
    }
    Write-Step "installing features: $($missing.Name -join ', ')"
    $r = Install-WindowsFeature -Name $Name -IncludeManagementTools:$ManagementTools -IncludeAllSubFeature:$AllSubFeatures
    if (-not $r.Success) { throw "feature install failed: $($Name -join ', ') ($($r.ExitCode))" }
    Set-Changed "features $($Name -join ', ') (restart needed: $($r.RestartNeeded))"
    return ($r.RestartNeeded -eq 'Yes')
}

# Features and every sub-feature under them, by name, for one Install-Features call with others.
function Get-FeatureTree {
    param([string[]]$Name)
    $queue = [Collections.Generic.Queue[string]]::new($Name)
    while ($queue.Count) {
        $f = Get-WindowsFeature -Name $queue.Dequeue()
        $f.Name
        foreach ($sub in @($f.SubFeatures)) { if ($sub) { $queue.Enqueue($sub) } }
    }
}

function Set-RegistryValue {
    param([string]$Path, [string]$Name, $Value, [string]$Type = 'String')
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force | Out-Null }
    $current = (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue).$Name
    if ($null -ne $current -and "$current" -eq "$Value") { return }
    New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
    Set-Changed "$Path\$Name = $Value"
}

function New-Directory {
    param([string]$Path)
    if (Test-Path -LiteralPath $Path -PathType Container) { return }
    New-Item -ItemType Directory -Path $Path -Force | Out-Null
    Set-Changed "directory $Path"
}

# Copies a file or a folder's contents; only files whose content differs are written.
function Copy-LabFile {
    param([string]$Source, [string]$Destination)
    if (Test-Path -LiteralPath $Source -PathType Container) {
        $base = (Resolve-Path -LiteralPath $Source).ProviderPath.TrimEnd('\')
        foreach ($f in Get-ChildItem -LiteralPath $base -Recurse -Force) {
            $target = Join-Path $Destination $f.FullName.Substring($base.Length + 1)
            if ($f.PSIsContainer) { New-Directory $target; continue }
            Copy-LabFile $f.FullName $target
        }
        return
    }
    if (Test-Path -LiteralPath $Destination -PathType Leaf) {
        if ((Get-FileHash -LiteralPath $Source).Hash -eq (Get-FileHash -LiteralPath $Destination).Hash) { return }
    } else {
        $parent = Split-Path -Parent $Destination
        if ($parent) { New-Directory $parent }
    }
    Copy-Item -LiteralPath $Source -Destination $Destination -Force
    Set-Changed "file $Destination"
}

function Get-Download {
    param([string]$Url, [string]$Destination)
    if (Test-Path -LiteralPath $Destination) { Write-Step "present: $Destination"; return }
    Write-Step "downloading $Url"
    $part = "$Destination.part"
    (New-Object System.Net.WebClient).DownloadFile($Url, $part)
    Move-Item -LiteralPath $part -Destination $Destination -Force
    Set-Changed "downloaded $Destination ($([math]::Round((Get-Item $Destination).Length / 1MB)) MB)"
}

# LAPS from Microsoft's installer, only the parts named: the management tools on the DC, the client
# extension on a computer that uses it. The download gets three tries.
function Install-Laps {
    param([string]$Parts)
    if (Test-Path -LiteralPath "$env:ProgramFiles\LAPS") { Write-Step 'LAPS present'; return }
    $msi = Join-Path $GoadRoot 'LAPS.x64.msi'
    for ($try = 1; ; $try++) {
        try { Get-Download $Run.laps_url $msi; break }
        catch {
            if ($try -ge 3) { throw }
            Write-Step "download failed, trying again in 30 s: $($_.Exception.Message)"
            Start-Sleep -Seconds 30
        }
    }
    $rc = Invoke-Native msiexec.exe '/i', $msi, "ADDLOCAL=$Parts", 'ALLUSERS=1', '/qn', '/norestart' -Ok 0, 3010
    Set-Changed "LAPS: $Parts (exit $rc)"
}

# A DSC resource, run by the LCM (as SYSTEM) as Ansible's win_dsc did.
function Set-DscState {
    param([string]$Name, [string]$Module, [hashtable]$Property, [string]$What)
    $test = Invoke-DscResource -Name $Name -ModuleName $Module -Method Test -Property $Property -Verbose:$false
    if ($test.InDesiredState) { Write-Step "in place: $What"; return }
    Invoke-DscResource -Name $Name -ModuleName $Module -Method Set -Property $Property -Verbose:$false | Out-Null
    Set-Changed $What
}

function Install-PsModule {
    param([string]$Name)
    if (Get-Module -ListAvailable -Name $Name) { Write-Step "module present: $Name"; return }
    Install-Module -Name $Name -Force -Repository PSGallery
    Set-Changed "module $Name"
}

# The gallery's modules this machine's later phases use (settings: ComputerManagementDsc and
# xNetworking, and on a DC xDnsServer and ActiveDirectoryDsc), installed by a background job while
# the first phase does its own work; Wait-PsModuleJob, at that phase's end, reports what it did.
# The same steps as Install-ModuleTooling and Install-PsModule, which then find them in place.
function Start-PsModuleJob {
    $names = @('ComputerManagementDsc', 'xNetworking')
    if ($Me.type -eq 'dc') { $names += 'xDnsServer', 'ActiveDirectoryDsc' }
    Write-Step "gallery modules ($($names -join ', ')): installing in the background"
    Start-Job -Name 'gallery modules' -ScriptBlock {
        $ErrorActionPreference = 'Stop'
        $ProgressPreference = 'SilentlyContinue'
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        if (-not (Get-PackageProvider -ListAvailable -Name NuGet -ErrorAction SilentlyContinue | Where-Object { $_.Version -ge [version]'2.8.5.201' })) {
            Install-PackageProvider -Name NuGet -Force | Out-Null
            'NuGet package provider'
        }
        if (-not (Get-Module -ListAvailable -Name PowerShellGet | Where-Object { $_.Version -ge [version]'2.0' })) {
            Install-Module PowerShellGet -Force
            'PowerShellGet'
        }
        foreach ($name in $using:names) {
            if (Get-Module -ListAvailable -Name $name) { continue }
            Install-Module -Name $name -Force -Repository PSGallery
            "module $name"
        }
    }
}

function Wait-PsModuleJob {
    param($Job)
    $Job | Wait-Job | Out-Null
    $said = @($Job | Receive-Job -ErrorAction SilentlyContinue -ErrorVariable failed 2>&1)
    if ($Job.State -ne 'Completed' -or $failed) { throw "gallery modules failed: $((@($said) + @($failed)) -join ' ')" }
    foreach ($line in $said) { Set-Changed "$line" }
    if (-not $said) { Write-Step 'gallery modules in place' }
}

# NuGet and a current PowerShellGet first: the inbox PowerShellGet fails on the gallery's license
# prompts (the common role's reason).
function Install-ModuleTooling {
    if (-not (Get-PackageProvider -ListAvailable -Name NuGet -ErrorAction SilentlyContinue | Where-Object { $_.Version -ge [version]'2.8.5.201' })) {
        Install-PackageProvider -Name NuGet -Force | Out-Null
        Set-Changed 'NuGet package provider'
    }
    if (-not (Get-Module -ListAvailable -Name PowerShellGet | Where-Object { $_.Version -ge [version]'2.0' })) {
        Install-Module PowerShellGet -Force
        Set-Changed 'PowerShellGet'
    }
}

function Get-Sid {
    param([string]$Account)
    try {
        return (New-Object System.Security.Principal.NTAccount($Account)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    } catch {
        # A DNS domain prefix (north.sevenkingdoms.local\x): its NetBIOS name resolves.
        if ($Account -match '^([^\\]+)\\(.+)$') {
            $nb = @($Lab.domains.PSObject.Properties | Where-Object { $_.Name -eq $Matches[1] })[0]
            if ($nb) { return (New-Object System.Security.Principal.NTAccount("$($nb.Value.netbios_name)\$($Matches[2])")).Translate([System.Security.Principal.SecurityIdentifier]).Value }
        }
        throw
    }
}

# Members added to a local group (the domain's builtin group on a DC), as win_group_membership did.
function Add-LocalGroupMembers {
    param([string]$Group, [string[]]$Members)
    $g = [ADSI]"WinNT://./$Group,group"
    # The ADSI adapter hides the object's own methods: psbase reaches them.
    $have = @($g.psbase.Invoke('Members') | ForEach-Object {
        $sid = $_.GetType().InvokeMember('objectSid', 'GetProperty', $null, $_, $null)
        (New-Object System.Security.Principal.SecurityIdentifier($sid, 0)).Value
    })
    foreach ($m in $Members) {
        $sid = Get-Sid $m
        if ($have -contains $sid) { continue }
        $g.psbase.Invoke('Add', "WinNT://$sid")
        Set-Changed "$m in local group $Group"
    }
}

if (-not ('GoadLsa' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Security.Principal;
public static class GoadLsa {
    [StructLayout(LayoutKind.Sequential)] struct UStr { public ushort Length; public ushort MaximumLength; public IntPtr Buffer; }
    [StructLayout(LayoutKind.Sequential)] struct ObjAttr { public int Length; public IntPtr RootDirectory; public IntPtr ObjectName; public int Attributes; public IntPtr SecurityDescriptor; public IntPtr SecurityQualityOfService; }
    [DllImport("advapi32.dll")] static extern uint LsaOpenPolicy(IntPtr system, ref ObjAttr attr, int access, out IntPtr handle);
    [DllImport("advapi32.dll")] static extern uint LsaAddAccountRights(IntPtr handle, byte[] sid, UStr[] rights, int count);
    [DllImport("advapi32.dll")] static extern uint LsaRemoveAccountRights(IntPtr handle, byte[] sid, bool all, UStr[] rights, int count);
    [DllImport("advapi32.dll")] static extern uint LsaEnumerateAccountsWithUserRight(IntPtr handle, UStr[] right, out IntPtr buffer, out int count);
    [DllImport("advapi32.dll")] static extern uint LsaFreeMemory(IntPtr buffer);
    [DllImport("advapi32.dll")] static extern uint LsaClose(IntPtr handle);
    [DllImport("advapi32.dll")] static extern int LsaNtStatusToWinError(uint status);
    static UStr Str(string s) { UStr u = new UStr(); u.Buffer = Marshal.StringToHGlobalUni(s); u.Length = (ushort)(s.Length * 2); u.MaximumLength = (ushort)(s.Length * 2 + 2); return u; }
    static void Check(uint status, string what) { if (status != 0) throw new System.ComponentModel.Win32Exception(LsaNtStatusToWinError(status), what); }
    static IntPtr Open() { ObjAttr a = new ObjAttr(); IntPtr h; Check(LsaOpenPolicy(IntPtr.Zero, ref a, 0x000F0FFF, out h), "LsaOpenPolicy"); return h; }
    static byte[] Bytes(string sid) { SecurityIdentifier s = new SecurityIdentifier(sid); byte[] b = new byte[s.BinaryLength]; s.GetBinaryForm(b, 0); return b; }
    public static string[] Get(string right) {
        IntPtr h = Open();
        try {
            IntPtr buf; int n;
            uint st = LsaEnumerateAccountsWithUserRight(h, new UStr[] { Str(right) }, out buf, out n);
            if (st == 0x8000001A || st == 0xC0000034) return new string[0];
            Check(st, "LsaEnumerateAccountsWithUserRight");
            List<string> sids = new List<string>();
            for (int i = 0; i < n; i++) {
                IntPtr p = Marshal.ReadIntPtr(buf, i * IntPtr.Size);
                sids.Add(new SecurityIdentifier(p).Value);
            }
            LsaFreeMemory(buf);
            return sids.ToArray();
        } finally { LsaClose(h); }
    }
    public static void Add(string sid, string right) { IntPtr h = Open(); try { Check(LsaAddAccountRights(h, Bytes(sid), new UStr[] { Str(right) }, 1), "LsaAddAccountRights"); } finally { LsaClose(h); } }
    public static void Remove(string sid, string right) { IntPtr h = Open(); try { Check(LsaRemoveAccountRights(h, Bytes(sid), false, new UStr[] { Str(right) }, 1), "LsaRemoveAccountRights"); } finally { LsaClose(h); } }
}
'@
}

# A user right, as win_user_right did: -Action set leaves exactly these accounts, add adds them.
function Set-UserRight {
    param([string]$Right, [string[]]$Accounts, [ValidateSet('set', 'add')][string]$Action)
    $want = @($Accounts | ForEach-Object { Get-Sid $_ })
    $have = @([GoadLsa]::Get($Right))
    foreach ($sid in $want) {
        if ($have -notcontains $sid) { [GoadLsa]::Add($sid, $Right); Set-Changed "$Right granted to $sid" }
    }
    if ($Action -eq 'set') {
        foreach ($sid in $have) {
            if ($want -notcontains $sid) { [GoadLsa]::Remove($sid, $Right); Set-Changed "$Right removed from $sid" }
        }
    }
}

# An allow ACE on a folder, as win_acl did (it adds the rule; an identical one is a no-op).
function Add-FolderAce {
    param([string]$Path, [string]$User, [string]$Rights, [string]$Inherit = 'ContainerInherit, ObjectInherit', [string]$Propagation = 'None', [string]$Type = 'Allow')
    $acl = Get-Acl -LiteralPath $Path
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($User, $Rights, $Inherit, $Propagation, $Type)
    $sid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier])
    $present = $acl.Access | Where-Object {
        -not $_.IsInherited -and $_.AccessControlType -eq $rule.AccessControlType -and
        $_.InheritanceFlags -eq $rule.InheritanceFlags -and $_.PropagationFlags -eq $rule.PropagationFlags -and
        (($_.FileSystemRights -band $rule.FileSystemRights) -eq $rule.FileSystemRights) -and
        $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -eq $sid
    }
    if ($present) { return }
    $acl.AddAccessRule($rule)
    Set-Acl -LiteralPath $Path -AclObject $acl
    Set-Changed "$Type $Rights for $User on $Path"
}

function Test-PendingRename {
    $active = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName').ComputerName
    $pending = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName').ComputerName
    return ($active -ne $pending)
}

# Reboot pending for any reason Windows records (rename, features, installers).
function Test-RebootPending {
    if (Test-PendingRename) { return $true }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { return $true }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { return $true }
    $pfro = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations
    return [bool]$pfro
}
