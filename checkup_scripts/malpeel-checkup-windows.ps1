# malpeel checkup for Windows 10 and 11. Read it before you run it.
# It ONLY LOOKS. It changes nothing, deletes nothing and sends nothing anywhere.
# It writes one text file to your Desktop. Drop that file on the malpeel page to read the results.
# The file lists program names, folders and your user name, so treat it as private.
#
# To run: right-click this file, then "Run with PowerShell". Running as administrator sees more.

$ErrorActionPreference = 'SilentlyContinue'
$rows = New-Object System.Collections.Generic.List[string]
function Row { $rows.Add((($args | ForEach-Object { ("$_" -replace '[\t\r\n]+', ' ').Trim() }) -join "`t")) }
function FileFrom([string]$cmd) {
    $c = [Environment]::ExpandEnvironmentVariables($cmd).Trim()
    if ($c -match '^"([^"]+)"') { return $Matches[1] }
    if ($c -match '^(.+?\.(?:exe|dll|sys|scr|com|bat|cmd|ps1|vbs|js))(?:\s|$|,)') { return $Matches[1] }
    return ($c -split ' ')[0]
}
$seen = @{}
function About([string]$path) {
    if (-not $path) { return @('', '') }
    if ($path -notmatch '[\\/]') { $g = Get-Command $path -CommandType Application | Select-Object -First 1; if ($g) { $path = $g.Source } }
    if ($seen.ContainsKey($path)) { return $seen[$path] }
    $r = @('missing', '')
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        $s = Get-AuthenticodeSignature -LiteralPath $path
        $who = if ($s.SignerCertificate) { ($s.SignerCertificate.Subject -split ',')[0] -replace '^CN=', '' } else { '' }
        $r = @((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLower(), "$($s.Status) $who")
    }
    $seen[$path] = $r
    return $r
}
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Host 'Looking around. This takes a minute or two...'
Row 'MALPEEL-CHECKUP' '1' 'windows'
Row 'info' 'system' (Get-CimInstance Win32_OperatingSystem).Caption
Row 'info' 'when' (Get-Date -Format s)
Row 'info' 'admin' $admin

# Startup entries
foreach ($hive in 'HKLM:', 'HKCU:') {
    foreach ($k in 'Software\Microsoft\Windows\CurrentVersion\Run', 'Software\Microsoft\Windows\CurrentVersion\RunOnce', 'Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run') {
        $item = Get-Item "$hive\$k"
        if ($item) { foreach ($n in $item.GetValueNames()) { $c = "$($item.GetValue($n))"; $p = FileFrom $c; $a = About $p; Row 'startup' "$hive $n" $c $p $a[0] $a[1] } }
    }
}
$shell = New-Object -ComObject WScript.Shell
foreach ($d in [Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup')) {
    Get-ChildItem -LiteralPath $d -File -Force | Where-Object Name -ne 'desktop.ini' | ForEach-Object {
        $c = $_.FullName; $p = $c
        if ($_.Extension -eq '.lnk') { $l = $shell.CreateShortcut($_.FullName); $p = $l.TargetPath; $c = "$p $($l.Arguments)" }
        $a = About $p; Row 'startup' "Startup folder $($_.Name)" $c $p $a[0] $a[1]
    }
}
$w = Get-ItemProperty 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon'
Row 'winlogon' 'Shell' $w.Shell
Row 'winlogon' 'Userinit' $w.Userinit
Get-ChildItem 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' | ForEach-Object { $d = $_.GetValue('Debugger'); if ($d) { Row 'hijack' $_.PSChildName $d } }
Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer | ForEach-Object { Row 'wmi' $_.Name "$($_.CommandLineTemplate) $($_.ExecutablePath)" }

# Scheduled tasks and services that are not part of Windows
Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } | ForEach-Object {
    $t = $_; foreach ($x in $t.Actions) { if ($x.Execute) { $p = FileFrom $x.Execute; $a = About $p; Row 'task' "$($t.TaskPath)$($t.TaskName)" "$($x.Execute) $($x.Arguments)" $p $a[0] $a[1] } }
}
Get-CimInstance Win32_Service | Where-Object { $_.PathName -and $_.PathName -notmatch '(?i)\\Windows\\(System32|SysWOW64|servicing|Microsoft\.NET)\\' } | ForEach-Object { $p = FileFrom $_.PathName; $a = About $p; Row 'service' $_.Name $_.PathName $p $a[0] $a[1] }

# Drivers that are loaded (compared with a list of drivers attackers abuse)
Get-CimInstance Win32_SystemDriver | Where-Object State -eq 'Running' | ForEach-Object {
    $p = $_.PathName -replace '^\\\?\?\\', '' -replace '^\\SystemRoot', $env:SystemRoot
    if ($p -and (Test-Path -LiteralPath $p)) { Row 'driver' $_.Name $p (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLower() }
}

# Running programs and who they are talking to
$names = @{}
Get-CimInstance Win32_Process | ForEach-Object {
    $names[[int]$_.ProcessId] = $_.Name
    if ($_.ExecutablePath -and $_.ExecutablePath -notmatch '(?i)^C:\\Windows\\(System32|SysWOW64|WinSxS|SystemApps|ImmersiveControlPanel)\\') { $a = About $_.ExecutablePath; Row 'process' $_.Name $_.CommandLine $_.ExecutablePath $a[0] $a[1] }
    elseif ($_.Name -match '(?i)^(powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32)\.exe$') { Row 'process' $_.Name $_.CommandLine $_.ExecutablePath '' 'Valid Microsoft Windows' }
}
Get-NetTCPConnection -State Established | Where-Object { $_.RemoteAddress -notmatch '^(127\.|::1|0\.)' } | Sort-Object RemoteAddress, RemotePort, OwningProcess -Unique | ForEach-Object { Row 'connection' $names[[int]$_.OwningProcess] $_.RemoteAddress $_.RemotePort }

# Security settings
$m = Get-MpComputerStatus
Row 'defender' 'real-time protection' $m.RealTimeProtectionEnabled
Row 'defender' 'tamper protection' $m.IsTamperProtected
Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct | ForEach-Object { Row 'antivirus' $_.displayName }
$mp = Get-MpPreference
foreach ($x in @($mp.ExclusionPath) + @($mp.ExclusionProcess) + @($mp.ExclusionExtension)) { if ($x) { Row 'exclusion' $x } }
Get-MpThreatDetection | Sort-Object InitialDetectionTime -Descending | Select-Object -First 20 | ForEach-Object { $id = $_.ThreatID; Row 'detected' (Get-MpThreat | Where-Object ThreatID -eq $id | Select-Object -First 1).ThreatName ($_.Resources -join ' ') $_.InitialDetectionTime }
$u = Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System'
Row 'setting' 'UAC' $u.EnableLUA
$i = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
if ($i.ProxyEnable -eq 1) { Row 'setting' 'proxy' $i.ProxyServer }
if ($i.AutoConfigURL) { Row 'setting' 'proxy script' $i.AutoConfigURL }
Get-Content "$env:SystemRoot\System32\drivers\etc\hosts" | Where-Object { $_ -match '^\s*[0-9a-fA-F:]' } | Select-Object -First 200 | ForEach-Object { Row 'hosts' $_ }
foreach ($b in 'Google\Chrome', 'Microsoft\Edge', 'BraveSoftware\Brave') { foreach ($h in 'HKLM:', 'HKCU:') { $f = Get-Item "$h\Software\Policies\$b\ExtensionInstallForcelist"; if ($f) { foreach ($n in $f.GetValueNames()) { Row 'forced extension' $b $f.GetValue($n) } } } }

# Traces left by malware malpeel knows
foreach ($p in "$env:ProgramData\Windows\Microsoft\RuntimeBroker.exe", "$env:ProgramData\Windows\Microsoft") { if (Test-Path -LiteralPath $p) { Row 'trace' 'path' $p } }
foreach ($k in 'HKCU:\Software\WinRAR\Libs', 'HKCU:\Software\Microsoft\EventSystem') { $g = Get-Item $k; if ($g) { Row 'trace' 'registry' $k (@($g.GetValueNames()) -join ',') } }
foreach ($n in 'Global\RuntimeBrokerAds', 'Global\StealerLib') { $mx = $null; if ([Threading.Mutex]::TryOpenExisting($n, [ref]$mx)) { Row 'trace' 'mutex' $n; $mx.Dispose() } }

Row 'end'
$out = Join-Path ([Environment]::GetFolderPath('Desktop')) 'malpeel-checkup.txt'
[IO.File]::WriteAllLines($out, $rows, (New-Object Text.UTF8Encoding $false))
Write-Host "Done. Saved to $out"
Write-Host 'Drop that file on the malpeel page to read the results.'
if ($Host.Name -eq 'ConsoleHost') { Read-Host 'Press Enter to close' | Out-Null }
