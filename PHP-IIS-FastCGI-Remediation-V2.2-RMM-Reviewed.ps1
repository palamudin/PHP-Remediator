# PHP FastCGI remediation V2.2-RMM-reviewed (transaction repair) | Zero-input RMM pilot | Pinned 17 December 2026 Windows release.
# Native Windows PowerShell 2+; feature detection chooses modern APIs or legacy-compatible fallbacks.
# CW RMM: ONE stdout line per completed invocation. Add Set Custom Field -> PHP Remediation Status -> %output%.
# All outcomes intentionally exit 0 so the next CW block can run. Status text is the remediation result.
# Zero-input dumb-smart flow:
# - Auto-heals interrupted cutovers on next run and quarantines failed targets to prevent RMM reboot/retry loops.
# - Discovers central IIS PHP FastCGI mappings without path input. Unknown/vendor ownership is blocked.
# - Preserves original runtime; not a full disk cleanup or fleet compliance certification.
# - Preflights verified new CGI/package extension loading and checks each affected active PHP app/pool.
# - Local token-gated temporary PHP canaries confirm the live INI, PHP version and extension set.
# - Also compares existing default entrypoint HTTP behavior; not proof of all application functions.
# - Canary files are tracked, short-lived, and removed after requests or on the next run.
# - Per-run structured CSV events in the protected reports directory; RMM output unchanged.
# - Pilot fix 1: WMIC quoting and read-only schtasks XML fallback for protected task files.
# - Fail closed for unsafe/ambiguous sites. Old runtime binaries remain on disk for rollback.
$Mode = 'Remediate'                 # Default: unattended RMM remediation; local alternatives: Audit | Status | Recover
$PackageDirectory = ''              # Optional local official pinned ZIP folder; blank = HTTPS download
$ClearQuarantine = $false           # Leave false for unattended RMM execution
$ShowProgress = $false              # Set true only for local interactive logs; RMM expects a single stdout line
$MaxRunSeconds = 8500                 # RMM timeout 10000; leave recovery margin
$ConfigWalkSeconds = 600
$MaxConfigDirectories = 150000
$FieldLimit = 240
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$Timer = [Diagnostics.Stopwatch]::StartNew()
$script:StatusLine = 'NOT STARTED'
$script:Phase = 'START'
$script:CutoverStarted = $false
$script:Recovering = $false
$script:RecoveryTimer = $null
$script:Root = $null
$script:RuntimeRoot = $null
$script:Journal = $null
$script:JournalRead = $false
$script:JournalWriteFailed = $false
$script:Log = $null
$script:Lock = $null
$script:LockPath = $null
$script:QuarantinePath = $null
$script:Tx = ''
$script:PlanDir = $null
$script:Config = $null
$script:AppCmd = $null
$script:RunReport = $null
$script:ReportFailed = $false
$script:ReportLines = $null
$script:ReportContext = @{}
$script:ReportMappings = @{}
$script:ReportRunId = [Guid]::NewGuid().ToString('N')

# SHA256 values published by php.net for the 17-Dec-2026 Windows NTS ZIPs.
$Packages = @{
    '8.2|x64' = @('8.2.37','vs16','bd1a97d7330c7d4561a20cd632b8b52241570d63e191015451549062f724d4e7')
    '8.2|x86' = @('8.2.37','vs16','825052dd937bc4fed0b63fc5ad65d1c43943e2cb29fde6106e06d513459b9a3c')
    '8.3|x64' = @('8.3.38','vs16','609140c75d5a7af995ab350be3f5a0013940b9c36bfb5d7396ce11c94a50ca03')
    '8.3|x86' = @('8.3.38','vs16','2bc63ab4a6aed38759c4dcbac21fdf49bab859a196466dc8766189ef08cac121')
    '8.4|x64' = @('8.4.29','vs17','ed349675f2a8d34dd19867285465ee594e24157c4969c1fe7538366892f0eaa6')
    '8.4|x86' = @('8.4.29','vs17','a286c87b90138895535325dd35a9d4fbbf36662907a0e569907c9c524cd9b519')
    '8.5|x64' = @('8.5.14','vs17','4cebe0d74f4945e2713062466d5d7cd32c50868ea38bc5606fe95360d582d8ae')
    '8.5|x86' = @('8.5.14','vs17','e3a558432199aa332c4f0c70d0747ad8ac55793f1e6b5ae0db86174c96786f5c')
    '8.6|x64' = @('8.6.1','vs18','48dc7691fd204713785e348f1556abf799524ef53694d5b237de388342dbe397')
    '8.6|x86' = @('8.6.1','vs18','be5795faf1979893df5de2a19ffab71dc0ee6ec34aad37e2738c9a823196428f')
}

function Enable-ModernTls {
    # Old CLR may not support TLS 1.2; the pinned HTTPS-only native curl fallback is then attempted.
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]3072
}

function Resolve-LocalPath([string]$Value) {
    if (-not $Value) { return $null }
    try {
        $p = [Environment]::ExpandEnvironmentVariables($Value.Trim().Trim('"'))
        if ($p -notmatch '^[A-Za-z]:[\\/]' -or $p.Substring(2) -match '[:*?"<>|]') { return $null }
        $full = [IO.Path]::GetFullPath($p.Replace('/','\'))
        $root = [IO.Path]::GetPathRoot($full)
        if ($full.Length -gt $root.Length) { $full = $full.TrimEnd('\') }
        return $full
    } catch { return $null }
}

function Test-SafePath([string]$Path,[bool]$Directory) {
    try {
        $p = Resolve-LocalPath $Path
        if (-not $p) { return $false }
        $root = [IO.Path]::GetPathRoot($p)
        $drive = New-Object IO.DriveInfo($root)
        if ($drive.DriveType -ne [IO.DriveType]::Fixed -or -not $drive.IsReady) { return $false }
        $current = $root
        $parts = @($p.Substring($root.Length) -split '\\' | Where-Object { $_ })
        for ($i=0; $i -lt $parts.Count; $i++) {
            $current = Join-Path $current $parts[$i]
            $attr = [IO.File]::GetAttributes($current)
            if ($attr -band [IO.FileAttributes]::ReparsePoint) { return $false }
            $isDir = [bool]($attr -band [IO.FileAttributes]::Directory)
            if ($i -lt ($parts.Count-1) -and -not $isDir) { return $false }
            if ($i -eq ($parts.Count-1) -and $isDir -ne $Directory) { return $false }
        }
        if ($parts.Count -eq 0) { return $Directory }
        return $true
    } catch { return $false }
}

function Get-Sha256([string]$Path) {
    Assert-RunBudget
    $stream = [IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','').ToLowerInvariant() }
    finally { $stream.Close(); $sha.Clear() }
}

function Read-SafeXml([string]$Text) {
    $settings = New-Object Xml.XmlReaderSettings
    try { $settings.XmlResolver = $null } catch {}
    try { $settings.DtdProcessing = 'Prohibit' } catch { $settings.ProhibitDtd = $true }
    $sr = New-Object IO.StringReader($Text)
    $reader = [Xml.XmlReader]::Create($sr,$settings)
    try {
        $doc = New-Object Xml.XmlDocument
        $doc.PreserveWhitespace = $true
        $doc.XmlResolver = $null
        $doc.Load($reader)
        return ,$doc
    } finally { $reader.Close(); $sr.Close() }
}

function Read-IISXml([string]$Path) {
    if (-not (Test-SafePath $Path $false)) { throw "Unsafe or missing configuration: $Path" }
    return ,(Read-SafeXml ([IO.File]::ReadAllText($Path)))
}

function Get-PEArchitecture([string]$Path) {
    if (-not (Test-SafePath $Path $false)) { return 'UNKNOWN' }
    $stream = $null; $reader = $null
    try {
        $stream = [IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
        $reader = New-Object IO.BinaryReader($stream)
        if ($stream.Length -lt 64 -or $reader.ReadUInt16() -ne 0x5A4D) { return 'UNKNOWN' }
        $stream.Position = 0x3C; $offset = $reader.ReadUInt32()
        if ($offset -gt ($stream.Length - 6)) { return 'UNKNOWN' }
        $stream.Position = $offset
        if ($reader.ReadUInt32() -ne 0x4550) { return 'UNKNOWN' }
        switch ($reader.ReadUInt16()) { 0x014c { return 'x86' }; 0x8664 { return 'x64' }; default { return 'UNKNOWN' } }
    } catch { return 'UNKNOWN' }
    finally { if ($reader) { $reader.Close() } elseif ($stream) { $stream.Close() } }
}

function Get-RuntimeVersion([string]$Path) {
    if (-not (Test-SafePath $Path $false)) { return $null }
    $v = [Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
    $s = $v.ProductVersion; if (-not $s) { $s = $v.FileVersion }
    if ($s -and $s.Trim() -match '^(\d+\.\d+\.\d+)(?:\.0+)?$') { return $Matches[1] }
    return $null
}

function Test-AsyncCaptureAvailable {
    return (@([IO.StreamReader].GetMethods() | Where-Object { $_.Name -eq 'ReadToEndAsync' -and $_.GetParameters().Length -eq 0 }).Count -gt 0)
}

function Initialize-LegacyCapture {
    if ('RmmPhpProcCaptureV22' -as [type]) { return $true }
    if (-not $script:Root -or -not (Test-SafePath $script:Root $true)) { return $false }
    try {
        $src = @'
using System;
using System.Collections;
using System.Diagnostics;
using System.Text;
using System.Threading;
public static class RmmPhpProcCaptureV22 {
    public static object[] Run(string exe, string args, string dir, IDictionary env, int seconds, int maxChars) {
        ProcessStartInfo psi = new ProcessStartInfo();
        psi.FileName = exe;
        psi.Arguments = args;
        psi.WorkingDirectory = dir;
        psi.UseShellExecute = false;
        psi.CreateNoWindow = true;
        psi.RedirectStandardOutput = true;
        psi.RedirectStandardError = true;
        if (env != null) {
            foreach (DictionaryEntry de in env) {
                psi.EnvironmentVariables[Convert.ToString(de.Key)] = Convert.ToString(de.Value);
            }
        }
        StringBuilder sbOut = new StringBuilder();
        StringBuilder sbErr = new StringBuilder();
        bool overflow = false;
        ManualResetEvent outDone = new ManualResetEvent(false);
        ManualResetEvent errDone = new ManualResetEvent(false);
        using (Process p = new Process()) {
            p.StartInfo = psi;
            p.OutputDataReceived += delegate(object s, DataReceivedEventArgs e) {
                if (e.Data == null) { outDone.Set(); return; }
                lock (sbOut) {
                    if (sbOut.Length + e.Data.Length + 2 > maxChars) { overflow = true; }
                    else { if (sbOut.Length > 0) sbOut.Append("\r\n"); sbOut.Append(e.Data); }
                }
            };
            p.ErrorDataReceived += delegate(object s, DataReceivedEventArgs e) {
                if (e.Data == null) { errDone.Set(); return; }
                lock (sbErr) {
                    if (sbErr.Length + e.Data.Length + 2 > maxChars) { overflow = true; }
                    else { if (sbErr.Length > 0) sbErr.Append("\r\n"); sbErr.Append(e.Data); }
                }
            };
            p.Start();
            p.BeginOutputReadLine();
            p.BeginErrorReadLine();
            if (!p.WaitForExit(seconds * 1000)) {
                try { p.Kill(); p.WaitForExit(5000); } catch {}
                throw new TimeoutException("Native command timeout: " + System.IO.Path.GetFileName(exe));
            }
            if (!outDone.WaitOne(5000, false) || !errDone.WaitOne(5000, false)) {
                throw new InvalidOperationException("Native output pipe did not close");
            }
            p.WaitForExit();
            if (overflow) throw new InvalidOperationException("Native output exceeds safety limit");
            return new object[] { p.ExitCode, sbOut.ToString(), sbErr.ToString() };
        }
    }
}
'@
        $savedTemp = [Environment]::GetEnvironmentVariable('TEMP','Process')
        $savedTmp = [Environment]::GetEnvironmentVariable('TMP','Process')
        try {
            [Environment]::SetEnvironmentVariable('TEMP',$script:Root,'Process')
            [Environment]::SetEnvironmentVariable('TMP',$script:Root,'Process')
            [void](Add-Type -TypeDefinition $src -Language CSharp -ErrorAction Stop)
        } finally {
            [Environment]::SetEnvironmentVariable('TEMP',$savedTemp,'Process')
            [Environment]::SetEnvironmentVariable('TMP',$savedTmp,'Process')
        }
    } catch { Write-Detail 'Legacy C# process capture unavailable; falling back to redirected file capture' }
    return [bool]('RmmPhpProcCaptureV22' -as [type])
}

function Read-CapturedText([string]$Path) {
    if (-not [IO.File]::Exists($Path)) { return '' }
    if ((New-Object IO.FileInfo($Path)).Length -gt 16MB) { throw 'Native output exceeds safety limit' }
    return [IO.File]::ReadAllText($Path)
}

function Invoke-CapturedProcess([string]$Exe,[string]$ArgumentString,[string]$Directory,$Environment,[int]$Seconds) {
    Assert-RunBudget
    if (Test-AsyncCaptureAvailable) {
        $psi = New-Object Diagnostics.ProcessStartInfo
        $psi.FileName = $Exe; $psi.Arguments = $ArgumentString; $psi.WorkingDirectory = $Directory
        $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
        $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
        if ($Environment) { foreach ($key in $Environment.Keys) { $psi.EnvironmentVariables[[string]$key] = [string]$Environment[$key] } }
        $proc = [Diagnostics.Process]::Start($psi)
        try {
            $out = $proc.StandardOutput.ReadToEndAsync(); $err = $proc.StandardError.ReadToEndAsync()
            if (-not $proc.WaitForExit($Seconds*1000)) {
                try { $proc.Kill(); [void]$proc.WaitForExit(5000) } catch {}
                throw ("Native command timeout: "+[IO.Path]::GetFileName($Exe))
            }
            if (-not $out.Wait(5000) -or -not $err.Wait(5000)) { throw 'Native output pipe did not close' }
            if ($out.Result.Length -gt 16777216 -or $err.Result.Length -gt 16777216) { throw 'Native output exceeds safety limit' }
            return (New-Object PSObject -Property @{ExitCode=$proc.ExitCode; StdOut=$out.Result; StdErr=$err.Result})
        } finally { $proc.Dispose() }
    }
    if (Initialize-LegacyCapture) {
        $res = [RmmPhpProcCaptureV22]::Run($Exe,$ArgumentString,$Directory,$Environment,$Seconds,16777216)
        return (New-Object PSObject -Property @{ExitCode=[int]$res[0]; StdOut=[string]$res[1]; StdErr=[string]$res[2]})
    }
    if (-not $script:Root -or -not (Test-SafePath $script:Root $true)) { throw 'Protected native-capture directory unavailable' }
    $id = [Guid]::NewGuid().ToString('N')
    $outPath = Join-Path $script:Root ('capture-'+$id+'.out')
    $errPath = Join-Path $script:Root ('capture-'+$id+'.err')
    $saved = @{}; $proc = $null
    try {
        try {
            if ($Environment) {
                foreach ($key in $Environment.Keys) {
                    $saved[$key] = [Environment]::GetEnvironmentVariable([string]$key,'Process')
                    [Environment]::SetEnvironmentVariable([string]$key,[string]$Environment[$key],'Process')
                }
            }
            $proc = Start-Process -FilePath $Exe -ArgumentList $ArgumentString -WorkingDirectory $Directory -RedirectStandardOutput $outPath -RedirectStandardError $errPath -WindowStyle Hidden -PassThru -ErrorAction Stop
            try { $null = $proc.Handle } catch {}
        } finally {
            foreach ($key in $saved.Keys) { [Environment]::SetEnvironmentVariable([string]$key,$saved[$key],'Process') }
        }
        if (-not $proc) { throw 'Legacy native process failed to launch' }
        if (-not $proc.WaitForExit($Seconds*1000)) {
            try { $proc.Kill(); [void]$proc.WaitForExit(5000) } catch {}
            throw ("Native command timeout: "+[IO.Path]::GetFileName($Exe))
        }
        $code = $proc.ExitCode
        if ($null -eq $code) { throw "Legacy command exit code unavailable" }
        $stable = 0; $previous = ''; $watch = [Diagnostics.Stopwatch]::StartNew()
        do {
            if ([IO.File]::Exists($outPath) -and [IO.File]::Exists($errPath)) {
                $sizes = [string]((New-Object IO.FileInfo($outPath)).Length) + '|' + [string]((New-Object IO.FileInfo($errPath)).Length)
                if ($sizes -eq $previous) { $stable++ } else { $stable=0; $previous=$sizes }
                if ($stable -ge 2) { break }
            }
            Start-Sleep -Milliseconds 100
        } while ($watch.Elapsed.TotalSeconds -lt 5)
        if ($stable -lt 2) { throw "Legacy command output did not settle" }
        return (New-Object PSObject -Property @{ExitCode=$code; StdOut=(Read-CapturedText $outPath); StdErr=(Read-CapturedText $errPath)})
    } finally {
        if ($proc) { $proc.Dispose() }
        foreach ($f in @($outPath,$errPath)) {
            try { if ([IO.File]::Exists($f)) { [IO.File]::Delete($f) } } catch { Write-Detail 'Protected native-capture file retained for review' }
        }
    }
}

function Invoke-NativeCommand([string]$Exe,[string[]]$Parameters,[int]$Seconds) {
    $quoted = @()
    foreach ($param in $Parameters) {
        if ($param -match '["\r\n]' -or $param.EndsWith('\')) { throw 'Unsafe native command argument' }
        # WMIC parses comma-separated property lists and switches differently from AppCmd.
        # Schtasks switches are also passed exactly as their documented command syntax.
        $exeName = [IO.Path]::GetFileName($Exe)
        if (($exeName -ieq 'wmic.exe' -and $param -match '^[A-Za-z0-9_,/]+$') -or
            ($exeName -ieq 'schtasks.exe' -and $param -match '^/(?:Query|TN|XML)$')) {
            $quoted += $param
        } else {
            $quoted += ('"'+$param+'"')
        }
    }
    $exePath = $Exe
    if (-not [IO.Path]::IsPathRooted($exePath)) {
        $command = Get-Command $Exe -ErrorAction Stop
        $exePath = $command.Definition
    }
    $result = Invoke-CapturedProcess $exePath ($quoted -join ' ') ([IO.Path]::GetDirectoryName($exePath)) $null $Seconds
    if ($result.ExitCode -ne 0) {
        Write-Detail ("Native diagnostic: "+$result.StdErr+" | "+$result.StdOut)
        throw ("Native command failed: "+[IO.Path]::GetFileName($Exe)+" "+$Parameters[0]+" | exit "+$result.ExitCode+" | see Remediation.log")
    }
    return $result.StdOut
}

function Invoke-AppCmd([string[]]$Arguments) {
    return (Invoke-NativeCommand $script:AppCmd $Arguments 60)
}

function Get-ProcessorPath([string]$Processor) {
    $parts = $Processor -split '\|',2
    return (Resolve-LocalPath $parts[0])
}

function Test-FastHandler($Node,[string]$Path) {
    return ($Node.GetAttribute('modules') -match '(?:^|,)\s*FastCgiModule\s*(?:,|$)' -and
            (Get-ProcessorPath ($Node.GetAttribute('scriptProcessor'))) -ieq $Path)
}

function Get-SiteStateMap($Doc) {
    $states = @{}
    foreach ($site in $Doc.SelectNodes('/configuration/system.applicationHost/sites/site')) {
        $sName = $site.GetAttribute('name')
        try { $states[$sName] = (Invoke-AppCmd @('list','site',$sName,'/text:state')).Trim() }
        catch { throw "Unable to determine IIS site state: $sName" }
    }
    return ,$states
}

function Get-IISApplications($Doc) {
    $siteStates = Get-SiteStateMap $Doc
    foreach ($site in $Doc.SelectNodes('/configuration/system.applicationHost/sites/site')) {
        $sName = $site.GetAttribute('name')
        $sState = $siteStates[$sName]
        foreach ($app in $site.SelectNodes('application')) {
            $appPath = $app.GetAttribute('path')
            $name = $sName + $appPath
            $pool = (Invoke-AppCmd @('list','app',$name,'/text:applicationPool')).Trim()
            if (-not $pool -or $pool.Contains("`n")) { throw "Cannot resolve exact application pool for $name" }
            $rootVdir = $app.SelectSingleNode('virtualDirectory[@path="/"]')
            $rootPhys = $null
            if ($rootVdir) { $rootPhys = Resolve-LocalPath ($rootVdir.GetAttribute('physicalPath')) }
            New-Object PSObject -Property @{
                Name=$name; SiteName=$sName; SiteState=$sState; AppPath=$appPath
                Pool=$pool; Site=$site; Application=$app; PhysicalRoot=$rootPhys
            }
        }
    }
}

function Get-AffectedApplications($Apps,[string]$PhpPath) {
    foreach ($app in $Apps) {
        $text = Invoke-AppCmd @('list','config',$app.Name,'/section:system.webServer/handlers','/config:*')
        $xml = Read-SafeXml $text
        foreach ($handler in $xml.SelectNodes('//handlers/add[@scriptProcessor]')) {
            if (Test-FastHandler $handler $PhpPath) { $app; break }
        }
    }
}

function Test-AppHasPhpContent($App) {
    # Fast bounded check of this application's own virtual directories (excluding nested child application roots).
    $excluded = @{}
    $myPath = $App.AppPath.TrimEnd('/')
    foreach ($sibling in $App.Site.SelectNodes('application')) {
        $sibPath = $sibling.GetAttribute('path').TrimEnd('/')
        if ($sibPath.Length -gt $myPath.Length -and ($myPath -eq '' -or $sibPath.StartsWith($myPath+'/',[StringComparison]::OrdinalIgnoreCase))) {
            foreach ($sv in $sibling.SelectNodes('virtualDirectory')) {
                $sp = Resolve-LocalPath ($sv.GetAttribute('physicalPath'))
                if ($sp) { $excluded[$sp] = $true }
            }
        }
    }
    $stack = New-Object System.Collections.Stack
    $seen = @{}
    foreach ($vdir in $App.Application.SelectNodes('virtualDirectory')) {
        $vp = Resolve-LocalPath ($vdir.GetAttribute('physicalPath'))
        if (-not $vp -or -not (Test-SafePath $vp $true)) { throw "PHP content root unavailable: $($App.Name)" }
        $stack.Push($vp)
    }
    $scanned = 0
    while ($stack.Count -gt 0 -and $scanned -lt 25000) {
        Assert-RunBudget
        $dir = [string]$stack.Pop()
        if ($seen.ContainsKey($dir) -or $excluded.ContainsKey($dir)) { continue }
        $seen[$dir] = $true; $scanned++
        if (-not (Test-SafePath $dir $true)) { throw "PHP content path unsafe: $dir" }
        try {
            if (@([IO.Directory]::GetFiles($dir,'*.php')).Count -gt 0) { return $true }
            foreach ($child in [IO.Directory]::GetDirectories($dir)) {
                if ([IO.File]::GetAttributes($child) -band [IO.FileAttributes]::ReparsePoint) { throw "Linked PHP content directory: $child" }
                $stack.Push($child)
            }
        } catch { throw "PHP content discovery incomplete: $dir | $($_.Exception.Message)" }
    }
    if ($stack.Count -gt 0) { throw "PHP content discovery limit reached: $($App.Name)" }
    return $false
}

function Test-ServiceOrTaskConsumers([string]$Directory) {
    $prefix = $Directory.TrimEnd('\') + '\'
    $bare = $Directory.TrimEnd('\')
    $serviceHit = $false; $taskHit = $false; $complete = $true
    try {
        $services = @(Get-Win32Rows 'Win32_Service' 'service' @('Name','PathName'))
        foreach ($svc in $services) {
            if ($svc.PathName -and ($svc.PathName.IndexOf($prefix,[StringComparison]::OrdinalIgnoreCase) -ge 0 -or
                $svc.PathName -match ('(?i)(?:^|["\s])' + [regex]::Escape($bare) + '(?:["\s]|$)'))) {
                $serviceHit = $true; Write-Detail "Service consumer detected: $($svc.Name) -> $($svc.PathName)"; break
            }
        }
    } catch { $complete = $false; Write-Detail "Service consumer query failed: $($_.Exception.Message)" }
    $tasksRoot = Join-Path $env:windir 'System32\Tasks'
    $schtasks = Join-Path $env:windir 'System32\schtasks.exe'
    if (Test-SafePath $tasksRoot $true) {
        $tStack = New-Object System.Collections.Stack
        $tStack.Push($tasksRoot); $tCount = 0
        while ($tStack.Count -gt 0 -and $tCount -lt 5000 -and -not $taskHit) {
            Assert-RunBudget
            $td = [string]$tStack.Pop(); $tCount++
            try {
                foreach ($tf in [IO.Directory]::GetFiles($td)) {
                    if (-not (Test-SafePath $tf $false)) {
                        $complete = $false; Write-Detail "Scheduled task path unsafe or unavailable: $tf"; continue
                    }
                    $taskText = ''
                    try {
                        if ((New-Object IO.FileInfo($tf)).Length -gt 2MB) {
                            $complete = $false; Write-Detail "Scheduled task exceeds discovery size limit: $tf"; continue
                        }
                        $raw = [IO.File]::ReadAllText($tf)
                    } catch {
                        # Protected Windows task files may deny direct reads even to elevated admins.
                        # Query the same task through Task Scheduler without changing its permissions.
                        $taskName = $tf.Substring($tasksRoot.Length)
                        try {
                            if ($taskName -notmatch '^\\[^\\]' -or -not (Test-SafePath $schtasks $false)) {
                                throw 'Scheduled task query path or executable unavailable'
                            }
                            $raw = Invoke-NativeCommand $schtasks @('/Query','/TN',$taskName,'/XML') 30
                            if (-not $raw -or $raw.Length -gt 2MB) { throw 'Empty or oversized task XML' }
                            $taskXml = Read-SafeXml ($raw.Trim().TrimStart([char]0xfeff))
                            if ($taskXml.DocumentElement.LocalName -ne 'Task' -or
                                $taskXml.DocumentElement.NamespaceURI -ne 'http://schemas.microsoft.com/windows/2004/02/mit/task') {
                                throw 'Unexpected scheduled task XML'
                            }
                            $taskText = $taskXml.DocumentElement.InnerText
                            Write-Detail "Scheduled task API fallback succeeded: $taskName"
                        } catch {
                            $complete = $false
                            Write-Detail "Scheduled task API query failed: $taskName | $($_.Exception.Message)"
                            continue
                        }
                    }
                    if ($raw.IndexOf($bare,[StringComparison]::OrdinalIgnoreCase) -ge 0 -or
                        ($taskText -and $taskText.IndexOf($bare,[StringComparison]::OrdinalIgnoreCase) -ge 0)) {
                        $taskHit = $true; Write-Detail "Scheduled task CLI reference noted (legacy directory retained): $tf"; break
                    }
                }
                foreach ($tc in [IO.Directory]::GetDirectories($td)) {
                    if ([IO.File]::GetAttributes($tc) -band [IO.FileAttributes]::ReparsePoint) {
                        $complete = $false; Write-Detail "Scheduled task directory is a reparse point: $tc"; continue
                    }
                    $tStack.Push($tc)
                }
            } catch {
                $complete = $false; Write-Detail "Scheduled task scan failed at $td | $($_.Exception.Message)"
            }
        }
        if ($tStack.Count -gt 0 -and -not $taskHit) {
            $complete = $false; Write-Detail 'Scheduled task directory discovery limit reached'
        }
    } else { $complete = $false; Write-Detail 'Scheduled task root unavailable or unsafe' }
    return (New-Object PSObject -Property @{HasService=$serviceHit; HasScheduledTask=$taskHit; Complete=$complete})
}

function Get-OwnerHint([string]$Directory) {
    if ($script:RuntimeRoot -and $Directory.StartsWith(($script:RuntimeRoot.TrimEnd('\')+'\'),[StringComparison]::OrdinalIgnoreCase)) {
        return 'RMM MANAGED STANDALONE'
    }
    if ($Directory -match '(?i)\b(?:hewlett[- ]packard|papercut|plesk|solidcp|websitepanel|smartermail|smartertrack|manageengine|prtg|solarwinds|zabbix|cacti)\b|\\(?:hp|hpe|hp inc\.?|canon|ricoh|xerox|kyocera|lexmark|brother|xampp|wamp(?:32|64)?|laragon|easyphp[^\\]*|mamp|ampstack[^\\]*|bitnami[^\\]*|plesk[^\\]*|chocolatey|scoop|winget|backup|backups|archive|rollback|temp)(?:\\|$)') {
        return 'VENDOR/STACK/PACKAGE PATH'
    }
    $consumers = Test-ServiceOrTaskConsumers $Directory
    if ($consumers.HasService) { return 'WINDOWS SERVICE CONSUMER' }
    if (-not $consumers.Complete) { return 'CONSUMER DISCOVERY INCOMPLETE' }
    # Discover registered products from both architecture views, including non-obvious vendor directories.
    $registeredPhp = $false
    try {
        foreach ($key in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')) {
            if (-not (Test-Path -LiteralPath $key)) { continue }
            foreach ($entry in @(Get-ChildItem -LiteralPath $key -ErrorAction Stop)) {
                $props = Get-ItemProperty -LiteralPath $entry.PSPath -ErrorAction Stop
                $installRoot = Resolve-LocalPath ([string]$props.InstallLocation)
                if (-not $installRoot -or $installRoot -ieq [IO.Path]::GetPathRoot($installRoot)) { continue }
                if ($Directory -ieq $installRoot -or $Directory.StartsWith(($installRoot.TrimEnd('\')+'\'),[StringComparison]::OrdinalIgnoreCase)) {
                    if ([string]$props.DisplayName -notmatch '^PHP(?:\s+\d|\s*\(|$)') { return 'REGISTERED APPLICATION BUNDLE' }
                    $registeredPhp = $true
                }
            }
        }
    } catch { return 'OWNERSHIP DISCOVERY INCOMPLETE' }
    $report = Join-Path (Join-Path (Join-Path ($env:SystemDrive + '\') 'Temp') 'PHPInvestigationSummary') 'Expanded Report.csv'
    if (Test-SafePath $report $false) {
        try {
            # Use -Path (no wildcards in $report) for Windows PowerShell 2.0 compatibility.
            $rows = @(Import-Csv -Path $report | Where-Object { (Resolve-LocalPath $_.Directory) -ieq $Directory })
            foreach ($row in $rows) {
                if ($row.Ownership -match 'BUNDLE|APPLICATION LOCAL|PACKAGE MANAGER|MULTIPLE REGISTERED|BACKUP|USER OR LOCAL') { return 'VENDOR/STACK/PACKAGE PATH' }
                if ($row.MixedVersions -match '^(true|yes|1)$' -or $row.RemediationDirection -match 'mixed|REFRESH INVENTORY') { return 'MIXED/STALE INVENTORY' }
                if ($row.Usage -match 'SERVICE|APACHE') { return 'OTHER CONSUMERS DETECTED' }
            }
            # The report is negative evidence only; a report in Temp is not authorization to change IIS.
        } catch { return 'OWNERSHIP REPORT UNREADABLE' }
    }
    if ($registeredPhp -or $Directory -match '^[A-Za-z]:\\(?:Program Files(?: \(x86\))?\\)?PHP(?:[-_. ]?\d[^\\]*)?(?:\\|$)') {
        if ($consumers.HasScheduledTask) { return 'STANDALONE CANDIDATE (CLI TASK USES LEGACY DIR)' }
        return 'STANDALONE CANDIDATE - DEDICATED PHP DIRECTORY'
    }
    return 'OWNERSHIP NOT VERIFIED'
}

function Get-QuarantineMap {
    $map = @{}
    if ($script:QuarantinePath -and (Test-Path -LiteralPath $script:QuarantinePath)) {
        Assert-ProtectedFile $script:QuarantinePath
        $qx = Read-IISXml $script:QuarantinePath
        if ($qx.DocumentElement.Name -ne 'quarantine') { throw 'Invalid quarantine record' }
        foreach ($item in $qx.SelectNodes('/quarantine/entry')) {
            $k = $item.GetAttribute('key')
            if (-not $k -or $map.ContainsKey($k)) { throw 'Invalid or duplicate quarantine entry' }
            $map[$k] = $item.GetAttribute('reason')
        }
    }
    return ,$map
}

function Add-QuarantineEntry([string]$Target,[string]$PackageVersion,[string]$Reason) {
    if (-not $script:QuarantinePath) { throw "Quarantine path unavailable" }
    try {
        $map = Get-QuarantineMap
        $key = ($Target.ToLowerInvariant() + '|' + $PackageVersion)
        $map[$key] = Short-Status ("TX="+$script:Tx+" "+$Reason)
        $x = New-Object Xml.XmlDocument
        $root = $x.CreateElement('quarantine'); [void]$x.AppendChild($root)
        foreach ($k in $map.Keys) {
            $e = $x.CreateElement('entry')
            $e.SetAttribute('key',[string]$k)
            $e.SetAttribute('reason',[string]$map[$k])
            $e.SetAttribute('utc',[DateTime]::UtcNow.ToString('o'))
            [void]$root.AppendChild($e)
        }
        Write-AtomicText $script:QuarantinePath $x.OuterXml
        Set-TrustedOwner $script:QuarantinePath $false
    } catch { throw "Quarantine persistence failed: $($_.Exception.Message)" }
}

function Get-Candidate($Node,$Quarantine) {
    $path = Resolve-LocalPath ($Node.GetAttribute('fullPath'))
    if (-not $path -or [IO.Path]::GetFileName($path) -ine 'php-cgi.exe') { return }
    $dir = [IO.Path]::GetDirectoryName($path)
    $version = Get-RuntimeVersion $path
    $arch = Get-PEArchitecture $path
    $core8 = Join-Path $dir 'php8.dll'
    $ts8 = [IO.File]::Exists((Join-Path $dir 'php8ts.dll'))
    $legacyCore = ([IO.File]::Exists((Join-Path $dir 'php7.dll')) -or [IO.File]::Exists((Join-Path $dir 'php7ts.dll')) -or
                   [IO.File]::Exists((Join-Path $dir 'php5.dll')) -or [IO.File]::Exists((Join-Path $dir 'php5ts.dll')))
    $nts = ((Test-SafePath $core8 $false) -and -not $ts8 -and
            (Get-PEArchitecture $core8) -eq $arch -and (Get-RuntimeVersion $core8) -eq $version)
    $owner = Get-OwnerHint $dir
    $package = $null; $reason = 'ELIGIBLE'
    if (-not $version) { $reason = 'BLOCKED - version not verified' }
    elseif ($legacyCore -or [version]$version -lt [version]'8.2.0') { $reason = 'BLOCKED - EOL branch or legacy PHP core; migration required' }
    elseif ($ts8) { $reason = 'BLOCKED - Thread-Safe build installed; NTS required' }
    elseif (-not $nts -or $arch -eq 'UNKNOWN') { $reason = 'BLOCKED - NTS/architecture not verified' }
    elseif ($owner -match 'BUNDLE|VENDOR/STACK|WINDOWS SERVICE|APPLICATION LOCAL|PACKAGE MANAGER|MULTIPLE REGISTERED|BACKUP|USER OR LOCAL|MIXED/STALE|OTHER CONSUMERS|UNREADABLE|NOT VERIFIED|INCOMPLETE') {
        $reason = "BLOCKED - $owner"
    }
    elseif ($Node.GetAttribute('arguments')) { $reason = 'BLOCKED - custom FastCGI arguments' }
    elseif ($version -match '^(\d+\.\d+)\.') {
        $package = $Packages["$($Matches[1])|$arch"]
        if (-not $package) { $reason = 'BLOCKED - no approved same-branch patch' }
        elseif ($version -like '8.2.*' -and [DateTime]::UtcNow.Date -ge (New-Object DateTime(2027,1,1))) { $reason = 'BLOCKED - PHP 8.2 EOL; migration required' }
        elseif ([version]$version -ge [version]$package[0]) {
            $reason = 'PINNED BASELINE MET'
            if ($version -like '8.2.*') { $reason += ' - EOL IMMINENT' }
        }
        elseif ($dir -match '(?i)(?:^|[-\\])vs(\d+)(?:[-\\]|$)' -and ('vs' + $Matches[1]) -ine $package[1]) { $reason = 'BLOCKED - compiler family mismatch' }
        elseif ($Quarantine -and $Quarantine.ContainsKey(($path.ToLowerInvariant()+'|'+$package[0]))) {
            $reason = 'QUARANTINED - prior rollback (' + $Quarantine[($path.ToLowerInvariant()+'|'+$package[0])] + ')'
        }
    }
    New-Object PSObject -Property @{
        Path=$path; Directory=$dir; Version=$version; Architecture=$arch; NTS=$nts
        Owner=$owner; Package=$package; Reason=$reason; Node=$Node
    }
}

function Test-DistributedPhpHandlers($XmlNode,[string]$TargetPhp) {
    # Allow ordinary non-PHP handlers (ASP.NET Core, Exchange, WSUS) and upload-folder hardening (<clear/> / <remove/>).
    # Flag only distributed <fastCgi> or <handlers><add> that register PHP / FastCGI / CGI processors.
    if ($XmlNode.SelectNodes('//system.webServer/fastCgi | //system.webServer/handlers[@configSource]').Count -gt 0) { return $true }
    foreach ($add in $XmlNode.SelectNodes('//system.webServer/handlers/add')) {
        $sp = [string]$add.GetAttribute('scriptProcessor')
        $mod = [string]$add.GetAttribute('modules')
        $hPath = [string]$add.GetAttribute('path')
        if ($TargetPhp -and (Get-ProcessorPath $sp) -ieq $TargetPhp) { return $true }
        if ($sp -match '(?i)php' -or ($hPath -match '(?i)\.php' -and $mod -match '(?i)FastCgiModule|CgiModule|IsapiModule')) { return $true }
    }
    return $false
}

function Test-DistributedConfig($Doc,$Apps,[string]$TargetPhp,[bool]$AuditOnly=$false) {
    if ($Doc.SelectNodes('//system.webServer/fastCgi[@configSource] | //system.webServer/handlers[@configSource]').Count) {
        throw 'External IIS FastCGI/handler configSource; manual review'
    }
    if ($Doc.SelectNodes('/configuration/location/system.webServer/fastCgi').Count) {
        throw 'Location-specific FastCGI registration; manual review'
    }
    $appNames = @($Apps | ForEach-Object { $_.Name.TrimEnd('/') })
    foreach ($location in $Doc.SelectNodes('/configuration/location[system.webServer/handlers]')) {
        if ($appNames -notcontains ($location.GetAttribute('path').TrimEnd('/'))) {
            if (Test-DistributedPhpHandlers $location $TargetPhp) {
                throw 'Central PHP handler override outside an application boundary; manual review'
            }
        }
    }
    $roots = @{}
    foreach ($app in $Apps) {
        foreach ($vdir in $app.Application.SelectNodes('virtualDirectory')) {
            $p = Resolve-LocalPath ($vdir.GetAttribute('physicalPath'))
            if (-not $p -or -not (Test-SafePath $p $true)) {
                if ($AuditOnly) { continue }
                throw "Active IIS virtual root unavailable, linked or non-local ($($app.Name)); manual review"
            }
            $roots[$p] = $true
        }
    }
    $stack = New-Object System.Collections.Stack
    $seen = @{}
    foreach ($root in $roots.Keys) { $stack.Push($root) }
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $count = 0
    while ($stack.Count -gt 0) {
        if ($watch.Elapsed.TotalSeconds -gt $ConfigWalkSeconds -or $count -ge $MaxConfigDirectories) {
            throw 'Distributed IIS config scan limit reached; manual review'
        }
        Assert-RunBudget
        $dir = [string]$stack.Pop()
        if ($seen.ContainsKey($dir)) { continue }
        $seen[$dir] = $true; $count++
        if ($dir -ieq [IO.Path]::GetPathRoot($dir)) {
            if ($AuditOnly) { continue }
            throw 'IIS content rooted at drive root; manual review'
        }
        if (-not (Test-SafePath $dir $true)) {
            if ($AuditOnly) { continue }
            throw 'Distributed config traversal incomplete'
        }
        $wc = Join-Path $dir 'web.config'
        if (@([IO.Directory]::GetFiles($dir,'web.config') | Where-Object { [IO.Path]::GetFileName($_) -ieq 'web.config' }).Count -gt 0) {
            $x = Read-IISXml $wc
            if (Test-DistributedPhpHandlers $x $TargetPhp) {
                throw "Distributed PHP FastCGI/CGI handler in web.config requires review: $wc"
            }
        }
        foreach ($child in [IO.Directory]::GetDirectories($dir)) {
            if ([IO.File]::GetAttributes($child) -band [IO.FileAttributes]::ReparsePoint) {
                if ($AuditOnly) { continue }
                throw 'Linked IIS content directory; manual review'
            }
            $stack.Push($child)
        }
    }
    Write-Detail "Distributed config checked: $count directories"
}

function Strip-IniInlineComment([string]$Line) {
    $inDouble = $false; $inSingle = $false
    for ($i=0; $i -lt $Line.Length; $i++) {
        $ch = $Line[$i]
        if ($ch -eq '"' -and -not $inSingle) { $inDouble = -not $inDouble }
        elseif ($ch -eq "'" -and -not $inDouble) { $inSingle = -not $inSingle }
        elseif ($ch -eq ';' -and -not $inDouble -and -not $inSingle) { return $Line.Substring(0,$i).Trim() }
    }
    return $Line.Trim()
}

function Get-IniValue([string]$Text) {
    $s = $Text.Trim()
    if ($s -match '^"([^"]*)"\s*(?:;.*)?$') { return $Matches[1] }
    if ($s -match "^'([^']*)'\s*(?:;.*)?$") { return $Matches[1] }
    return (($s -split ';',2)[0]).Trim()
}

function Get-SourceIni($Candidate) {
    $oldDir = $Candidate.Directory
    $ini = Join-Path $oldDir 'php.ini'
    $managedScanDir = Join-Path $oldDir '_rmm-empty-ini'
    if (-not (Test-SafePath $ini $false)) { throw 'Local ordinary php.ini required' }
    foreach ($root in @($oldDir,$env:windir)) {
        if (-not (Test-SafePath $root $true)) { continue }
        foreach ($specific in [IO.Directory]::GetFiles($root,'php-*.ini')) {
            if ([IO.Path]::GetFileName($specific) -match '^php-(cgi|cgi-fcgi|cli|apache.*)\.ini$') {
                throw 'SAPI-specific INI exists; review active configuration'
            }
        }
    }
    $envNodes = @($Candidate.Node.SelectNodes('environmentVariables/environmentVariable'))
    $phprc = @($envNodes | Where-Object { $_.GetAttribute('name') -ieq 'PHPRC' })
    if ($phprc.Count -gt 1) { throw 'Duplicate FastCGI PHPRC' }
    # With no explicit local PHPRC, the live CGI canary must confirm this exact INI before cutover.
    $scan = @($envNodes | Where-Object { $_.GetAttribute('name') -ieq 'PHP_INI_SCAN_DIR' })
    foreach ($sNode in $scan) {
        $sp = Resolve-LocalPath ($sNode.GetAttribute('value'))
        if (-not $sp -or $sp -ine $managedScanDir -or -not (Test-SafePath $sp $true) -or [IO.Directory]::GetFileSystemEntries($sp).Length -ne 0) { throw 'Custom or nonempty FastCGI PHP_INI_SCAN_DIR requires review' }
    }
    $locations = @()
    foreach ($node in $phprc) { $locations += $node.GetAttribute('value') }
    foreach ($scope in @('Machine','Process')) {
        $value = [Environment]::GetEnvironmentVariable('PHPRC',$scope)
        if ($value) { $locations += $value }
        if ([Environment]::GetEnvironmentVariable('PHP_INI_SCAN_DIR',$scope)) { throw 'External INI scan directory configured' }
        foreach ($overrideName in @('PHP_VALUE','PHP_ADMIN_VALUE')) {
            if ([Environment]::GetEnvironmentVariable($overrideName,$scope)) { throw 'External PHP INI override; manual review' }
        }
    }
    foreach ($value in $locations) {
        $p = Resolve-LocalPath $value
        if ($p -ine $oldDir -and $p -ine $ini) { throw 'Non-local or external PHPRC requires review' }
    }
    foreach ($node in $envNodes) {
        $eName = $node.GetAttribute('name')
        if ($eName -ieq 'PHP_VALUE' -or $eName -ieq 'PHP_ADMIN_VALUE') { throw 'FastCGI PHP INI override; manual review' }
        if ($eName -ine 'PHPRC' -and $eName -ine 'PHP_INI_SCAN_DIR' -and
            $node.GetAttribute('value').IndexOf($oldDir,[StringComparison]::OrdinalIgnoreCase) -ge 0) {
            throw 'FastCGI environment references the old installation; manual review'
        }
    }
    if ([IO.File]::Exists((Join-Path $env:windir 'php.ini'))) { throw 'Additional Windows-directory php.ini present; manual review' }
    foreach ($key in @('HKLM:\SOFTWARE\PHP','HKLM:\SOFTWARE\WOW6432Node\PHP')) {
        if (Test-Path -LiteralPath $key) {
            $keys = @((Get-Item -LiteralPath $key)) + @(Get-ChildItem -LiteralPath $key -Recurse)
            foreach ($k in $keys) {
                $props = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction Stop
                if ($props -and $props.PSObject.Properties['IniFilePath'] -and $props.IniFilePath) {
                    $p = Resolve-LocalPath ([string]$props.IniFilePath)
                    if ($p -ine $oldDir -and $p -ine $ini) { throw 'External PHP registry INI path; manual review' }
                }
            }
        }
    }
    return $ini
}

function Set-TrustedOwner([string]$Path,[bool]$Directory) {
    try {
        $adminSid = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
        if ($Directory) {
            $acl = [IO.Directory]::GetAccessControl($Path); $acl.SetOwner($adminSid); [IO.Directory]::SetAccessControl($Path,$acl)
        } else {
            $acl = [IO.File]::GetAccessControl($Path); $acl.SetOwner($adminSid); [IO.File]::SetAccessControl($Path,$acl)
        }
    } catch {}
}

function New-ProtectedRuntimeDirectory([string]$Path,$Pools) {
    if ([IO.Directory]::Exists($Path) -or [IO.File]::Exists($Path)) { throw 'Staging destination already exists' }
    $sec = New-Object Security.AccessControl.DirectorySecurity
    $sec.SetAccessRuleProtection($true,$false)
    $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
    $prop = [Security.AccessControl.PropagationFlags]::None
    $allow = [Security.AccessControl.AccessControlType]::Allow
    foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
        $id = New-Object Security.Principal.SecurityIdentifier($sid)
        $rule = New-Object Security.AccessControl.FileSystemAccessRule($id,[Security.AccessControl.FileSystemRights]::FullControl,$inherit,$prop,$allow)
        $sec.AddAccessRule($rule)
    }
    # Grant ReadAndExecute on runtime binaries to IIS_IUSRS (injected into all w3wp worker tokens) and IUSR (fastcgi.impersonate=1 PHP_BINARY checks).
    foreach ($roSid in @('S-1-5-32-568','S-1-5-17')) {
        try {
            $id = New-Object Security.Principal.SecurityIdentifier($roSid)
            $rule = New-Object Security.AccessControl.FileSystemAccessRule($id,[Security.AccessControl.FileSystemRights]::ReadAndExecute,$inherit,$prop,$allow)
            $sec.AddAccessRule($rule)
        } catch {}
    }
    foreach ($pool in $Pools) {
        $identity = (Invoke-AppCmd @('list','apppool',$pool,'/text:processModel.identityType')).Trim()
        if ($identity -ieq 'ApplicationPoolIdentity') {
            try {
                $account = New-Object Security.Principal.NTAccount('IIS AppPool',$pool)
                $sid = $account.Translate([Security.Principal.SecurityIdentifier])
                $rule = New-Object Security.AccessControl.FileSystemAccessRule($sid,[Security.AccessControl.FileSystemRights]::ReadAndExecute,$inherit,$prop,$allow)
                $sec.AddAccessRule($rule)
            } catch {}
        }
    }
    [void][IO.Directory]::CreateDirectory($Path,$sec)
    Set-TrustedOwner $Path $true
}

function Protect-StagedIni([string]$IniPath,$Pools) {
    $sec = New-Object Security.AccessControl.FileSecurity
    $sec.SetAccessRuleProtection($true,$false)
    $allow = [Security.AccessControl.AccessControlType]::Allow
    foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
        $id = New-Object Security.Principal.SecurityIdentifier($sid)
        $sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($id,[Security.AccessControl.FileSystemRights]::FullControl,$allow)))
    }
    foreach ($pool in $Pools) {
        # IIS supplies a pool-specific SID even for alternate process identities on supported IIS.
        # Never grant the shared IIS_IUSRS group access to the copied INI.
        try {
            $account = New-Object Security.Principal.NTAccount('IIS AppPool',$pool)
            $sid = $account.Translate([Security.Principal.SecurityIdentifier])
            $sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid,[Security.AccessControl.FileSystemRights]::Read,$allow)))
        } catch { throw "Unable to resolve isolated runtime INI access for pool: $pool" }
    }
    [IO.File]::SetAccessControl($IniPath,$sec)
    Set-TrustedOwner $IniPath $false
    Assert-ProtectedFile $IniPath
}

function Test-ModernZip {
    try { [void][Reflection.Assembly]::LoadWithPartialName('System.IO.Compression.FileSystem') } catch {}
    $zipType = 'System.IO.Compression.ZipFile' -as [type]
    if (-not $zipType) { return $false }
    return (@($zipType.GetMethods() | Where-Object {
        $parameters = $_.GetParameters()
        $_.Name -eq 'ExtractToDirectory' -and $parameters.Length -eq 2 -and $parameters[0].ParameterType -eq [string] -and $parameters[1].ParameterType -eq [string]
    }).Count -gt 0)
}

function Initialize-LegacyCrc {
    if (-not ('RmmPhpZipCrc32V22' -as [type])) {
        try {
            $source = @'
public static class RmmPhpZipCrc32V22 {
    private static readonly uint[] Table = CreateTable();
    private static uint[] CreateTable() {
        uint[] t = new uint[256];
        for (int i = 0; i < 256; i++) {
            uint v = (uint)i;
            for (int j = 0; j < 8; j++) v = (v >> 1) ^ ((v & 1U) != 0 ? 0xEDB88320U : 0U);
            t[i] = v;
        }
        return t;
    }
    public static uint Update(uint crc, byte[] data, int count) {
        for (int i = 0; i < count; i++) crc = (crc >> 8) ^ Table[(int)((crc ^ data[i]) & 255U)];
        return crc;
    }
}
'@
            $savedTemp = [Environment]::GetEnvironmentVariable('TEMP','Process')
            $savedTmp = [Environment]::GetEnvironmentVariable('TMP','Process')
            try {
                [Environment]::SetEnvironmentVariable('TEMP',$script:Root,'Process')
                [Environment]::SetEnvironmentVariable('TMP',$script:Root,'Process')
                [void](Add-Type -TypeDefinition $source -Language CSharp -ErrorAction Stop)
            } finally {
                [Environment]::SetEnvironmentVariable('TEMP',$savedTemp,'Process')
                [Environment]::SetEnvironmentVariable('TMP',$savedTmp,'Process')
            }
        } catch { Write-Detail 'Legacy CRC compiler unavailable; using PowerShell CRC32' }
    }
    $script:LegacyCrcCompiled = [bool]('RmmPhpZipCrc32V22' -as [type])
    if (-not $script:LegacyCrcCompiled) {
        $script:CrcTable = New-Object 'System.UInt32[]' 256
        for ($i=0; $i -lt 256; $i++) {
            $v = [uint32]$i
            for ($j=0; $j -lt 8; $j++) {
                $odd = ($v -band 1)
                $v = [uint32][Math]::Floor($v/2.0)
                if ($odd) { $v = [uint32]($v -bxor [uint32]3988292384) }
            }
            $script:CrcTable[$i] = $v
        }
    }
}

function Update-LegacyCrc([uint32]$Crc,[byte[]]$Buffer,[int]$Count) {
    if ($script:LegacyCrcCompiled) { return [RmmPhpZipCrc32V22]::Update($Crc,$Buffer,$Count) }
    for ($i=0; $i -lt $Count; $i++) {
        $index = [int](($Crc -bxor [uint32]$Buffer[$i]) -band 255)
        $Crc = [uint32]([uint32][Math]::Floor($Crc/256.0) -bxor $script:CrcTable[$index])
    }
    return $Crc
}

function Expand-LegacyZip([string]$Zip,[string]$Directory) {
    Initialize-LegacyCrc
    $root = [IO.Path]::GetFullPath($Directory).TrimEnd('\')+'\'
    $stream = [IO.File]::Open($Zip,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    $reader = New-Object IO.BinaryReader($stream)
    try {
        if ($stream.Length -lt 22 -or $stream.Length -gt 200MB) { throw 'Legacy ZIP size invalid' }
        $tailLength = [int][Math]::Min($stream.Length,65557)
        $stream.Position = $stream.Length-$tailLength
        $tail = $reader.ReadBytes($tailLength); $eocd = -1
        for ($i=$tail.Length-22; $i -ge 0; $i--) {
            if ([BitConverter]::ToUInt32($tail,$i) -eq 101010256 -and $i+22+[BitConverter]::ToUInt16($tail,$i+20) -eq $tail.Length) { $eocd = $i; break }
        }
        if ($eocd -lt 0) { throw 'ZIP end record missing' }
        $disk = [BitConverter]::ToUInt16($tail,$eocd+4)
        $centralDisk = [BitConverter]::ToUInt16($tail,$eocd+6)
        $diskCount = [BitConverter]::ToUInt16($tail,$eocd+8)
        $count = [BitConverter]::ToUInt16($tail,$eocd+10)
        $centralSize = [int64][BitConverter]::ToUInt32($tail,$eocd+12)
        $centralStart = [int64][BitConverter]::ToUInt32($tail,$eocd+16)
        $endAt = $stream.Length-$tailLength+$eocd
        if ($disk -ne 0 -or $centralDisk -ne 0 -or $diskCount -ne $count -or $count -eq 0 -or $count -gt 10000 -or $centralStart+$centralSize -ne $endAt) { throw 'Unsupported split/ZIP64 or malformed ZIP central directory' }
        $centralEnd = $centralStart+$centralSize
        $stream.Position = $centralStart; $total = [int64]0; $entries = @(); $seen = @{}
        for ($i=0; $i -lt $count; $i++) {
            Assert-RunBudget
            if ($stream.Position+46 -gt $centralEnd -or $reader.ReadUInt32() -ne 33639248) { throw 'Invalid ZIP central entry' }
            [void]$reader.ReadUInt16(); [void]$reader.ReadUInt16(); $flags=$reader.ReadUInt16(); $method=$reader.ReadUInt16()
            [void]$reader.ReadUInt32()
            $crc=$reader.ReadUInt32(); $cs=[int64]$reader.ReadUInt32(); $us=[int64]$reader.ReadUInt32()
            $nl=$reader.ReadUInt16(); $xl=$reader.ReadUInt16(); $cl=$reader.ReadUInt16()
            $entryDisk=$reader.ReadUInt16(); [void]$reader.ReadUInt16(); $attr=[int64]$reader.ReadUInt32(); $offset=[int64]$reader.ReadUInt32()
            if ($entryDisk -ne 0 -or $nl -eq 0 -or $nl -gt 1024 -or $stream.Position+$nl+$xl+$cl -gt $centralEnd -or ($flags -band 63473) -or (@(0,8) -notcontains $method) -or $offset+30 -gt $centralStart -or $cs -gt 200MB -or $us -gt 512MB) { throw 'Unsupported or invalid ZIP entry' }
            $nameBytes=$reader.ReadBytes($nl)
            if ($nameBytes.Length -ne $nl) { throw 'Truncated ZIP name' }
            $stream.Position += $xl+$cl
            foreach ($b in $nameBytes) { if ($b -lt 32 -or $b -gt 126) { throw 'Non-ASCII/control ZIP name' } }
            $name = [Text.Encoding]::ASCII.GetString($nameBytes)
            $isDir=$name.EndsWith('/')
            $key=$name.TrimEnd('/')
            if (-not $key -or $name.StartsWith('/') -or $name -match '[\\:\*\?"<>|]' -or $seen.ContainsKey($key)) { throw 'Unsafe or duplicate ZIP name' }
            foreach ($part in ($key -split '/')) {
                if (-not $part -or $part -eq '.' -or $part -eq '..' -or $part.EndsWith('.') -or $part.EndsWith(' ') -or $part -match '^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)') { throw 'Unsafe ZIP path component' }
            }
            $mode=[int][Math]::Floor($attr/65536.0) -band 61440
            if ($mode -ne 0 -and $mode -ne 32768 -and $mode -ne 16384) { throw 'ZIP link/device entry prohibited' }
            if (($mode -eq 16384 -and -not $isDir) -or ($mode -eq 32768 -and $isDir) -or ($isDir -and ($us -ne 0 -or $crc -ne 0))) { throw 'ZIP entry type mismatch' }
            $dest=[IO.Path]::GetFullPath((Join-Path $Directory ($key.Replace('/','\'))))
            if (-not $dest.StartsWith($root,[StringComparison]::OrdinalIgnoreCase) -or $dest -ieq $Zip) { throw 'ZIP destination outside protected runtime' }
            $seen[$key]=$true; $total+=$us
            if ($total -gt 1GB) { throw 'ZIP expansion limit exceeded' }
            $entries += (New-Object PSObject -Property @{Name=$name; Dest=$dest; IsDir=$isDir; Flags=$flags; Method=$method; Crc=$crc; Compressed=$cs; Size=$us; Offset=$offset})
        }
        if ($stream.Position -ne $centralEnd) { throw 'ZIP central directory size mismatch' }
        $buffer=New-Object byte[] 65536
        foreach ($entry in $entries) {
            Assert-RunBudget
            $stream.Position=$entry.Offset
            if ($reader.ReadUInt32() -ne 67324752) { throw 'Invalid ZIP local header' }
            [void]$reader.ReadUInt16(); $localFlags=$reader.ReadUInt16(); $localMethod=$reader.ReadUInt16()
            [void]$reader.ReadUInt32()
            $localCrc=$reader.ReadUInt32(); $localCs=$reader.ReadUInt32(); $localUs=$reader.ReadUInt32()
            $nl=$reader.ReadUInt16(); $xl=$reader.ReadUInt16()
            if ($localFlags -ne $entry.Flags -or $localMethod -ne $entry.Method -or $nl -eq 0 -or $nl -gt 1024 -or $stream.Position+$nl+$xl+$entry.Compressed -gt $centralStart) { throw 'ZIP local header mismatch' }
            if (-not ($entry.Flags -band 8) -and ($localCrc -ne $entry.Crc -or $localCs -ne $entry.Compressed -or $localUs -ne $entry.Size)) { throw 'ZIP local sizes/CRC mismatch' }
            $localName=$reader.ReadBytes($nl)
            if ([Text.Encoding]::ASCII.GetString($localName) -cne $entry.Name) { throw 'ZIP local name mismatch' }
            $stream.Position+=$xl
            if ($entry.IsDir) {
                [void][IO.Directory]::CreateDirectory($entry.Dest)
                if (-not (Test-SafePath $entry.Dest $true)) { throw 'Unsafe extracted directory' }
                continue
            }
            $compressed=$reader.ReadBytes([int]$entry.Compressed)
            if ($compressed.Length -ne $entry.Compressed) { throw 'Truncated compressed ZIP entry' }
            $parent=[IO.Path]::GetDirectoryName($entry.Dest); [void][IO.Directory]::CreateDirectory($parent)
            if (-not (Test-SafePath $parent $true)) { throw 'Unsafe extracted parent' }
            $mem=$null; $inputStream=$null; $destStream=$null
            try {
                $mem=New-Object IO.MemoryStream -ArgumentList (,$compressed)
                if ($entry.Method -eq 8) { $inputStream=New-Object IO.Compression.DeflateStream($mem,[IO.Compression.CompressionMode]::Decompress) }
                else { $inputStream=$mem; if ($entry.Compressed -ne $entry.Size) { throw 'Stored ZIP size mismatch' } }
                $destStream=[IO.File]::Open($entry.Dest,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
                $written=[int64]0; $runningCrc=[uint32]4294967295
                while (($n=$inputStream.Read($buffer,0,$buffer.Length)) -gt 0) {
                    Assert-RunBudget
                    $written+=$n; if ($written -gt $entry.Size) { throw 'ZIP entry exceeds declared size' }
                    $runningCrc=Update-LegacyCrc $runningCrc $buffer $n
                    $destStream.Write($buffer,0,$n)
                }
                if ($written -ne $entry.Size -or [uint32]($runningCrc -bxor [uint32]4294967295) -ne $entry.Crc) { throw 'ZIP entry size/CRC32 verification failed' }
            } finally {
                if ($destStream) { $destStream.Close() }
                if ($inputStream) { $inputStream.Close() }
                if ($mem) { $mem.Close() }
                $compressed=$null
            }
        }
        Write-Detail "Legacy ZIP extraction verified: $count entries, $total bytes"
    } finally { $reader.Close(); $stream.Close() }
}

function Receive-PackageHttps([string]$Url,[string]$Zip) {
    Enable-ModernTls
    $req = [Net.WebRequest]::Create($Url)
    $req.AllowAutoRedirect = $false; $req.Timeout = 60000; $req.ReadWriteTimeout = 60000
    try { $req.UserAgent = 'PHP-IIS-FastCGI-Remediation/2.2' } catch {}
    $resp = $req.GetResponse()
    try {
        if ([int]$resp.StatusCode -ne 200) { throw "Unexpected package HTTP status $([int]$resp.StatusCode)" }
        $src = $resp.GetResponseStream()
        $dst = [IO.File]::Open($Zip,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try {
            $buffer = New-Object byte[] 65536; $total = 0
            while (($n = $src.Read($buffer,0,$buffer.Length)) -gt 0) {
                Assert-RunBudget
                $total += $n; if ($total -gt 200MB) { throw 'Package exceeds size limit' }
                $dst.Write($buffer,0,$n)
            }
        } finally { $dst.Close(); $src.Close() }
    } finally { $resp.Close() }
}

function Get-VerifiedPackage($Candidate,[string]$Directory) {
    $p = $Candidate.Package
    $name = "php-$($p[0])-nts-Win32-$($p[1])-$($Candidate.Architecture).zip"
    # Fall back automatically to /archives/ when php.net rotates superseded point releases.
    $urls = @(
        "https://downloads.php.net/~windows/releases/$name",
        "https://downloads.php.net/~windows/releases/archives/$name"
    )
    $zip = Join-Path $Directory $name
    if ($PackageDirectory) {
        $sourceRoot = Resolve-LocalPath $PackageDirectory
        if (-not $sourceRoot -or -not (Test-SafePath $sourceRoot $true)) { throw 'Offline package directory invalid or unsafe' }
        $sourceZip = Join-Path $sourceRoot $name
        if (-not (Test-SafePath $sourceZip $false)) { throw "Pinned offline package not found: $name" }
        if ((New-Object IO.FileInfo($sourceZip)).Length -gt 200MB) { throw 'Offline package exceeds size limit' }
        [IO.File]::Copy($sourceZip,$zip,$false)
        Write-Detail 'Using supplied local PHP package'
    } else {
        $downloaded = $false; $lastErr = ''
        $curl = Join-Path $env:windir 'System32\curl.exe'
        $hasCurl = Test-SafePath $curl $false
        foreach ($url in $urls) {
            if ([IO.File]::Exists($zip)) { [IO.File]::Delete($zip) }
            try {
                Receive-PackageHttps $url $zip
                $downloaded = $true; Write-Detail "Downloaded package via HTTPS: $url"; break
            } catch {
                $lastErr = $_.Exception.Message
                Write-Detail "Managed HTTPS attempt ($url): $lastErr"
                if ($hasCurl) {
                    if ([IO.File]::Exists($zip)) { [IO.File]::Delete($zip) }
                    try {
                        [void](Invoke-NativeCommand $curl @('--disable','--proto','=https','--tlsv1.2','--fail','--silent','--show-error','--user-agent','PHP-IIS-FastCGI-Remediation/2.2','--connect-timeout','30','--max-time','180','--max-filesize','209715200','--output',$zip,$url) 210)
                        $downloaded = $true; Write-Detail "Downloaded package via native curl: $url"; break
                    } catch {
                        $lastErr = $_.Exception.Message
                        Write-Detail "Native curl attempt ($url): $lastErr"
                    }
                }
            }
        }
        if (-not $downloaded) { throw "Secure download failed across primary and archive mirrors: $lastErr" }
    }
    if (-not (Test-SafePath $zip $false) -or (New-Object IO.FileInfo($zip)).Length -gt 200MB -or (Get-Sha256 $zip) -ine $p[2]) {
        throw 'PHP package SHA256/size mismatch; nothing installed'
    }
    if (Test-ModernZip) {
        Write-Detail 'ZIP extractor: .NET ZipFile'
        [IO.Compression.ZipFile]::ExtractToDirectory($zip,$Directory)
    } else {
        Write-Detail 'ZIP extractor: legacy DeflateStream + per-entry CRC32'
        Expand-LegacyZip $zip $Directory
    }
    [IO.File]::Delete($zip)
    Write-Detail "Package verified: $name"
}

function Copy-ValidatedIni([string]$Source,[string]$OldDir,[string]$NewDir,[string]$TargetVersion) {
    $bytes = [IO.File]::ReadAllBytes($Source)
    if ($bytes -contains 0) { throw 'Nonstandard php.ini encoding; manual review' }
    $enc = New-Object Text.UTF8Encoding($false,$true)
    $bom = ($bytes.Length -ge 3 -and $bytes[0] -eq 239 -and $bytes[1] -eq 187 -and $bytes[2] -eq 191)
    if ($bom) { $enc = New-Object Text.UTF8Encoding($true,$true) }
    try { $text = $enc.GetString($bytes).TrimStart([char]0xfeff) }
    catch { $enc = [Text.Encoding]::Default; $text = $enc.GetString($bytes) }
    $lines = $text -split '\r?\n'
    $out = New-Object System.Collections.Generic.List[string]
    $preflight = New-Object System.Collections.Generic.List[string]
    $expectedExt = New-Object System.Collections.Generic.List[string]
    $preflight.Add('extension_dir="' + (Join-Path $NewDir 'ext') + '"')
    $oldExtDir = Join-Path $OldDir 'ext'
    $builtinOpcache = ([version]$TargetVersion -ge [version]'8.5.0')
    $extensionDirCount = 0
    foreach ($line in $lines) {
        $trim = $line.Trim()
        if (-not $trim -or $trim.StartsWith(';')) { $out.Add($line); continue }
        $active = Strip-IniInlineComment $trim
        if ($active -match '^\[\s*(?:PATH|HOST)\s*=') { throw 'Conditional php.ini configuration requires review' }
        if ($active -match '^(?:opcache\.preload|ffi\.preload|auto_prepend_file|auto_append_file)\s*=\s*(.*)$' -and (Get-IniValue $Matches[1])) {
            throw 'PHP startup/prepend configuration requires manual review'
        }
        if ($active -match '^extension_dir\s*=\s*(.*)$') {
            $extensionDirCount++
            $value = Get-IniValue $Matches[1]
            $p = Resolve-LocalPath $value
            if ($value -notmatch '^(?:\.\\|\./)?ext[\\/]?$' -and $p -ine $oldExtDir) { throw 'Custom PHP extension_dir; manual review' }
            $out.Add('extension_dir="' + (Join-Path $NewDir 'ext') + '"')
            continue
        }
        if ($active -match '^(?:zend_extension|extension)\s*=\s*(.*)$') {
            $directive = ($active -split '=',2)[0].Trim()
            $value = Get-IniValue $Matches[1]
            # Normalize IIS PHP Manager full/relative paths pointing into the old ext\ folder.
            $resolvedExt = Resolve-LocalPath $value
            if ($resolvedExt -and [IO.Path]::GetDirectoryName($resolvedExt) -ieq $oldExtDir) {
                $value = [IO.Path]::GetFileName($resolvedExt)
            } elseif ($value -match '^(?:\.\\|\./)?ext[\\/]([A-Za-z0-9_]+\.dll)$') {
                $value = $Matches[1]
            }
            if ($value -notmatch '^[A-Za-z0-9_]+(?:\.dll)?$') { throw "External/custom extension path requires review: $value" }
            $base = $value -replace '(?i)\.dll$',''
            if ($builtinOpcache -and $base -match '(?i)^(?:php_)?opcache$') {
                # PHP 8.5+ compiles OPcache directly into php8.dll and omits php_opcache.dll.
                $out.Add('; [RMM-V2.2: OPcache is built into PHP 8.5+ core] ' + $line)
                $expectedExt.Add('Zend OPcache')
                continue
            }
            $dllBase = $base
            if ($dllBase -notmatch '(?i)^php_') { $dllBase = 'php_' + $dllBase }
            $newDll = Join-Path (Join-Path $NewDir 'ext') ($dllBase + '.dll')
            if (-not (Test-SafePath $newDll $false)) {
                throw "Extension '$value' absent from verified PHP package; vendor/PECL extension review"
            }
            $normalizedLine = $directive + '="' + ($dllBase + '.dll') + '"'
            $preflight.Add($normalizedLine)
            $out.Add($normalizedLine)
            $shortName = ($dllBase -replace '(?i)^php_','')
            if ($shortName -ieq 'opcache') { $expectedExt.Add('Zend OPcache') }
            elseif ($shortName -ieq 'gd2') { $expectedExt.Add('gd') }
            else { $expectedExt.Add($shortName) }
            continue
        }
        if ($active -match '^(session\.save_path|upload_tmp_dir|sys_temp_dir|error_log|include_path|open_basedir|openssl\.cafile|openssl\.capath|curl\.cainfo|soap\.wsdl_cache_dir|opcache\.file_cache|extension_dir)\s*=\s*(.*)$') {
            $setting = $Matches[1]; $pathValue = Get-IniValue $Matches[2]
            if ($pathValue) {
                if ($setting -ieq 'session.save_path' -and $pathValue -match '^\d+;(?:[0-7]+;)?(.+)$') { $pathValue = $Matches[1] }
                $values = @($pathValue)
                if ($setting -match '^(include_path|open_basedir)$') { $values = @($pathValue -split ';') }
                foreach ($pv in $values) {
                    if (-not $pv -or ($setting -ieq 'error_log' -and $pv -ieq 'syslog')) { continue }
                    if ($setting -ieq 'include_path' -and $pv -eq '.') { continue }
                    if ($pv -match '\$\{|%[^%]+%' -or -not (Resolve-LocalPath $pv)) { throw "Relative, non-local or interpolated INI path requires review: $setting" }
                }
            }
        }
        if ($active.IndexOf($OldDir,[StringComparison]::OrdinalIgnoreCase) -ge 0 -or
            $active.IndexOf($OldDir.Replace('\','/'),[StringComparison]::OrdinalIgnoreCase) -ge 0) {
            throw 'php.ini has an active reference to the old directory; manual review'
        }
        $out.Add($line)
    }
    if ($extensionDirCount -gt 1) { throw 'Multiple extension_dir directives' }
    if ($extensionDirCount -eq 0) { $out.Add('extension_dir="' + (Join-Path $NewDir 'ext') + '"') }
    $dest = Join-Path $NewDir 'php.ini'
    [IO.File]::WriteAllText($dest,($out.ToArray() -join "`r`n"),$enc)
    [IO.File]::WriteAllText((Join-Path $NewDir '_rmm-extension-test.ini'),($preflight.ToArray() -join "`r`n"),[Text.Encoding]::ASCII)
    return (New-Object PSObject -Property @{IniPath=$dest; ExpectedModules=@($expectedExt.ToArray() | Sort-Object -Unique)})
}

function Invoke-NewPHP([string]$Exe,[string]$Arguments,[string]$Directory,$ExtraEnv=$null) {
    $envs = @{ PATH="$Directory;$env:windir\System32;$env:windir"; PHPRC=$Directory; PHP_INI_SCAN_DIR=(Join-Path $Directory '_rmm-empty-ini') }
    if ($ExtraEnv) { foreach ($k in $ExtraEnv.Keys) { $envs[$k] = $ExtraEnv[$k] } }
    $result = Invoke-CapturedProcess $Exe $Arguments $Directory $envs 30
    if ($result.ExitCode -ne 0 -or $result.StdErr -match '\S' -or $result.StdOut -match '(?im)^(?:PHP\s+)?(?:Warning|Fatal error|Parse error|Startup):') {
        Write-Detail ("Staged PHP diagnostic: "+$result.StdErr+" | "+$result.StdOut)
        throw 'New PHP process or extension startup failed; old IIS configuration untouched'
    }
    return $result.StdOut
}

function Assert-OfflineSapiParity([string]$StageDir,[string]$ExpectedVersion,$ExpectedModules) {
    $newCgi = Join-Path $StageDir 'php-cgi.exe'
    $newPhp = Join-Path $StageDir 'php.exe'
    $testIni = Join-Path $StageDir '_rmm-extension-test.ini'
    $smokePhp = Join-Path $StageDir '_rmm-cgi-smoke.php'
    try {
        $iniOutput = Invoke-NewPHP $newPhp ('-c "'+$testIni+'" --ini') $StageDir
        if ($iniOutput -notmatch '(?im)^Loaded Configuration File:\s*(.+?)\s*$' -or (Resolve-LocalPath $Matches[1]) -ine $testIni) {
            throw 'Staged extension test INI was not loaded'
        }
        [void](Invoke-NewPHP $newPhp ('-c "'+$testIni+'" -m') $StageDir)
        $cgiModsRaw = Invoke-NewPHP $newCgi ('-c "'+$testIni+'" -m') $StageDir
        $loaded = @{}
        foreach ($mLine in ($cgiModsRaw -split '\r?\n')) {
            $mt = $mLine.Trim()
            if ($mt -and -not $mt.StartsWith('[')) {
                $loaded[$mt.ToLowerInvariant().Replace('-','_')] = $true
            }
        }
        foreach ($reqMod in $ExpectedModules) {
            $normReq = ([string]$reqMod).ToLowerInvariant().Replace('-','_')
            if (-not $loaded.ContainsKey($normReq)) {
                throw "Extension parity mismatch: '$reqMod' did not appear in staged php-cgi -m output"
            }
        }
        # Execute a full CGI request lifecycle inside the protected staging folder (never touching webroots).
        [IO.File]::WriteAllText($smokePhp,'<?php echo "RMM_CGI_OK|" . PHP_VERSION . "|" . PHP_SAPI; ?>',[Text.Encoding]::ASCII)
        $cgiEnv = @{
            REDIRECT_STATUS='200'; REQUEST_METHOD='GET'; GATEWAY_INTERFACE='CGI/1.1'
            SCRIPT_FILENAME=$smokePhp; QUERY_STRING=''
        }
        $cgiOut = Invoke-NewPHP $newCgi ('-c "'+$testIni+'"') $StageDir $cgiEnv
        if ($cgiOut -notmatch ('RMM_CGI_OK\|' + [regex]::Escape($ExpectedVersion) + '\|cgi-fcgi')) {
            throw 'Offline CGI SAPI request lifecycle smoke test failed'
        }
        Write-Detail "Offline CGI SAPI + 1:1 module parity verified ($($ExpectedModules.Count) extension(s))"
    } finally {
        foreach ($tmpFile in @($testIni,$smokePhp)) {
            if ([IO.File]::Exists($tmpFile)) { [IO.File]::Delete($tmpFile) }
        }
    }
}

function Get-LocalAddressMap {
    $map = @{ '127.0.0.1'=$true; '::1'=$true }
    foreach ($nic in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ($nic.OperationalStatus -ne [Net.NetworkInformation.OperationalStatus]::Up) { continue }
        foreach ($ua in $nic.GetIPProperties().UnicastAddresses) {
            $ipStr = ($ua.Address.ToString() -split '%',2)[0]
            $map[$ipStr] = $true
        }
    }
    return ,$map
}

function Resolve-SiteProbeBinding($AllApps,$App) {
    $localIps = Get-LocalAddressMap
    $startedSites = @{}
    foreach ($a in $AllApps) {
        if ($a.SiteState -ieq 'Started') { $startedSites[$a.SiteName] = $a.Site }
    }
    if (-not $startedSites.ContainsKey($App.SiteName)) { return $null }
    $candidates = @()
    foreach ($binding in $App.Site.SelectNodes('bindings/binding')) {
        $proto = $binding.GetAttribute('protocol').ToLowerInvariant()
        if ($proto -ne 'http' -and $proto -ne 'https') { continue }
        if ($binding.GetAttribute('bindingInformation') -notmatch '^(.*):(\d+):([^:]*)$') { continue }
        $rawIp = $Matches[1].Trim('[',']'); $port = [int]$Matches[2]; $boundHost = $Matches[3].Trim()
        if ($port -lt 1 -or $port -gt 65535) { continue }
        # Skip wildcard subdomain bindings (*.example.com) that cannot be probed deterministically without a concrete host.
        if ($boundHost -match '\*') { continue }
        $connectIp = $null
        if (@('*','0.0.0.0','') -contains $rawIp) { $connectIp = '127.0.0.1' }
        elseif ($rawIp -eq '::') { $connectIp = '::1' }
        elseif ($localIps.ContainsKey($rawIp)) { $connectIp = $rawIp }
        else { continue }
        # Verify this (proto, connectIp, port, boundHost) uniquely routes to $App.SiteName among all Started sites.
        $bestScore = -1; $bestSites = @{}
        foreach ($sName in $startedSites.Keys) {
            $sNode = $startedSites[$sName]
            foreach ($ob in $sNode.SelectNodes('bindings/binding')) {
                if ($ob.GetAttribute('protocol') -ine $proto) { continue }
                if ($ob.GetAttribute('bindingInformation') -notmatch '^(.*):(\d+):([^:]*)$') { continue }
                $oIp = $Matches[1].Trim('[',']'); $oPort = [int]$Matches[2]; $oHost = $Matches[3].Trim()
                if ($oPort -ne $port) { continue }
                if ($oHost -and $oHost -notmatch '\*' -and $oHost -ine $boundHost) { continue }
                if ($oHost -match '\*') { continue }
                $oWild = @('*','0.0.0.0','::','') -contains $oIp
                if (-not $oWild -and $oIp -ine $connectIp) { continue }
                $score = 0; if ($oHost) { $score += 2 }; if (-not $oWild) { $score++ }
                if ($score -gt $bestScore) { $bestScore = $score; $bestSites = @{} }
                if ($score -eq $bestScore) { $bestSites[$sName] = $true }
            }
        }
        if ($bestSites.Count -eq 1 -and $bestSites.ContainsKey($App.SiteName)) {
            $pref = 0
            if ($proto -eq 'https') { $pref += 10 }
            if ($connectIp -eq '127.0.0.1') { $pref += 4 }
            if ($boundHost) { $pref += 2 }
            $candidates += (New-Object PSObject -Property @{
                Protocol=$proto; ConnectIp=$connectIp; Port=$port; HostHeader=$boundHost; Preference=$pref
            })
        }
    }
    if ($candidates.Count -eq 0) { return $null }
    return @($candidates | Sort-Object Preference -Descending)[0]
}

function Resolve-AutoProbe($AllApps,$App,[string]$ExpectedPhp) {
    if ($App.SiteState -ine 'Started' -or -not $App.PhysicalRoot -or -not (Test-SafePath $App.PhysicalRoot $true)) { return $null }
    $binding = Resolve-SiteProbeBinding $AllApps $App
    if (-not $binding) { return $null }
    $tryNames = New-Object System.Collections.Generic.List[string]
    try {
        $ddXml = Read-SafeXml (Invoke-AppCmd @('list','config',$App.Name,'/section:system.webServer/defaultDocument','/config:*'))
        if ($ddXml.SelectNodes('//defaultDocument[@enabled="true" or @enabled="True"]').Count -gt 0) {
            foreach ($fNode in $ddXml.SelectNodes('//defaultDocument/files/add[@value]')) {
                $val = $fNode.GetAttribute('value').Trim().TrimStart('/','\')
                if ($val -match '(?i)^[a-z0-9._-]+\.php$' -and $val -notmatch '(?i)^(install|setup|upgrade|update|cron|migrate|delete|reset|uninstall|drop)\.php$') {
                    if (-not $tryNames.Contains($val)) { $tryNames.Add($val) }
                }
            }
        }
    } catch {}
    foreach ($std in @('index.php','default.php')) {
        if (-not $tryNames.Contains($std)) { $tryNames.Add($std) }
    }
    $appPrefix = $App.AppPath.TrimEnd('/')
    foreach ($candidateFile in $tryNames) {
        $diskFile = Join-Path $App.PhysicalRoot $candidateFile
        if (-not (Test-SafePath $diskFile $false)) { continue }
        $urlPath = $appPrefix + '/' + $candidateFile
        $scope = $App.SiteName + $urlPath
        try {
            $eff = Read-SafeXml (Invoke-AppCmd @('list','config',$scope,'/section:system.webServer/handlers','/config:*'))
            $handlers = @($eff.SelectNodes('//handlers/add') | Where-Object {
                $_.GetAttribute('path') -match '(?i)\.php(?:$|\*)' -and
                $_.GetAttribute('modules') -match '(?:^|,)\s*FastCgiModule\s*(?:,|$)'
            })
            if ($handlers.Count -ne 1) { continue }
            $verbs = @($handlers[0].GetAttribute('verb') -split ',' | ForEach-Object { $_.Trim() })
            if ((Test-FastHandler $handlers[0] $ExpectedPhp) -and ($verbs -contains '*' -or $verbs -contains 'GET')) {
                return (New-Object PSObject -Property @{
                    App=$App; Binding=$binding; UrlPath=$urlPath; FileName=$candidateFile
                })
            }
        } catch {}
    }
    return $null
}

function Invoke-LocalHttpPoke($Probe,[string]$Token='') {
    Assert-RunBudget
    $b = $Probe.Binding
    if ($Probe.UrlPath -notmatch '^/' -or $Probe.UrlPath -match '["\r\n\\?#%]' -or ($Token -and $Token -notmatch '^[a-f0-9]{32}$')) { throw 'Unsafe probe URL path/token' }
    $encodedPath = (($Probe.UrlPath -split '/' | ForEach-Object { [Uri]::EscapeDataString($_) }) -join '/')
    $ipLiteral = $b.ConnectIp
    if ($ipLiteral.Contains(':')) { $ipLiteral = '[' + $ipLiteral + ']' }
    $curl = Join-Path $env:windir 'System32\curl.exe'
    # Prefer Windows native curl for HTTPS+SNI bindings so TLS SNI matches HostHeader against local IP without touching DNS/hosts.
    if ($b.Protocol -eq 'https' -and (Test-SafePath $curl $false)) {
        $targetHost = $b.HostHeader
        $curlArgs = @('--disable','--globoff','--http1.1','--silent','--include','--max-time','15','--connect-timeout','8','--max-filesize','2097152','--noproxy','*','--proto','=https','--tlsv1.2','-H','Cache-Control: no-cache, no-store','-H','Pragma: no-cache')
        if ($Token) { $curlArgs += @('-H',('X-RMM-PHP-Probe: '+$Token)) }
        if ($targetHost -and $targetHost -match '^[A-Za-z0-9.-]+$') {
            $url = "https://$($targetHost):$($b.Port)$encodedPath"
            $curlArgs += @('--resolve',"$($targetHost):$($b.Port):$ipLiteral",$url)
        } else {
            if ($targetHost) { throw 'Invalid local HTTPS binding hostname' }
            $url = "https://$($ipLiteral):$($b.Port)$encodedPath"
            $curlArgs += @($url)
        }
        $quoted = @(); foreach ($ca in $curlArgs) { $quoted += ('"'+$ca+'"') }
        $res = Invoke-CapturedProcess $curl ($quoted -join ' ') ([IO.Path]::GetDirectoryName($curl)) $null 20
        if ($res.ExitCode -ne 0) {
            throw "Local HTTPS probe failed (curl exit $($res.ExitCode))"
        }
        $rawResp = $res.StdOut
        while ($rawResp -match '^HTTP/\d(?:\.\d)?\s+1\d\d\b') {
            $split100 = $rawResp -split '\r?\n\r?\n',2
            if ($split100.Count -lt 2) { break }
            $rawResp = $split100[1]
        }
        $parts = $rawResp -split '\r?\n\r?\n',2
        $hdrBlock = $parts[0]; $body = ''; if ($parts.Count -gt 1) { $body = $parts[1] }
        if ($hdrBlock -notmatch '^HTTP/\d(?:\.\d)?\s+(\d{3})') { throw 'Unparseable local HTTPS response' }
        $code = [int]$Matches[1]
        $loc = ''; if ($hdrBlock -match '(?im)^Location:\s*(.+?)\s*$') { $loc = $Matches[1].Trim() }
        return (New-Object PSObject -Property @{StatusCode=$code; Location=$loc; Body=$body})
    }
    $url = "$($b.Protocol)://$($ipLiteral):$($b.Port)$encodedPath"
    $request = [Net.WebRequest]::Create([Uri]$url)
    $request.Method = 'GET'; $request.AllowAutoRedirect = $false
    $request.CachePolicy = New-Object Net.Cache.RequestCachePolicy([Net.Cache.RequestCacheLevel]::NoCacheNoStore)
    $request.Headers['Cache-Control'] = 'no-cache, no-store, max-age=0'
    $request.Headers['Pragma'] = 'no-cache'
    if ($Token) { $request.Headers['X-RMM-PHP-Probe'] = $Token }
    $request.Proxy = $null; $request.Timeout = 15000; $request.ReadWriteTimeout = 15000
    if ($b.HostHeader) {
        $hostVal = $b.HostHeader
        if (($b.Protocol -eq 'http' -and $b.Port -ne 80) -or ($b.Protocol -eq 'https' -and $b.Port -ne 443)) {
            $hostVal = "$($b.HostHeader):$($b.Port)"
        }
        if (-not $request.GetType().GetProperty('Host')) { throw 'Local host-header probe unsupported on this CLR' }
        $request.Host = $hostVal
    }
    try {
        if ($b.Protocol -eq 'https') { Enable-ModernTls }
        try {
            $resp = $request.GetResponse()
        } catch [Net.WebException] {
            if ($_.Exception.Response) { $resp = $_.Exception.Response } else { throw }
        }
        try {
            $code = [int]$resp.StatusCode
            $loc = [string]$resp.Headers['Location']
            $body = ''
            $rs = $resp.GetResponseStream()
            if ($rs) {
                $reader = New-Object IO.StreamReader($rs)
                try {
                    $buf = New-Object char[] 8192; $sb = New-Object Text.StringBuilder
                    while (($n = $reader.Read($buf,0,$buf.Length)) -gt 0 -and $sb.Length -lt 524288) {
                        [void]$sb.Append($buf,0,$n)
                    }
                    $body = $sb.ToString()
                } finally { $reader.Close() }
            }
            return (New-Object PSObject -Property @{StatusCode=$code; Location=$loc; Body=$body})
        } finally { if ($resp) { $resp.Close() } }
    } finally { }
}

function Test-FatalPhpBody([string]$Body) {
    if (-not $Body) { return $false }
    return ($Body -match '(?i)(?:FastCGI process exited unexpectedly|FastCGI process has failed frequently|HTTP Error 500\.\d+\s*-\s*Internal Server Error|<b>(?:Fatal error|Parse error)</b>:|PHP (?:Fatal error|Parse error|Startup):|Unable to load dynamic library)')
}

function Get-BytesSha256([byte[]]$Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-','').ToLowerInvariant() }
    finally { $sha.Clear() }
}

function Assert-CanaryRoot([string]$Root) {
    if (-not $Root -or -not (Test-SafePath $Root $true)) { throw 'Unsafe local PHP canary root' }
    Assert-ProtectedDirectory $Root $true
    $parent = [IO.Path]::GetDirectoryName($Root)
    while ($parent) {
        Assert-ProtectedDirectory $parent $false
        $up = [IO.Path]::GetDirectoryName($parent)
        if ($up -eq $parent) { break }
        $parent = $up
    }
}

function Remove-TrackedCanary([string]$Record) {
    Assert-ProtectedFile $Record
    $x = Read-IISXml $Record
    $n = $x.DocumentElement
    if ($n.Name -ne 'canary') { throw 'Malformed canary cleanup record' }
    $file = Resolve-LocalPath ($n.GetAttribute('path'))
    $digest = $n.GetAttribute('sha256')
    $id = $n.GetAttribute('id')
    if (-not $file -or $id -notmatch '^[a-f0-9]{32}$' -or $digest -notmatch '^[a-f0-9]{64}$' -or
        [IO.Path]::GetFileName($file) -cne ('rmm-php-probe-'+$id+'.php') -or [IO.Path]::GetFileName($Record) -cne ('canary-'+$id+'.xml')) {
        throw 'Unsafe canary cleanup record'
    }
    if (Test-Path -LiteralPath $file) {
        Assert-CanaryRoot ([IO.Path]::GetDirectoryName($file))
        if (-not (Test-SafePath $file $false)) { throw 'Canary path changed or is not an ordinary file; manual cleanup required' }
        # Cleanup must still work when local execution budget expires.
        $fi = New-Object IO.FileInfo($file)
        if ($fi.Length -gt 16384 -or (Get-BytesSha256 ([IO.File]::ReadAllBytes($file))) -cne $digest) { throw 'Canary file changed; refusing to remove an unrelated file' }
        [IO.File]::Delete($file)
    }
    [IO.File]::Delete($Record)
}

function Clear-TrackedCanaries {
    foreach ($file in [IO.Directory]::GetFiles($script:Root,'canary-*.xml')) {
        Remove-TrackedCanary $file
    }
}

function Assert-CanaryIniSafe($App,[string]$ExpectedPhp) {
    $ini = Join-Path ([IO.Path]::GetDirectoryName($ExpectedPhp)) 'php.ini'
    if (-not (Test-SafePath $ini $false)) { throw 'Canary requires an ordinary local primary php.ini' }
    $bytes = [IO.File]::ReadAllBytes($ini)
    if ($bytes -contains 0) { throw 'Nonstandard primary INI encoding; canary blocked' }
    try { $encoding = New-Object Text.UTF8Encoding($false,$true); $text = $encoding.GetString($bytes) }
    catch { $text = [Text.Encoding]::Default.GetString($bytes) }
    foreach ($line in ($text.TrimStart([char]0xfeff) -split '\r?\n')) {
        if ($line.TrimStart().StartsWith(';')) { continue }
        $a = Strip-IniInlineComment $line
        if ($a -match '^\[\s*(?:PATH|HOST)\s*=') { throw 'Conditional primary INI; canary blocked' }
        if ($a -match '^(?:opcache\.preload|ffi\.preload|auto_prepend_file|auto_append_file)\s*=\s*(.*)$' -and (Get-IniValue $Matches[1])) {
            throw 'Primary INI startup/prepend/append hook; canary blocked'
        }
        if ($a -match '^user_ini\.filename\s*=\s*(.*)$') {
            $value = Get-IniValue $Matches[1]
            if ($value -and $value -ine '.user.ini') { throw 'Custom per-directory INI filename; canary blocked' }
        }
    }
    # Per-directory INI may execute prepend code before the token/expiry checks. Refuse rather than change customer INIs.
    # The entire ancestor chain is deliberately conservative when IIS virtual-directory boundaries are ambiguous.
    $dir = $App.PhysicalRoot
    while ($dir) {
        if (Test-Path -LiteralPath (Join-Path $dir '.user.ini')) { throw 'Per-directory .user.ini present; canary requires review' }
        $parent = [IO.Path]::GetDirectoryName($dir)
        if ($parent -eq $dir) { break }
        $dir = $parent
    }
}

function Invoke-LiveCanary($App,$Binding,[string]$ExpectedPhp) {
    Assert-RunBudget
    # Never write as SYSTEM into a webroot replaceable by an untrusted identity.
    Assert-CanaryRoot $App.PhysicalRoot
    Assert-CanaryIniSafe $App $ExpectedPhp
    $id = [Guid]::NewGuid().ToString('N')
    $random = New-Object byte[] 16
    $rng = New-Object Security.Cryptography.RNGCryptoServiceProvider
    try { $rng.GetBytes($random) } finally { if ($rng -is [IDisposable]) { ([IDisposable]$rng).Dispose() } }
    $nonce = [BitConverter]::ToString($random).Replace('-','').ToLowerInvariant()
    $nonceDigest = Get-BytesSha256 ([Text.Encoding]::ASCII.GetBytes($nonce))
    $name = 'rmm-php-probe-'+$id+'.php'
    $file = Join-Path $App.PhysicalRoot $name
    $url = $App.AppPath.TrimEnd('/')+'/'+$name
    $scope = $App.SiteName+$url
    $eff = Read-SafeXml (Invoke-AppCmd @('list','config',$scope,'/section:system.webServer/handlers','/config:*'))
    $handler = @($eff.SelectNodes('//handlers/add') | Where-Object {
        $_.GetAttribute('path') -ieq '*.php' -and $_.GetAttribute('modules') -match '(?:^|,)\s*FastCgiModule\s*(?:,|$)'
    })
    if ($handler.Count -ne 1 -or -not (Test-FastHandler $handler[0] $ExpectedPhp)) { throw "Canary FastCGI mapping not uniquely established: $($App.Name)" }
    $verbs = @($handler[0].GetAttribute('verb') -split ',' | ForEach-Object { $_.Trim() })
    if ($verbs -notcontains '*' -and $verbs -notcontains 'GET') { throw 'Canary handler does not support GET' }

    # For a loopback binding accept only loopback clients, not other local NICs/proxies.
    # For an IP-specific binding permit local interface addresses (routing may select another local NIC).
    $local = Get-LocalAddressMap
    $ips = @()
    $addresses = @($local.Keys)
    if ($Binding.ConnectIp -eq '127.0.0.1' -or $Binding.ConnectIp -eq '::1') { $addresses = @('127.0.0.1','::1') }
    foreach ($ip in $addresses) {
        if ($ip -notmatch '^[a-fA-F0-9:.]+$') { continue }
        $ips += ("'"+$ip+"'")
        if ($ip -match '^\d+\.\d+\.\d+\.\d+$') { $ips += ("'::ffff:"+$ip+"'") }
    }
    $template = @'
<?php
header('Cache-Control: no-store, no-cache, max-age=0');
if (time() >= __EXPIRES__ ||
    !isset($_SERVER['REQUEST_METHOD'], $_SERVER['REMOTE_ADDR'], $_SERVER['HTTP_X_RMM_PHP_PROBE']) ||
    $_SERVER['REQUEST_METHOD'] !== 'GET' ||
    !in_array($_SERVER['REMOTE_ADDR'], array(__IPS__), true) ||
    !is_string($_SERVER['HTTP_X_RMM_PHP_PROBE']) ||
    !preg_match('/^[a-f0-9]{32}$/D', $_SERVER['HTTP_X_RMM_PHP_PROBE']) ||
    !hash_equals('__TOKEN_HASH__', hash('sha256', $_SERVER['HTTP_X_RMM_PHP_PROBE']))) {
    http_response_code(404); exit;
}
header('Content-Type: text/plain');
$ini = php_ini_loaded_file();
if (!$ini) { http_response_code(500); exit; }
$iniDigest = hash('sha256', strtolower(str_replace(chr(92), '/', $ini)));
$modules = array_unique(array_merge(get_loaded_extensions(), get_loaded_extensions(true)));
$scan = php_ini_scanned_files() ? '1' : '0';
echo 'RMM_CGI|' . $_SERVER['HTTP_X_RMM_PHP_PROBE'] . '|' . PHP_VERSION . '|' . PHP_SAPI . '|' . $iniDigest . '|' . base64_encode(implode("\n", $modules)) . '|' . $scan;
'@
    # Expiry is enforced in PHP even if the RMM process is killed before cleanup.
    $epoch = [DateTime]::SpecifyKind((New-Object DateTime(1970,1,1)),[DateTimeKind]::Utc)
    $expires = [long][Math]::Floor(([DateTime]::UtcNow - $epoch).TotalSeconds + 90)
    $code = $template.Replace('__IPS__',($ips -join ',')).Replace('__TOKEN_HASH__',$nonceDigest).Replace('__EXPIRES__',$expires.ToString([Globalization.CultureInfo]::InvariantCulture))
    $bytes = [Text.Encoding]::ASCII.GetBytes($code)
    $digest = Get-BytesSha256 $bytes
    $record = Join-Path $script:Root ('canary-'+$id+'.xml')
    $x = New-Object Xml.XmlDocument
    $n = $x.CreateElement('canary'); [void]$x.AppendChild($n)
    $n.SetAttribute('path',$file); $n.SetAttribute('sha256',$digest); $n.SetAttribute('id',$id)
    $n.SetAttribute('expiresUnix',[string]$expires)
    Write-AtomicText $record $x.OuterXml
    $created = $false
    try {
        Assert-CanaryRoot $App.PhysicalRoot
        Assert-CanaryIniSafe $App $ExpectedPhp
        $stream = [IO.File]::Open($file,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        $created = $true
        try { $stream.Write($bytes,0,$bytes.Length) } finally { $stream.Close() }
        if (-not (Test-SafePath $file $false)) { throw 'Canary path changed before request' }
        $probe = New-Object PSObject -Property @{App=$App;Binding=$Binding;UrlPath=$url;FileName=$name}
        $resp = Invoke-LocalHttpPoke $probe $nonce
        Remove-TrackedCanary $record
        $created = $false
        $body = $resp.Body.Trim()
        $pattern = '^RMM_CGI\|'+[regex]::Escape($nonce)+'\|([^|]+)\|cgi-fcgi\|([a-f0-9]{64})\|([A-Za-z0-9+/=]+)\|([01])$'
        if ($resp.StatusCode -ne 200 -or $body -notmatch $pattern) { throw "Direct local PHP canary did not return a verified CGI response: $($App.Name) (HTTP $($resp.StatusCode))" }
        $ver=$Matches[1]; $iniHash=$Matches[2]; $encodedModules=$Matches[3]; $scanned=$Matches[4]
        $ini = Join-Path ([IO.Path]::GetDirectoryName($ExpectedPhp)) 'php.ini'
        $iniExpectedHash = Get-BytesSha256 ([Text.Encoding]::UTF8.GetBytes($ini.Replace('\','/').ToLowerInvariant()))
        if ($ver -cne (Get-RuntimeVersion $ExpectedPhp) -or $iniHash -cne $iniExpectedHash -or $scanned -ne '0') {
            throw "Live PHP version, primary INI, or additional INI files differ from expected: $($App.Name)"
        }
        $moduleText = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($encodedModules))
        $modules = @($moduleText -split '\r?\n' | Where-Object { $_ } | Sort-Object -Unique)
        if ($modules.Count -eq 0 -or $modules -notcontains 'Core') { throw 'PHP canary extension evidence incomplete' }
        if (@(Get-RuntimeProcesses | Where-Object { $_.Path -ieq $ExpectedPhp -and $_.Pool -ieq $App.Pool }).Count -eq 0) { throw "Expected CGI process not observed in pool $($App.Pool)" }
        Write-Detail "Verified live CGI/INI/modules for $($App.Name): PHP $ver; modules=$($modules.Count)"
        return (New-Object PSObject -Property @{Version=$ver;Modules=$modules})
    } finally {
        if ($created) { Remove-TrackedCanary $record }
        elseif ([IO.File]::Exists($record)) { [IO.File]::Delete($record) }
    }
}

function Capture-BaselineProbes($AllApps,$ActiveApps,[string]$OldPhp) {
    $records = @(); $wokePools = @{}
    foreach ($app in $ActiveApps) {
        $probe = Resolve-AutoProbe $AllApps $app $OldPhp
        if (-not $probe) { throw "No safe root PHP entrypoint/binding for active app: $($app.Name)" }
        $proof = Invoke-LiveCanary $app $probe.Binding $OldPhp
        $resp = Invoke-LocalHttpPoke $probe
        if ($resp.StatusCode -lt 200 -or $resp.StatusCode -ge 400 -or (Test-FatalPhpBody $resp.Body)) {
            throw "Baseline PHP site '$($app.Name)' not healthy (HTTP $($resp.StatusCode))"
        }
        $wokePools[$app.Pool] = $true
        $records += (New-Object PSObject -Property @{
            App=$app; Probe=$probe; BaselineStatus=$resp.StatusCode
            BaselineLocation=$resp.Location; WokePhp=$true; Modules=@($proof.Modules)
        })
        Write-Detail "Baseline HTTP behavior recorded: $($app.Name) HTTP $($resp.StatusCode); direct CGI separately verified"
        Write-ReportEvent 'APPLICATION_BASELINE' 'PASS' ('Pool='+$app.Pool) $app.Name ('Live CGI/INI; extensions='+$proof.Modules.Count+'; HTTP '+$resp.StatusCode)
    }
    return (New-Object PSObject -Property @{Records=$records; WokePools=@($wokePools.Keys)})
}

function Verify-DifferentialProbes($AllApps,$Baseline,[string]$ExpectedPhp,[int]$Retries,$AdditionalModules=$null) {
    foreach ($rec in $Baseline.Records) {
        $ok = $false; $lastErr = ''
        for ($attempt=0; $attempt -lt $Retries; $attempt++) {
            try {
                $currentApp = @($AllApps | Where-Object { $_.Name -ceq $rec.App.Name -and $_.Pool -ceq $rec.App.Pool })
                if ($currentApp.Count -ne 1) { throw 'Application mapping changed' }
                $freshProbe = Resolve-AutoProbe $AllApps $currentApp[0] $ExpectedPhp
                if (-not $freshProbe -or $freshProbe.UrlPath -cne $rec.Probe.UrlPath) { throw "Effective FastCGI probe mapping changed for $($rec.App.Name)" }
                $proof = Invoke-LiveCanary $currentApp[0] $freshProbe.Binding $ExpectedPhp
                $required = @(@($rec.Modules) + @($AdditionalModules) | Where-Object { $_ } | Sort-Object -Unique)
                $missing = @($required | Where-Object { $proof.Modules -notcontains $_ })
                if ($missing.Count -ne 0) { throw ('Live migrated INI lost modules: '+($missing -join ',')) }
                $resp = Invoke-LocalHttpPoke $freshProbe
                if ($resp.StatusCode -ge 500 -or (Test-FatalPhpBody $resp.Body)) { throw "HTTP/PHP regression (HTTP $($resp.StatusCode))" }
                if ($rec.BaselineStatus -ne $resp.StatusCode -or ($resp.StatusCode -ge 300 -and $resp.Location -cne $rec.BaselineLocation)) {
                    throw "HTTP status or redirect changed ($($rec.BaselineStatus) -> $($resp.StatusCode))"
                }
                $ok = $true
                Write-Detail "Direct CGI/INI/modules and HTTP behavior verified: $($rec.App.Name)"
                $checkType = 'APPLICATION_POST_CUTOVER'; if ($script:Recovering) { $checkType = 'APPLICATION_ROLLBACK' }
                Write-ReportEvent $checkType 'PASS' ('Pool='+$rec.App.Pool) $rec.App.Name ('Live CGI/INI; extension and HTTP parity; HTTP '+$resp.StatusCode)
                break
            } catch {
                $lastErr = $_.Exception.Message
                if ($attempt -lt ($Retries - 1)) { Start-Sleep -Seconds 3 }
            }
        }
        if (-not $ok) {
            $checkType = 'APPLICATION_POST_CUTOVER'; if ($script:Recovering) { $checkType = 'APPLICATION_ROLLBACK' }
            Write-ReportEvent $checkType 'FAIL' $lastErr $rec.App.Name 'Live verification failed'
            throw "Post-cutover PHP parity failed on $($rec.App.Name): $lastErr"
        }
    }
}

function Restart-AffectedPools($Pools,[bool]$AllowStartIfStopped=$false) {
    foreach ($pool in $Pools) {
        $state = (Invoke-AppCmd @('list','apppool',$pool,'/text:state')).Trim()
        if ($state -ine 'Started') {
            if ($AllowStartIfStopped -or $script:Recovering) {
                Write-Detail "Starting stopped application pool during recovery: $pool"
                [void](Invoke-AppCmd @('start','apppool',('/apppool.name:' + $pool)))
                continue
            }
            throw "Pool not started: $pool"
        }
        [void](Invoke-AppCmd @('recycle','apppool',('/apppool.name:' + $pool)))
    }
}

function Set-StagedIISMapping($Doc,$Candidate,[string]$NewCgi,[string]$NewDir) {
    $node = $Candidate.Node
    $node.SetAttribute('fullPath',$NewCgi)
    $monitor = $node.GetAttribute('monitorChangesTo')
    if ($monitor) {
        $resMon = $null
        if ($monitor.Trim() -ieq 'php.ini') { $resMon = Join-Path $Candidate.Directory 'php.ini' }
        else { $resMon = Resolve-LocalPath $monitor }
        if ($resMon -ine (Join-Path $Candidate.Directory 'php.ini')) { throw 'Custom FastCGI monitorChangesTo requires review' }
        $node.SetAttribute('monitorChangesTo',(Join-Path $NewDir 'php.ini'))
    }
    $envs = $node.SelectSingleNode('environmentVariables')
    if (-not $envs) { $envs = $Doc.CreateElement('environmentVariables'); [void]$node.AppendChild($envs) }
    foreach ($name in @('PHPRC','PHP_INI_SCAN_DIR')) {
        $existing = @($envs.SelectNodes('environmentVariable') | Where-Object { $_.GetAttribute('name') -ieq $name })
        if ($existing.Count -gt 1) { throw 'Duplicate FastCGI environment setting' }
        if ($existing.Count -eq 1) { $e = $existing[0] } else {
            $e = $Doc.CreateElement('environmentVariable'); $e.SetAttribute('name',$name); [void]$envs.AppendChild($e)
        }
        $value = $NewDir; if ($name -eq 'PHP_INI_SCAN_DIR') { $value = Join-Path $NewDir '_rmm-empty-ini' }
        $e.SetAttribute('value',$value)
    }
    $count = 0
    foreach ($handler in $Doc.SelectNodes('/configuration/system.webServer/handlers/add[@scriptProcessor] | /configuration/location/system.webServer/handlers/add[@scriptProcessor]')) {
        if (Test-FastHandler $handler $Candidate.Path) {
            if ($handler.GetAttribute('scriptProcessor') -match '\|') { throw 'Custom handler arguments; manual review' }
            $handler.SetAttribute('scriptProcessor',$NewCgi); $count++
        }
    }
    if ($count -eq 0) { throw 'No central handler found for the selected runtime' }
    return $count
}

function Assert-RunBudget {
    if ($script:Recovering) {
        if ($script:RecoveryTimer -and $script:RecoveryTimer.Elapsed.TotalSeconds -gt 900) { throw 'Recovery execution budget exceeded' }
    } elseif ($Timer.Elapsed.TotalSeconds -gt $MaxRunSeconds) { throw 'Local execution budget exceeded' }
}

function Short-Status([string]$Text) {
    $t = ($Text -replace '(?i)(password|client_secret|token|connectionString)\s*=\s*[^\s|]+','$1=[redacted]' -replace '[\x00-\x1f\x7f]+',' ' -replace '\s+',' ').Trim()
    if ($t.Length -gt $FieldLimit) { $t = $t.Substring(0,$FieldLimit-3)+'...' }
    return $t
}

function Write-Detail([string]$Text) {
    $line = [DateTime]::UtcNow.ToString('o') + ' | ' + ($Text -replace '[\r\n]+',' ')
    if ($script:Log) {
        for ($i=0; $i -lt 5; $i++) {
            try { [IO.File]::AppendAllText($script:Log,$line+"`r`n",[Text.Encoding]::UTF8); break }
            catch { if ($i -lt 4) { Start-Sleep -Milliseconds 50 } }
        }
    }
    if ($ShowProgress) { Write-Host $line }
}

function Write-AtomicText([string]$Path,[string]$Text) {
    $id = [Guid]::NewGuid().ToString('N')
    $tmp = $Path+'.'+$id+'.tmp'
    $bak = $Path+'.'+$id+'.bak'
    $committed = $false
    try {
        [IO.File]::WriteAllText($tmp,$Text,[Text.Encoding]::UTF8)
        Set-TrustedOwner $tmp $false
        for ($i=0; $i -lt 6; $i++) {
            try {
                if ([IO.File]::Exists($Path)) {
                    # PS2/5.1 may coerce null string arguments to empty path. Real backup path is intentional.
                    [IO.File]::Replace($tmp,$Path,$bak)
                } else { [IO.File]::Move($tmp,$Path) }
                $committed = $true
                Set-TrustedOwner $Path $false
                break
            } catch {
                # File.Replace can fail mid-operation; do not retry with missing destination/source.
                if ($i -eq 5 -or [IO.File]::Exists($bak) -or -not [IO.File]::Exists($tmp)) { throw }
                Start-Sleep -Milliseconds 60
            }
        }
    } finally {
        try { if ([IO.File]::Exists($tmp)) { [IO.File]::Delete($tmp) } } catch {}
        if ($committed) { try { if ([IO.File]::Exists($bak)) { [IO.File]::Delete($bak) } } catch {} }
    }
}

function ConvertTo-ReportCell($Value) {
    $v = [string]$Value
    # Protect spreadsheet consumers against formula injection. Do not write HTTP bodies or token values.
    $v = $v -replace '(?i)(password|client_secret|token|connectionString)\s*=\s*[^\s|]+','$1=[redacted]' -replace '[\x00-\x1f\x7f]+',' '
    if ($v -match '^\s*[=+@\-|]') { $v = "'"+$v }
    return ('"'+$v.Replace('"','""')+'"')
}

function Set-ReportTarget([string]$Path,[string]$OriginalVersion,[string]$TargetVersion,[string]$Architecture) {
    $script:ReportContext = @{OriginalPath=$Path;OriginalVersion=$OriginalVersion;TargetVersion=$TargetVersion;Architecture=$Architecture;TargetPath='';Pools='';Applications=''}
    if ($Path -and $script:ReportMappings.ContainsKey($Path)) {
        $m = @($script:ReportMappings[$Path])
        $script:ReportContext.Pools = (@($m | ForEach-Object { $_.Pool } | Sort-Object -Unique) -join '; ')
        $script:ReportContext.Applications = (@($m | ForEach-Object { $_.App } | Sort-Object -Unique) -join '; ')
    }
}

function Initialize-RunReport {
    try {
        $dir = Join-Path $script:Root 'reports'
        if (-not [IO.Directory]::Exists($dir)) { [void][IO.Directory]::CreateDirectory($dir); Set-TrustedOwner $dir $true }
        Assert-ProtectedDirectory $dir $true
        $path = Join-Path $dir ('remediation-'+[DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')+'-'+$script:ReportRunId+'.csv')
        if ([IO.File]::Exists($path)) { throw 'Report filename already exists' }
        $script:ReportLines = New-Object 'System.Collections.Generic.List[string]'
        $script:ReportLines.Add('Utc,ComputerName,RunId,Mode,Event,TransactionId,OriginalPath,OriginalVersion,TargetVersion,TargetPath,Architecture,AffectedPools,AffectedApplications,Application,Outcome,Verification,Reason,ElapsedSeconds')
        Write-AtomicText $path (($script:ReportLines.ToArray() -join "`r`n")+"`r`n")
        Assert-ProtectedFile $path
        $script:RunReport = $path
        Write-Detail ('Structured report: '+$path)
    } catch { $script:ReportFailed = $true; Write-Detail ('Structured report initialization failed: '+$_.Exception.Message) }
}

function Write-ReportEvent([string]$Event,[string]$Outcome,[string]$Reason,[string]$Application='', [string]$Verification='') {
    if (-not $script:RunReport) { return }
    try {
        $c = $script:ReportContext
        $fields = @([DateTime]::UtcNow.ToString('o'),$env:COMPUTERNAME,$script:ReportRunId,$Mode,$Event,$script:Tx,$c.OriginalPath,$c.OriginalVersion,$c.TargetVersion,$c.TargetPath,$c.Architecture,$c.Pools,$c.Applications,$Application,$Outcome,$Verification,$Reason,([Math]::Round($Timer.Elapsed.TotalSeconds,2).ToString([Globalization.CultureInfo]::InvariantCulture)))
        $cells = @()
        foreach ($field in $fields) { $cells += (ConvertTo-ReportCell $field) }
        $script:ReportLines.Add(($cells -join ','))
        Assert-ProtectedDirectory ([IO.Path]::GetDirectoryName($script:RunReport)) $true
        if ([IO.File]::Exists($script:RunReport)) { Assert-ProtectedFile $script:RunReport }
        Write-AtomicText $script:RunReport (($script:ReportLines.ToArray() -join "`r`n")+"`r`n")
    } catch { $script:ReportFailed = $true; Write-Detail ('Structured report write failed: '+$_.Exception.Message) }
}

function Set-Status([string]$Phase,[string]$Reason) {
    if ($Mode -eq 'Audit') { Write-Detail ($Phase+' | '+$Reason); Write-ReportEvent 'PHASE' $Phase $Reason; Set-ResultOnly $Phase $Reason; return }
    $script:Phase = $Phase
    $text = $Phase
    if ($script:Tx) { $text += ' | TX='+$script:Tx }
    if ($Reason) { $text += ' | '+$Reason }
    $script:StatusLine = Short-Status $text
    try {
        if ($script:PlanDir -and [IO.Directory]::Exists($script:PlanDir)) {
            Write-AtomicText (Join-Path $script:PlanDir 'state.txt') $script:StatusLine
        }
        if ($script:Journal) { Write-AtomicText $script:Journal $script:StatusLine }
    } catch {
        # Sticky within this invocation: never proceed to another candidate after losing a journal write.
        $script:JournalWriteFailed = $true
        throw ('State journal write failed: '+$_.Exception.Message)
    }
    Write-Detail $text
    Write-ReportEvent 'PHASE' $Phase $Reason
}

function Set-ResultOnly([string]$Phase,[string]$Reason) {
    $script:StatusLine = Short-Status ($Phase+' | '+$Reason)
    if ($ShowProgress) { Write-Host $script:StatusLine }
}

function Test-TrustedSid([string]$Sid) {
    return (@('S-1-5-18','S-1-5-32-544',$script:CurrentSid,$script:TrustedInstallerSid) -contains $Sid)
}

function Assert-ProtectedDirectory([string]$Path,[bool]$Strict) {
    if (-not (Test-SafePath $Path $true)) { throw "Unsafe protected-directory path: $Path" }
    $acl = [IO.Directory]::GetAccessControl($Path)
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if (-not (Test-TrustedSid $owner)) { throw "Untrusted directory owner ($owner): $Path" }
    $mask = [int]([Security.AccessControl.FileSystemRights]'DeleteSubdirectoriesAndFiles,ChangePermissions,TakeOwnership,Delete') -bor 0x50000000
    if ($Strict) {
        $mask = $mask -bor [int]([Security.AccessControl.FileSystemRights]'WriteData,AppendData,WriteAttributes,WriteExtendedAttributes')
    }
    foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { continue }
        if ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
        if (-not (Test-TrustedSid $rule.IdentityReference.Value) -and ([int]$rule.FileSystemRights -band $mask)) {
            throw "Untrusted directory write/delete rights: $Path"
        }
    }
}

function Assert-ProtectedFile([string]$Path) {
    if (-not (Test-SafePath $Path $false)) { throw "Unsafe protected file: $Path" }
    $acl = [IO.File]::GetAccessControl($Path)
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if (-not (Test-TrustedSid $owner)) { throw "Untrusted file owner ($owner): $Path" }
    $mask = [int]([Security.AccessControl.FileSystemRights]'WriteData,AppendData,WriteAttributes,WriteExtendedAttributes,Delete,ChangePermissions,TakeOwnership') -bor 0x50000000
    foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and
            -not (Test-TrustedSid $rule.IdentityReference.Value) -and
            ([int]$rule.FileSystemRights -band $mask)) {
            throw "Untrusted file write rights: $Path"
        }
    }
}

function Initialize-State {
    $script:CurrentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $script:TrustedInstallerSid = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    $pf = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
    if (-not $pf) { throw 'Program Files unavailable' }
    Assert-ProtectedDirectory ([IO.Path]::GetPathRoot($pf)) $false
    Assert-ProtectedDirectory $pf $true
    $script:Root = Join-Path $pf 'RMM-PHPRemediation'
    if (-not [IO.Directory]::Exists($script:Root)) {
        if ($Mode -eq 'Status') { return }
        $sec = New-Object Security.AccessControl.DirectorySecurity
        $sec.SetAccessRuleProtection($true,$false)
        foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
            $id = New-Object Security.Principal.SecurityIdentifier($sid)
            $rule = New-Object Security.AccessControl.FileSystemAccessRule($id,[Security.AccessControl.FileSystemRights]::FullControl,[Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit',[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow)
            $sec.AddAccessRule($rule)
        }
        [void][IO.Directory]::CreateDirectory($script:Root,$sec)
        Set-TrustedOwner $script:Root $true
    }
    Assert-ProtectedDirectory $script:Root $true
    foreach ($entry in [IO.Directory]::GetFileSystemEntries($script:Root)) {
        $a = [IO.File]::GetAttributes($entry)
        if ($a -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse point in protected transaction root' }
        if ($a -band [IO.FileAttributes]::Directory) { Assert-ProtectedDirectory $entry $true } else { Assert-ProtectedFile $entry }
    }
    $script:Journal = Join-Path $script:Root 'status.txt'
    $script:Log = Join-Path $script:Root 'Remediation.log'
    $script:LockPath = Join-Path $script:Root 'remediation.lock'
    $script:QuarantinePath = Join-Path $script:Root 'quarantine.xml'
}

function Open-RunLock {
    try {
        $script:Lock = [IO.File]::Open($script:LockPath,[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
        Set-TrustedOwner $script:LockPath $false
        return $true
    } catch { return $false }
}

function Read-State {
    if ($script:Journal -and [IO.File]::Exists($script:Journal)) {
        $f = [IO.File]::Open($script:Journal,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
        try { $r = New-Object IO.StreamReader($f); try { return $r.ReadToEnd().Trim() } finally { $r.Close() } } finally { $f.Close() }
    }
    return 'NOT RUN'
}

function Test-PendingPhase([string]$State) {
    return ($State -match '^(CUTOVER IN PROGRESS|VERIFYING|ROLLBACK|RECOVERY REQUIRED)(?:\s*\||$)')
}

function Test-KnownPhase([string]$State) {
    return ($State -match '^(NOT RUN|NOT APPLICABLE|STAGING|CUTOVER IN PROGRESS|VERIFYING|ROLLBACK|RECOVERY REQUIRED|PATCHED|ROLLED BACK - QUARANTINED|ROLLED BACK - REVIEW|ABANDONED - NO IIS CHANGES|IIS BASELINE MET|MANUAL REVIEW|PARTIAL - REVIEW|REMEDIATED|REMEDIATION FAILED - REVIEW LOG)(?:\s*\||$)')
}

function Read-ValidatedRunState {
    $raw = Read-State
    $pendingIds = @{}
    $bad = (-not (Test-KnownPhase $raw))
    if (Test-PendingPhase $raw) {
        if ($raw -match 'TX=([a-f0-9]{12})(?:\s|\||$)') { $pendingIds[$Matches[1]] = $true }
        else { $bad = $true }
    }
    foreach ($dir in [IO.Directory]::GetDirectories($script:Root,'tx-*')) {
        $name = [IO.Path]::GetFileName($dir)
        if ($name -notmatch '^tx-([a-f0-9]{12})$') { throw 'Unexpected transaction directory identity' }
        $id = $Matches[1]
        Assert-ProtectedDirectory $dir $true
        $stateFile = Join-Path $dir 'state.txt'
        $planFile = Join-Path $dir 'plan.xml'
        if (-not [IO.File]::Exists($stateFile)) {
            if ([IO.File]::Exists($planFile)) { $pendingIds[$id] = $true }
            continue
        }
        Assert-ProtectedFile $stateFile
        $state = [IO.File]::ReadAllText($stateFile).Trim()
        if (-not (Test-KnownPhase $state) -or $state -notmatch ('(?:^|\|\s*)TX='+$id+'(?:\s|\||$)')) {
            # A damaged transaction journal is recoverable only when a protected plan survives.
            if ([IO.File]::Exists($planFile)) { $pendingIds[$id] = $true }
            else { throw "Invalid transaction journal without recovery plan: $id" }
        } elseif (Test-PendingPhase $state) { $pendingIds[$id] = $true }
    }
    if ($pendingIds.Count -gt 1) { throw 'Multiple unresolved transaction journals; automatic changes blocked' }
    if ($pendingIds.Count -eq 1) {
        $id = @($pendingIds.Keys)[0]
        if ((Test-PendingPhase $raw) -and $raw -match ('TX='+$id+'(?:\s|\||$)')) { return $raw }
        return ('RECOVERY REQUIRED | TX='+$id+' | Recovered from protected transaction journal')
    }
    if ($bad) { throw 'Global journal is malformed; automatic changes blocked' }
    # Missing global journal is not a recovery error when no interrupted transaction exists.
    return $raw
}

function Get-FileManifest([string]$Directory) {
    $lines = New-Object System.Collections.Generic.List[string]
    $stack = New-Object System.Collections.Stack
    $stack.Push($Directory)
    while ($stack.Count -gt 0) {
        Assert-RunBudget
        $dir = [string]$stack.Pop()
        Assert-ProtectedDirectory $dir $true
        foreach ($e in [IO.Directory]::GetFileSystemEntries($dir)) {
            $attr = [IO.File]::GetAttributes($e)
            if ($attr -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse point in staged runtime' }
            if ($attr -band [IO.FileAttributes]::Directory) { $stack.Push($e) }
            else {
                Assert-ProtectedFile $e
                $rel = $e.Substring($Directory.Length+1)
                $lines.Add((Get-Sha256 $e)+'|'+$rel)
            }
        }
    }
    return (($lines.ToArray() | Sort-Object) -join "`n")
}

function Test-Environment($Doc,$ActivePools,$Candidate) {
    $old = $Candidate.Directory
    foreach ($pool in $ActivePools) {
        $nodes = @($Doc.SelectNodes('/configuration/system.applicationHost/applicationPools/applicationPoolDefaults/environmentVariables/add'))
        foreach ($n in $Doc.SelectNodes('/configuration/system.applicationHost/applicationPools/add')) {
            if ($n.GetAttribute('name') -ieq $pool) { $nodes += @($n.SelectNodes('environmentVariables/add')) }
        }
        foreach ($n in $nodes) {
            $name = $n.GetAttribute('name'); $val = $n.GetAttribute('value')
            if ($name -match '^(PHPRC|PHP_INI_SCAN_DIR|PHP_VALUE|PHP_ADMIN_VALUE)$' -or $val.IndexOf($old,[StringComparison]::OrdinalIgnoreCase) -ge 0) {
                throw "Pool-specific PHP environment requires review: $pool"
            }
        }
        if ((Invoke-AppCmd @('list','apppool',$pool,'/text:state')).Trim() -ine 'Started') {
            throw "Active PHP application pool not started: $pool"
        }
    }
    foreach ($n in $Doc.SelectNodes('//fastCgi/applicationDefaults/environmentVariables/environmentVariable')) {
        if ($n.GetAttribute('name') -match '^(PHPRC|PHP_INI_SCAN_DIR|PHP_VALUE|PHP_ADMIN_VALUE)$' -or $n.GetAttribute('value').IndexOf($old,[StringComparison]::OrdinalIgnoreCase) -ge 0) { throw 'Inherited FastCGI PHP environment requires review' }
    }
    foreach ($scope in @('Machine','Process')) {
        $path = [Environment]::GetEnvironmentVariable('PATH',$scope)
        if ($path -and $path.IndexOf($old,[StringComparison]::OrdinalIgnoreCase) -ge 0) { throw 'Old runtime is in external PATH; DLL resolution requires review' }
    }
}

function Get-Win32Rows([string]$Class,[string]$Alias,[string[]]$Fields) {
    $wmic = Join-Path $env:windir 'System32\wbem\wmic.exe'
    $failures = @()
    if (Test-SafePath $wmic $false) {
        try {
            $raw = Invoke-NativeCommand $wmic @($Alias,'get',($Fields -join ','),'/value') 60
            $rows = @(); $row = @{}
            $fieldPattern = '^(' + (($Fields | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')=(.*)$'
            foreach ($line in ($raw -split '\r?\n')) {
                $line = $line.Trim().TrimStart([char]0xfeff)
                if (-not $line) { continue }
                if ($line -notmatch $fieldPattern) { throw 'Unrecognized WMIC record' }
                if ($row.ContainsKey($Matches[1])) { throw 'Incomplete WMIC record' }
                $row[$Matches[1]] = $Matches[2]
                if ($row.Count -eq $Fields.Count) {
                    $rows += New-Object PSObject -Property $row
                    $row = @{}
                }
            }
            if ($row.Count -ne 0 -or $rows.Count -eq 0) { throw 'Empty or incomplete WMIC results' }
            if ($Class -eq 'Win32_Process' -and -not @($rows | Where-Object { [string]$_.ProcessId -eq [string]$PID }).Count) { throw 'WMIC snapshot lacks current process' }
            return $rows
        } catch { $failures += "WMIC: $($_.Exception.Message)" }
    }
    foreach ($method in @('Get-CimInstance','Get-WmiObject')) {
        if (-not (Get-Command $method -ErrorAction SilentlyContinue)) { continue }
        try {
            $rows = @(& $method $Class -ErrorAction Stop | Select-Object -Property $Fields)
            if ($rows.Count -eq 0) { throw 'No records' }
            if ($Class -eq 'Win32_Process' -and -not @($rows | Where-Object { [string]$_.ProcessId -eq [string]$PID }).Count) { throw 'Snapshot lacks current process' }
            return $rows
        } catch { $failures += "$method : $($_.Exception.Message)" }
    }
    throw "Win32 discovery failed ($Class): $($failures -join '; ')"
}

function Get-ProcessRows {
    Get-Win32Rows 'Win32_Process' 'process' @('ExecutablePath','Name','ParentProcessId','ProcessId')
}

function Get-WorkerMap {
    $xml = Read-SafeXml (Invoke-AppCmd @('list','wp','/xml'))
    $map = @{}
    foreach ($wp in $xml.SelectNodes('//WP')) {
        $pidText = $wp.GetAttribute('WP.NAME'); $pool = $wp.GetAttribute('APPPOOL.NAME')
        if ($pidText -notmatch '^\d+$' -or -not $pool) { throw 'Unrecognized AppCmd worker-process output' }
        $map[$pidText] = $pool
    }
    return ,$map
}

function Get-RuntimeProcesses {
    $rows = @(Get-ProcessRows)
    $workers = Get-WorkerMap
    $byId = @{}
    foreach ($r in $rows) {
        if ([string]$r.ProcessId -notmatch '^\d+$' -or [string]$r.ParentProcessId -notmatch '^\d+$' -or -not $r.Name -or $byId.ContainsKey([string]$r.ProcessId)) { throw 'Incomplete or duplicate process metadata' }
        $byId[[string]$r.ProcessId] = $r
    }
    foreach ($r in $rows) {
        if ($r.Name -notmatch '^php(?:-cgi|-win)?\.exe$') { continue }
        if (-not $r.ExecutablePath) {
            # Draining php-cgi processes frequently exit mid-WMI query with null ExecutablePath.
            $again = @(Get-ProcessRows | Where-Object { [string]$_.ProcessId -eq [string]$r.ProcessId -and $_.Name -ieq $r.Name })
            if ($again.Count -eq 0) { continue }
            if ($again.Count -eq 1 -and $again[0].ExecutablePath -and [string]$again[0].ParentProcessId -eq [string]$r.ParentProcessId) { $r = $again[0] }
            else { throw 'A persistent running PHP executable path is unreadable; retry with new snapshot' }
        }
        $pool = ''; $parentId = [string]$r.ParentProcessId; $seen = @{}
        while ($parentId -and $byId.ContainsKey($parentId) -and -not $seen.ContainsKey($parentId)) {
            $seen[$parentId] = $true
            if ($workers.ContainsKey($parentId) -and $byId[$parentId].Name -ieq 'w3wp.exe') { $pool = $workers[$parentId]; break }
            $parentId = [string]$byId[$parentId].ParentProcessId
        }
        $resolved = Resolve-LocalPath $r.ExecutablePath
        if (-not $resolved) { throw 'Running PHP executable has an unresolved path' }
        New-Object PSObject -Property @{Path=$resolved; Pool=$pool; ProcessId=$r.ProcessId; Name=$r.Name}
    }
}

function Assert-NoNonIISFastCgiConsumers($Candidate,$MappedPools) {
    $prefix = $Candidate.Directory.TrimEnd('\')+'\'
    foreach ($r in @(Get-RuntimeProcesses)) {
        if (-not $r.Path) { continue }
        if ($r.Path.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)) {
            # Allow transient CLI php.exe tasks (since legacy folder is preserved untouched); block non-IIS php-cgi/php-win daemons.
            if ($r.Name -ieq 'php-cgi.exe' -and (-not $r.Pool -or $MappedPools -notcontains $r.Pool)) {
                throw 'Selected php-cgi.exe is actively hosted by a non-IIS or unmapped FastCGI consumer'
            }
            if ($r.Name -ieq 'php-win.exe') {
                throw 'Selected PHP directory has an active php-win.exe consumer'
            }
        }
        if ($r.Pool -and $MappedPools -contains $r.Pool -and $r.Name -ieq 'php-cgi.exe' -and $r.Path -ine $Candidate.Path) {
            throw "Affected pool '$($r.Pool)' is actively running a different PHP binary ($($r.Path))"
        }
    }
}

function Wait-RuntimeProof([string]$Old,[string]$New,$RequiredPools,$ProbeRecords,$AllActivePools) {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $probeByPool = @{}
    if ($ProbeRecords) {
        foreach ($pr in $ProbeRecords) {
            if (-not $probeByPool.ContainsKey($pr.App.Pool)) { $probeByPool[$pr.App.Pool] = $pr.Probe }
        }
    }
    do {
        Assert-RunBudget
        foreach ($ap in $AllActivePools) {
            if ((Invoke-AppCmd @('list','apppool',$ap,'/text:state')).Trim() -ine 'Started') {
                throw "Application pool '$ap' stopped unexpectedly after cutover (possible Rapid-Fail crash)"
            }
        }
        $rows = @(Get-RuntimeProcesses)
        $found = @{}
        $oldActive = $false
        foreach ($r in $rows) {
            if ($r.Path -ieq $Old) { $oldActive = $true }
            if ($r.Path -ieq $New -and $r.Pool) { $found[$r.Pool] = $true }
        }
        $missing = @($RequiredPools | Where-Object { -not $found.ContainsKey($_) })
        if (-not $oldActive -and $missing.Count -eq 0) {
            Write-Detail "Runtime proof verified: old CGI absent; new CGI observed in $($RequiredPools.Count) woken pool(s)"
            return
        }
        # Re-poke any pool whose php-cgi idled out while waiting for an overlapped-recycle worker to finish draining $Old.
        foreach ($mp in $missing) {
            if ($probeByPool.ContainsKey($mp)) {
                try { [void](Invoke-LiveCanary $probeByPool[$mp].App $probeByPool[$mp].Binding $New) } catch {}
            }
        }
        Start-Sleep -Seconds 3
    } while ($watch.Elapsed.TotalSeconds -lt 120)
    throw 'Runtime proof failed: old CGI still running or new CGI not observed in woken pool(s)'
}

function Get-Configuration {
    if (-not (Test-SafePath $script:Config $false)) { throw 'IIS configuration missing or unsafe' }
    $redir = Join-Path (Split-Path $script:Config -Parent) 'redirection.config'
    if (@([IO.Directory]::GetFiles((Split-Path $script:Config -Parent),'redirection.config') | Where-Object { [IO.Path]::GetFileName($_) -ieq 'redirection.config' }).Count -gt 0) {
        $rx = Read-IISXml $redir
        if ($rx.SelectNodes('//configurationRedirection[@enabled="true" or @enabled="True" or @enabled="1"]').Count) {
            throw 'Shared IIS configuration requires manual review'
        }
    }
    return ,(Read-IISXml $script:Config)
}

function Get-XmlFingerprint($Doc) {
    $builder = New-Object Text.StringBuilder
    function Add-Node($Node) {
        if ($Node.NodeType -eq [Xml.XmlNodeType]::Whitespace -or $Node.NodeType -eq [Xml.XmlNodeType]::SignificantWhitespace -or $Node.NodeType -eq [Xml.XmlNodeType]::XmlDeclaration) { return }
        if ($Node.Name -eq 'environmentVariables' -and $Node.ParentNode.Name -eq 'application' -and $Node.ParentNode.ParentNode.Name -eq 'fastCgi' -and -not $Node.Attributes.Count -and -not $Node.SelectNodes('*').Count) { return }
        $name = [string]$Node.Name
        [void]$builder.Append('N'+$name.Length+':'+$name+':'+[int]$Node.NodeType)
        if ($Node.Attributes) {
            foreach ($a in @($Node.Attributes | Sort-Object Name)) {
                $v = [string]$a.Value
                [void]$builder.Append('A'+$a.Name.Length+':'+$a.Name+':'+$v.Length+':'+$v)
            }
        }
        if ($Node.Value) { $v = [string]$Node.Value; [void]$builder.Append('V'+$v.Length+':'+$v) }
        foreach ($child in $Node.ChildNodes) { Add-Node $child }
        [void]$builder.Append('E')
    }
    Add-Node $Doc
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($builder.ToString()))).Replace('-','').ToLowerInvariant() }
    finally { $sha.Clear() }
}

function Get-PlanData([string]$Dir) {
    $pFile = Join-Path $Dir 'plan.xml'
    Assert-ProtectedFile $pFile
    $x = Read-IISXml $pFile
    $plan = $x.DocumentElement
    if ($plan.Name -ne 'plan' -or $plan.GetAttribute('tx') -notmatch '^[a-f0-9]{12}$' -or [IO.Path]::GetFileName($Dir) -cne ('tx-'+$plan.GetAttribute('tx'))) { throw 'Invalid or mismatched transaction plan' }
    $old = Resolve-LocalPath ($plan.GetAttribute('target'))
    $stage = Resolve-LocalPath ($plan.GetAttribute('stage'))
    if (-not $old -or [IO.Path]::GetFileName($old) -ine 'php-cgi.exe' -or -not $stage -or
        [IO.Path]::GetDirectoryName($stage) -ine $script:RuntimeRoot -or [IO.Path]::GetFileName($stage) -cne ('php-'+$plan.GetAttribute('version')+'-'+$plan.GetAttribute('tx'))) { throw 'Invalid transaction runtime paths' }
    return ,$plan
}

function Save-PlanData([string]$Dir,$Data,$Baseline) {
    $x = New-Object Xml.XmlDocument
    $n = $x.CreateElement('plan'); [void]$x.AppendChild($n)
    foreach ($k in $Data.Keys) { $n.SetAttribute([string]$k,[string]$Data[$k]) }
    foreach ($rec in $Baseline.Records) {
        $r = $x.CreateElement('probe')
        $r.SetAttribute('app',[string]$rec.App.Name)
        $r.SetAttribute('pool',[string]$rec.App.Pool)
        $r.SetAttribute('url',[string]$rec.Probe.UrlPath)
        $r.SetAttribute('status',[string]$rec.BaselineStatus)
        $r.SetAttribute('location',[string]$rec.BaselineLocation)
        $r.SetAttribute('modules',($rec.Modules -join '|'))
        [void]$n.AppendChild($r)
    }
    $pFile = Join-Path $Dir 'plan.xml'
    Write-AtomicText $pFile $x.OuterXml
}

function Get-ConfigNode($Config,$Location) {
    if ($Location) { return $Config.GetSection('system.webServer/handlers',$Location) }
    return $Config.GetSection('system.webServer/handlers')
}

function Invoke-NativeSwitch($FromDoc,$ToDoc,[string]$FromCgi,[string]$ToCgi,[string]$ExpectedCurrentHash,[bool]$ValidateOnly=$false) {
    $dll = Join-Path (Split-Path (Split-Path $script:Config -Parent) -Parent) 'Microsoft.Web.Administration.dll'
    if (-not (Test-SafePath $dll $false)) { throw 'Microsoft.Web.Administration is unavailable' }
    [void][Reflection.Assembly]::LoadFrom($dll)
    $mgr = New-Object Microsoft.Web.Administration.ServerManager
    try {
        $cfg = $mgr.GetApplicationHostConfiguration()
        $fc = $cfg.GetSection('system.webServer/fastCgi').GetCollection()
        $old = @($fc | Where-Object { (Resolve-LocalPath ([string]$_.GetAttributeValue('fullPath'))) -ieq $FromCgi -and -not ([string]$_.GetAttributeValue('arguments')) })
        if ($old.Count -ne 1 -or -not $old[0].IsLocallyStored) { throw 'Native FastCGI registration ambiguous' }
        $targetNode = @($ToDoc.SelectNodes('/configuration/system.webServer/fastCgi/application') | Where-Object { (Resolve-LocalPath ($_.GetAttribute('fullPath'))) -ieq $ToCgi })
        if ($targetNode.Count -ne 1) { throw 'Expected FastCGI registration ambiguous' }
        $old[0].SetAttributeValue('fullPath',$targetNode[0].GetAttribute('fullPath'))
        $fromNode = @($FromDoc.SelectNodes('/configuration/system.webServer/fastCgi/application') | Where-Object { (Resolve-LocalPath ($_.GetAttribute('fullPath'))) -ieq $FromCgi })
        $toMonitor = [string]$targetNode[0].GetAttribute('monitorChangesTo')
        $fromMonitor = ''; if ($fromNode.Count -eq 1) { $fromMonitor = [string]$fromNode[0].GetAttribute('monitorChangesTo') }
        if ($toMonitor -cne $fromMonitor) { $old[0].SetAttributeValue('monitorChangesTo',$toMonitor) }
        $envCol = $old[0].GetChildElement('environmentVariables').GetCollection()
        foreach ($name in @('PHPRC','PHP_INI_SCAN_DIR')) {
            $desired = @($targetNode[0].SelectNodes('environmentVariables/environmentVariable') | Where-Object { $_.GetAttribute('name') -ieq $name })
            $current = @($envCol | Where-Object { [string]$_.GetAttributeValue('name') -ieq $name })
            if ($desired.Count -gt 1 -or $current.Count -gt 1) { throw 'Ambiguous native FastCGI environment' }
            if ($current.Count -eq 1 -and -not $current[0].IsLocallyStored) { throw 'Inherited native FastCGI environment' }
            if ($desired.Count -eq 0) { if ($current.Count -eq 1) { [void]$envCol.Remove($current[0]) } }
            elseif ($current.Count -eq 1) { $current[0].SetAttributeValue('value',$desired[0].GetAttribute('value')) }
            else {
                $e = $envCol.CreateElement('environmentVariable')
                $e.SetAttributeValue('name',$name); $e.SetAttributeValue('value',$desired[0].GetAttribute('value'))
                [void]$envCol.Add($e)
            }
        }
        $changed = 0
        foreach ($h in $FromDoc.SelectNodes('/configuration/system.webServer/handlers/add[@scriptProcessor] | /configuration/location/system.webServer/handlers/add[@scriptProcessor]')) {
            if (-not (Test-FastHandler $h $FromCgi)) { continue }
            $loc = ''; $anc = $h.ParentNode.ParentNode.ParentNode
            if ($anc.Name -eq 'location') { $loc = $anc.GetAttribute('path') }
            $hc = (Get-ConfigNode $cfg $loc).GetCollection()
            $match = @($hc | Where-Object { [string]$_.GetAttributeValue('name') -ceq $h.GetAttribute('name') -and (Get-ProcessorPath ([string]$_.GetAttributeValue('scriptProcessor'))) -ieq $FromCgi })
            if ($match.Count -ne 1 -or -not $match[0].IsLocallyStored) { throw 'Native handler mapping ambiguous or inherited' }
            $dest = @($ToDoc.SelectNodes('/configuration/system.webServer/handlers/add[@scriptProcessor] | /configuration/location/system.webServer/handlers/add[@scriptProcessor]') | Where-Object {
                $theirLoc = ''; if ($_.ParentNode.ParentNode.ParentNode.Name -eq 'location') { $theirLoc = $_.ParentNode.ParentNode.ParentNode.GetAttribute('path') }
                $theirLoc -ceq $loc -and $_.GetAttribute('name') -ceq $h.GetAttribute('name') -and (Test-FastHandler $_ $ToCgi)
            })
            if ($dest.Count -ne 1) { throw 'Cannot resolve expected handler literal' }
            $match[0].SetAttributeValue('scriptProcessor',$dest[0].GetAttribute('scriptProcessor')); $changed++
        }
        if (-not $changed) { throw 'No native handler changes' }
        if ((Get-Sha256 $script:Config) -ne $ExpectedCurrentHash) { throw 'Concurrent IIS change before native commit' }
        if (-not $ValidateOnly) { $mgr.CommitChanges() }
    } finally { $mgr.Dispose() }
}

function Get-PlanDocs($Plan,[string]$Dir) {
    $origPath = Join-Path $Dir 'original.config'
    $expectedPath = Join-Path $Dir 'expected.config'
    Assert-ProtectedFile $origPath; Assert-ProtectedFile $expectedPath
    if ((Get-Sha256 $origPath) -ne $Plan.GetAttribute('originalHash') -or (Get-Sha256 $expectedPath) -ne $Plan.GetAttribute('expectedHash')) {
        throw 'Transaction snapshot integrity failure'
    }
    return (New-Object PSObject -Property @{Original=(Read-IISXml $origPath); Expected=(Read-IISXml $expectedPath)})
}

function Get-CentralFastCgiRegistration($Doc,[string]$Path) {
    @($Doc.SelectNodes('/configuration/system.webServer/fastCgi/application[@fullPath]') | Where-Object {
        (Resolve-LocalPath ($_.GetAttribute('fullPath'))) -ieq $Path -and -not $_.GetAttribute('arguments')
    })
}

function Get-ExactHandler($Doc,[string]$Location,[string]$Name) {
    foreach ($h in $Doc.SelectNodes('/configuration/system.webServer/handlers/add | /configuration/location/system.webServer/handlers/add')) {
        $loc = ''
        if ($h.ParentNode.ParentNode.ParentNode.Name -eq 'location') { $loc = $h.ParentNode.ParentNode.ParentNode.GetAttribute('path') }
        if ($loc -ceq $Location -and $h.GetAttribute('name') -ceq $Name) { $h }
    }
}

function Get-EnvRecord($Node,[string]$Name) {
    $v = @($Node.SelectNodes('environmentVariables/environmentVariable') | Where-Object { $_.GetAttribute('name') -ieq $Name })
    if ($v.Count -gt 1) { throw 'Duplicate transaction-owned FastCGI environment setting' }
    $present = ($v.Count -eq 1); $value = ''
    if ($present) { $value = $v[0].GetAttribute('value') }
    return (New-Object PSObject -Property @{Present=$present; Value=$value})
}

function Test-EnvEqual($A,$B) {
    return ($A.Present -eq $B.Present -and $A.Value -ceq $B.Value)
}

function Get-ScopedRollbackPlan($Live,$Before,$After,[string]$Old,[string]$New) {
    $original = @(Get-CentralFastCgiRegistration $Before $Old)
    $expected = @(Get-CentralFastCgiRegistration $After $New)
    $liveOld = @(Get-CentralFastCgiRegistration $Live $Old)
    $liveNew = @(Get-CentralFastCgiRegistration $Live $New)
    if ($original.Count -ne 1 -or $expected.Count -ne 1 -or ($liveOld.Count + $liveNew.Count) -ne 1) {
        throw 'Rollback registration has a conflicting or missing identity'
    }
    $current = $null
    if ($liveOld.Count -eq 1) { $current = $liveOld[0] } else { $current = $liveNew[0] }
    $currentPath = Resolve-LocalPath ($current.GetAttribute('fullPath'))
    $desiredLiteral = $original[0].GetAttribute('fullPath')
    $expectedLiteral = $expected[0].GetAttribute('fullPath')
    if ($current.GetAttribute('fullPath') -cne $desiredLiteral -and $current.GetAttribute('fullPath') -cne $expectedLiteral) { throw 'Concurrent change to transaction-owned FastCGI fullPath' }
    $changed = ($current.GetAttribute('fullPath') -cne $desiredLiteral)
    $currentMonitor = $current.GetAttribute('monitorChangesTo')
    $originalMonitor = $original[0].GetAttribute('monitorChangesTo')
    $expectedMonitor = $expected[0].GetAttribute('monitorChangesTo')
    $restoreMonitor = ($originalMonitor -cne $expectedMonitor)
    if ($restoreMonitor -and $currentMonitor -cne $originalMonitor -and $currentMonitor -cne $expectedMonitor) { throw 'Concurrent change to transaction-owned monitorChangesTo' }
    if ($restoreMonitor -and $currentMonitor -cne $originalMonitor) { $changed = $true }
    $envChanges = @()
    foreach ($name in @('PHPRC','PHP_INI_SCAN_DIR')) {
        $a = Get-EnvRecord $original[0] $name; $b = Get-EnvRecord $expected[0] $name
        if (Test-EnvEqual $a $b) { continue }
        $c = Get-EnvRecord $current $name
        if (-not (Test-EnvEqual $a $c) -and -not (Test-EnvEqual $b $c)) { throw "Concurrent change to transaction-owned FastCGI environment: $name" }
        if (-not (Test-EnvEqual $a $c)) {
            $changed = $true
            $envChanges += New-Object PSObject -Property @{Name=$name; Current=$c; Original=$a}
        }
    }
    $handlerChanges = @(); $originalKeys = @{}
    foreach ($h in $Before.SelectNodes('/configuration/system.webServer/handlers/add[@scriptProcessor] | /configuration/location/system.webServer/handlers/add[@scriptProcessor]')) {
        if (-not (Test-FastHandler $h $Old)) { continue }
        $loc = ''; if ($h.ParentNode.ParentNode.ParentNode.Name -eq 'location') { $loc = $h.ParentNode.ParentNode.ParentNode.GetAttribute('path') }
        $name = $h.GetAttribute('name')
        $key = $loc+'|'+$name
        if ($originalKeys.ContainsKey($key)) { throw 'Duplicate handler identity in original transaction' }
        $originalKeys[$key] = $true
        $e = @(Get-ExactHandler $After $loc $name)
        $l = @(Get-ExactHandler $Live $loc $name)
        if ($e.Count -ne 1 -or $l.Count -ne 1 -or -not (Test-FastHandler $e[0] $New)) { throw "Rollback handler identity missing or ambiguous: $loc/$name" }
        $a = $h.GetAttribute('scriptProcessor'); $b = $e[0].GetAttribute('scriptProcessor'); $c = $l[0].GetAttribute('scriptProcessor')
        if ($c -cne $a -and $c -cne $b) { throw "Concurrent change to transaction-owned handler: $loc/$name" }
        if ($l[0].GetAttribute('modules') -cne $h.GetAttribute('modules')) { throw "Handler module changed concurrently: $loc/$name" }
        if ($c -cne $a) {
            $changed = $true
            $handlerChanges += New-Object PSObject -Property @{Location=$loc;Name=$name;Current=$c;Original=$a}
        }
    }
    if ($originalKeys.Count -eq 0) { throw 'Rollback plan has no original PHP handler identity' }
    # Do not remove a registration a different administrator has since started using.
    foreach ($h in $Live.SelectNodes('//handlers/add[@scriptProcessor]')) {
        if ((Get-ProcessorPath ($h.GetAttribute('scriptProcessor'))) -ine $New) { continue }
        $loc = ''; if ($h.ParentNode.ParentNode.ParentNode.Name -eq 'location') { $loc = $h.ParentNode.ParentNode.ParentNode.GetAttribute('path') }
        if (-not $originalKeys.ContainsKey(($loc+'|'+$h.GetAttribute('name')))) { throw 'A previously unrelated handler now references the staged runtime' }
    }
    return (New-Object PSObject -Property @{
        CurrentPath=$currentPath; CurrentLiteral=$current.GetAttribute('fullPath'); OriginalLiteral=$desiredLiteral
        RestoreMonitor=$restoreMonitor; CurrentMonitor=$currentMonitor; OriginalMonitor=$originalMonitor
        EnvChanges=$envChanges; HandlerChanges=$handlerChanges; HasChanges=$changed
    })
}

function Invoke-ScopedRollback($Plan,[string]$ExpectedHash) {
    if (-not $Plan.HasChanges) { return }
    $dll = Join-Path (Split-Path (Split-Path $script:Config -Parent) -Parent) 'Microsoft.Web.Administration.dll'
    if (-not (Test-SafePath $dll $false)) { throw 'Microsoft.Web.Administration unavailable for scoped rollback' }
    [void][Reflection.Assembly]::LoadFrom($dll)
    $mgr = New-Object Microsoft.Web.Administration.ServerManager
    try {
        $cfg = $mgr.GetApplicationHostConfiguration()
        $fc = $cfg.GetSection('system.webServer/fastCgi').GetCollection()
        $node = @($fc | Where-Object { (Resolve-LocalPath ([string]$_.GetAttributeValue('fullPath'))) -ieq $Plan.CurrentPath -and -not ([string]$_.GetAttributeValue('arguments')) })
        if ($node.Count -ne 1 -or -not $node[0].IsLocallyStored -or [string]$node[0].GetAttributeValue('fullPath') -cne $Plan.CurrentLiteral) { throw 'Native rollback registration changed' }
        if ($Plan.RestoreMonitor -and $Plan.CurrentMonitor -cne $Plan.OriginalMonitor) {
            if ([string]$node[0].GetAttributeValue('monitorChangesTo') -cne $Plan.CurrentMonitor) { throw 'Native monitorChangesTo conflict' }
            $node[0].SetAttributeValue('monitorChangesTo',$Plan.OriginalMonitor)
        }
        if ($Plan.EnvChanges.Count -gt 0) {
            $envCol = $node[0].GetChildElement('environmentVariables').GetCollection()
            foreach ($change in $Plan.EnvChanges) {
                $existing = @($envCol | Where-Object { [string]$_.GetAttributeValue('name') -ieq $change.Name })
                if ($existing.Count -gt 1 -or (($existing.Count -eq 1) -ne $change.Current.Present)) { throw 'Native environment changed during rollback' }
                if ($existing.Count -eq 1 -and (-not $existing[0].IsLocallyStored -or [string]$existing[0].GetAttributeValue('value') -cne $change.Current.Value)) { throw 'Native environment conflict' }
                if (-not $change.Original.Present) { [void]$envCol.Remove($existing[0]) }
                elseif ($existing.Count -eq 1) { $existing[0].SetAttributeValue('value',$change.Original.Value) }
                else {
                    $e = $envCol.CreateElement('environmentVariable')
                    $e.SetAttributeValue('name',$change.Name); $e.SetAttributeValue('value',$change.Original.Value)
                    [void]$envCol.Add($e)
                }
            }
        }
        if ($Plan.CurrentLiteral -cne $Plan.OriginalLiteral) { $node[0].SetAttributeValue('fullPath',$Plan.OriginalLiteral) }
        foreach ($change in $Plan.HandlerChanges) {
            $hc = (Get-ConfigNode $cfg $change.Location).GetCollection()
            $h = @($hc | Where-Object { [string]$_.GetAttributeValue('name') -ceq $change.Name -and [string]$_.GetAttributeValue('scriptProcessor') -ceq $change.Current })
            if ($h.Count -ne 1 -or -not $h[0].IsLocallyStored) { throw 'Native handler changed during rollback' }
            $h[0].SetAttributeValue('scriptProcessor',$change.Original)
        }
        if ((Get-Sha256 $script:Config) -ne $ExpectedHash) { throw 'Concurrent IIS configuration edit before scoped rollback commit' }
        $mgr.CommitChanges()
    } finally { $mgr.Dispose() }
}

function Invoke-TransactionRecovery([string]$TxId,[string]$TriggerReason) {
    $script:Recovering = $true
    $script:RecoveryTimer = [Diagnostics.Stopwatch]::StartNew()
    $script:CutoverStarted = $true
    $script:Tx = $TxId
    $script:PlanDir = Join-Path $script:Root ('tx-' + $TxId)
    Assert-ProtectedDirectory $script:PlanDir $true
    $planFile = Join-Path $script:PlanDir 'plan.xml'
    if (-not (Test-SafePath $planFile $false)) {
        throw "Recovery plan missing or unsafe; cannot establish whether IIS changed (TX=$TxId)"
    }
    $plan = Get-PlanData $script:PlanDir
    $docs = Get-PlanDocs $plan $script:PlanDir
    $old = $plan.GetAttribute('target')
    $new = Join-Path ($plan.GetAttribute('stage')) 'php-cgi.exe'
    Set-ReportTarget $old ($plan.GetAttribute('oldVersion')) ($plan.GetAttribute('version')) ($plan.GetAttribute('arch'))
    $script:ReportContext.TargetPath = $new
    $script:ReportContext.Pools = $plan.GetAttribute('activePools').Replace('|','; ')
    $script:ReportContext.Applications = (@($plan.SelectNodes('probe') | ForEach-Object { $_.GetAttribute('app') }) -join '; ')
    Write-ReportEvent 'RECOVERY_START' 'IN PROGRESS' $TriggerReason
    $liveHash = Get-Sha256 $script:Config
    $live = Get-Configuration
    # Check rollback binaries and INI have not been altered since staging.
    $oldDir = [IO.Path]::GetDirectoryName($old)
    $oldHash = ((@($old,(Join-Path $oldDir 'php.exe'),(Join-Path $oldDir 'php8.dll'),(Join-Path $oldDir 'php.ini')) | ForEach-Object {
        if (-not (Test-SafePath $_ $false)) { throw 'Original rollback runtime is missing or unsafe' }
        Get-Sha256 $_
    }) -join '|')
    if ($oldHash -cne $plan.GetAttribute('sourceHash')) { throw 'Original rollback runtime or INI changed; refusing unsafe rollback' }
    $undo = Get-ScopedRollbackPlan $live $docs.Original $docs.Expected $old $new
    Set-Status 'ROLLBACK' "Restoring transaction-owned PHP FastCGI settings ($old)"
    Invoke-ScopedRollback $undo $liveHash
    $confirmed = Get-ScopedRollbackPlan (Get-Configuration) $docs.Original $docs.Expected $old $new
    if ($confirmed.HasChanges) { throw 'Scoped rollback verification failed' }
    Write-Detail 'Scoped rollback confirmed; unrelated IIS configuration was not restored from a stale backup'
    $activePools = @($plan.GetAttribute('activePools') -split '\|' | Where-Object { $_ })
    if ($activePools.Count -gt 0) {
        $restartMark = Join-Path $script:PlanDir 'rollback-restart-attempted.txt'
        if ($undo.HasChanges -or -not [IO.File]::Exists($restartMark)) {
            Write-AtomicText $restartMark ([DateTime]::UtcNow.ToString('o'))
            Restart-AffectedPools $activePools $true
        } else {
            # Avoid endlessly recycling a restored production pool on subsequent failed verification runs.
            $stillNew = @(Get-RuntimeProcesses | Where-Object { $_.Path -ieq $new -and $activePools -contains $_.Pool } | ForEach-Object {$_.Pool} | Sort-Object -Unique)
            if ($stillNew.Count -gt 0) { Restart-AffectedPools $stillNew $false }
            # Do not repeatedly start a rapid-fail pool; make incomplete restoration explicit.
            foreach ($pool in $activePools) {
                if ((Invoke-AppCmd @('list','apppool',$pool,'/text:state')).Trim() -ine 'Started') { throw "Rollback configuration restored but original pool is stopped: $pool" }
            }
        }
    }
    $restoredDoc = Get-Configuration
    $allApps = @(Get-IISApplications $restoredDoc)
    $mapped = @(Get-AffectedApplications $allApps $old)
    $records = @()
    foreach ($p in $plan.SelectNodes('probe')) {
        $apps = @($mapped | Where-Object {$_.Name -ceq $p.GetAttribute('app') -and $_.Pool -ceq $p.GetAttribute('pool')})
        if ($apps.Count -ne 1) { throw 'Original rollback probe application no longer matches' }
        $probe = Resolve-AutoProbe $allApps $apps[0] $old
        if (-not $probe -or $probe.UrlPath -cne $p.GetAttribute('url')) { throw 'Original rollback probe no longer resolves' }
        $records += New-Object PSObject -Property @{App=$apps[0]; Probe=$probe; BaselineStatus=[int]$p.GetAttribute('status'); BaselineLocation=$p.GetAttribute('location'); WokePhp=$true; Modules=@($p.GetAttribute('modules') -split '\|' | Where-Object { $_ })}
    }
    $legacyEvidence = ($records.Count -eq 0 -or @($records | Where-Object { $_.Modules.Count -eq 0 }).Count -gt 0)
    if ($records.Count -eq 0 -and $activePools.Count -gt 0) {
        $activeApps = @($mapped | Where-Object { $_.SiteState -ieq 'Started' -and $activePools -contains $_.Pool -and (Test-AppHasPhpContent $_) })
        $fresh = Capture-BaselineProbes $allApps $activeApps $old
        $records = $fresh.Records
        if (@($activePools | Where-Object { $fresh.WokePools -notcontains $_ }).Count -gt 0) { throw 'Restored old CGI but legacy rollback verification incomplete' }
    }
    $rollbackBaseline = New-Object PSObject -Property @{Records=$records; WokePools=$activePools}
    Verify-DifferentialProbes $allApps $rollbackBaseline $old 5
    Wait-RuntimeProof $new $old $activePools $records $activePools
    Add-QuarantineEntry $old ($plan.GetAttribute('version')) $TriggerReason
    $rollbackEvidence = 'Runtime process and live parity verified; application-specific tests separate'
    $rollbackResult = 'PASS'
    if ($legacyEvidence) { $rollbackEvidence = 'Original runtime and current live checks verified; historical parity evidence incomplete'; $rollbackResult = 'REVIEW' }
    if (@([IO.Directory]::GetFiles($script:Root,'canary-*.xml')).Count -gt 0) { $rollbackResult = 'REVIEW'; $rollbackEvidence += '; probe cleanup requires review' }
    Write-ReportEvent 'RUNTIME_ROLLBACK' $rollbackResult 'Original runtime restored; quarantined' '' $rollbackEvidence
    if (@([IO.Directory]::GetFiles($script:Root,'canary-*.xml')).Count -gt 0) { Set-Status 'ROLLED BACK - REVIEW' 'Old CGI restored and verified; temporary probe cleanup requires review; quarantined' }
    elseif ($legacyEvidence) { Set-Status 'ROLLED BACK - REVIEW' 'Old CGI restored and live verified; prior module/HTTP baseline incomplete; quarantined' }
    else { Set-Status 'ROLLED BACK - QUARANTINED' "Restored $old after: $TriggerReason" }
    $script:CutoverStarted = $false
    $script:Recovering = $false
}

function Invoke-RemediateCandidate([string]$TargetCgi) {
    Write-Detail "PREFLIGHT: $TargetCgi"
    $script:Tx = ''; $script:PlanDir = $null
    $configHash = Get-Sha256 $script:Config
    $doc = Get-Configuration
    $quarantine = Get-QuarantineMap
    $candidateMatches = @()
    foreach ($n in $doc.SelectNodes('/configuration/system.webServer/fastCgi/application[@fullPath]')) {
        if ((Resolve-LocalPath ($n.GetAttribute('fullPath'))) -ieq $TargetCgi) {
            $candidateMatches += @(Get-Candidate $n $quarantine)
        }
    }
    if ($candidateMatches.Count -ne 1) { throw 'Ambiguous or non-central FastCGI registration' }
    $c = $candidateMatches[0]
    if ($c.Reason -ne 'ELIGIBLE') { throw $c.Reason }

    $allApps = @(Get-IISApplications $doc)
    Test-DistributedConfig $doc $allApps $c.Path $false
    $mappedApps = @(Get-AffectedApplications $allApps $c.Path)
    if ($mappedApps.Count -eq 0) { throw 'Orphaned FastCGI entry (no IIS handler references it)' }

    $activeApps = @()
    foreach ($mappedApp in $mappedApps) {
        if (Test-AppHasPhpContent $mappedApp) {
            if ($mappedApp.SiteState -ine 'Started') { throw "Affected PHP app is not started: $($mappedApp.Name)" }
            $activeApps += $mappedApp
        }
    }
    $mappedPools = @($mappedApps | ForEach-Object { $_.Pool } | Sort-Object -Unique)
    $script:ReportContext.Pools = ($mappedPools -join '; ')
    $script:ReportContext.Applications = (@($mappedApps | ForEach-Object { $_.Name } | Sort-Object -Unique) -join '; ')
    Write-ReportEvent 'MAPPING' 'DISCOVERED' 'Effective IIS application and pool mappings'
    $activePools = @($activeApps | ForEach-Object { $_.Pool } | Sort-Object -Unique)
    $activeNames = @($activeApps | ForEach-Object { $_.Name })
    foreach ($other in $allApps) {
        if ($activePools -contains $other.Pool -and $activeNames -notcontains $other.Name) {
            throw "Affected pool is shared with another unverified application: $($other.Name)"
        }
    }

    $runRoot = $script:RuntimeRoot.TrimEnd('\')+'\'
    foreach ($v in $doc.SelectNodes('/configuration/system.applicationHost/sites/site/application/virtualDirectory')) {
        $vp = Resolve-LocalPath ($v.GetAttribute('physicalPath'))
        if ($vp -and $runRoot.StartsWith($vp.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)) {
            throw 'Managed staging path is inside an IIS web root'
        }
    }

    Test-Environment $doc $activePools $c
    Assert-NoNonIISFastCgiConsumers $c $mappedPools

    $sourceCli = Join-Path $c.Directory 'php.exe'
    if ((Get-RuntimeVersion $sourceCli) -ne $c.Version -or (Get-PEArchitecture $sourceCli) -ne $c.Architecture) {
        throw 'Source php.exe/php-cgi.exe metadata mismatch'
    }
    $sourceIni = Get-SourceIni $c
    $sourceHash = ((@($c.Path,$sourceCli,(Join-Path $c.Directory 'php8.dll'),$sourceIni) | ForEach-Object { Get-Sha256 $_ }) -join '|')

    # Layer 2A: Auto-wake dormant IIS on started PHP sites and record pre-cutover HTTP + process baseline.
    $baseline = Capture-BaselineProbes $allApps $activeApps $c.Path
    if ($activeApps.Count -eq 0 -or $baseline.Records.Count -ne $activeApps.Count -or @($activePools | Where-Object { $baseline.WokePools -notcontains $_ }).Count -ne 0) {
        throw 'No complete live baseline for every affected active PHP application and pool'
    }

    Assert-ConfigUnchanged $configHash
    $drive = New-Object IO.DriveInfo([IO.Path]::GetPathRoot($script:RuntimeRoot))
    if ($drive.AvailableFreeSpace -lt 1GB) { throw 'Less than 1 GB free on managed runtime volume' }

    $script:Tx = [Guid]::NewGuid().ToString('N').Substring(0,12)
    $script:PlanDir = Join-Path $script:Root ('tx-' + $script:Tx)
    [void][IO.Directory]::CreateDirectory($script:PlanDir)
    Set-TrustedOwner $script:PlanDir $true
    Assert-ProtectedDirectory $script:PlanDir $true
    Set-Status 'STAGING' "$($c.Version) -> $($c.Package[0]) ($($c.Path))"
    $stage = Join-Path $script:RuntimeRoot ('php-' + $c.Package[0] + '-' + $script:Tx)
    $script:ReportContext.TargetPath = Join-Path $stage 'php-cgi.exe'
    $newCgi = $null; $origPath = $null; $expectedPath = $null; $backupName = $null
    try {
        New-ProtectedRuntimeDirectory $stage $mappedPools
        Assert-ProtectedDirectory $stage $true
        Get-VerifiedPackage $c $stage

        $newCgi = Join-Path $stage 'php-cgi.exe'; $newPhp = Join-Path $stage 'php.exe'; $newCore = Join-Path $stage 'php8.dll'
        foreach ($bin in @($newCgi,$newPhp,$newCore)) {
            if ((Get-RuntimeVersion $bin) -ne $c.Package[0] -or (Get-PEArchitecture $bin) -ne $c.Architecture) {
                throw "Staged binary metadata mismatch: $([IO.Path]::GetFileName($bin))"
            }
        }
        if ([IO.File]::Exists((Join-Path $stage 'php8ts.dll'))) { throw 'Unexpected TS package' }
        [void][IO.Directory]::CreateDirectory((Join-Path $stage '_rmm-empty-ini'))

        $iniResult = Copy-ValidatedIni $sourceIni $c.Directory $stage $c.Package[0]
        Protect-StagedIni $iniResult.IniPath $mappedPools

        $banner = Invoke-NewPHP $newCgi '-n -v' $stage
        if ($banner -notmatch ('(?m)^PHP\s+' + [regex]::Escape($c.Package[0]) + '(?:\s|$)')) { throw 'Staged PHP version banner mismatch' }

        # Layer 1: Offline CGI SAPI request lifecycle + 1:1 loaded extension parity proof.
        Assert-OfflineSapiParity $stage $c.Package[0] $iniResult.ExpectedModules
        Write-ReportEvent 'OFFLINE_PREFLIGHT' 'PASS' 'Verified package and isolated CGI/extension preflight' '' 'Offline CGI and configured extension parity'

        Assert-ConfigUnchanged $configHash
        if (((@($c.Path,$sourceCli,(Join-Path $c.Directory 'php8.dll'),$sourceIni) | ForEach-Object { Get-Sha256 $_ }) -join '|') -ne $sourceHash) {
            throw 'Source PHP installation changed during staging'
        }

        $origPath = Join-Path $script:PlanDir 'original.config'
        [IO.File]::Copy($script:Config,$origPath,$false)
        Set-TrustedOwner $origPath $false
        if ((Get-Sha256 $origPath) -ne $configHash) { throw 'Original configuration snapshot hash mismatch' }

        $handlerCount = Set-StagedIISMapping $doc $c $newCgi $stage
        foreach ($attr in $doc.SelectNodes('//@*')) {
            if ($attr.Value -and $attr.Value.IndexOf($c.Path,[StringComparison]::OrdinalIgnoreCase) -ge 0) {
                throw 'Additional central IIS attribute still references old php-cgi.exe; manual review'
            }
        }
        $expectedPath = Join-Path $script:PlanDir 'expected.config'
        $doc.Save($expectedPath)
        Set-TrustedOwner $expectedPath $false

        Invoke-NativeSwitch (Read-IISXml $origPath) (Read-IISXml $expectedPath) $c.Path $newCgi $configHash $true
        $manifestPath = Join-Path $script:PlanDir 'runtime.manifest'
        [IO.File]::WriteAllText($manifestPath,(Get-FileManifest $stage),[Text.Encoding]::UTF8)
        Set-TrustedOwner $manifestPath $false

        Save-PlanData $script:PlanDir @{
            tx=$script:Tx; target=$c.Path; stage=$stage; version=$c.Package[0]; oldVersion=$c.Version; arch=$c.Architecture
            packageHash=$c.Package[2]; originalHash=$configHash; expectedHash=(Get-Sha256 $expectedPath); manifestHash=(Get-Sha256 $manifestPath)
            sourceHash=$sourceHash; handlers=$handlerCount; activePools=($activePools -join '|'); createdUtc=[DateTime]::UtcNow.ToString('o')
        } $baseline

        $backupName = 'PHP-FastCGI-' + $script:Tx
        [void](Invoke-AppCmd @('add','backup',$backupName))
        Assert-ConfigUnchanged $configHash
        $savedPlan = Get-PlanData $script:PlanDir
        [void](Get-PlanDocs $savedPlan $script:PlanDir)
        if (((@($c.Path,$sourceCli,(Join-Path $c.Directory 'php8.dll'),$sourceIni) | ForEach-Object { Get-Sha256 $_ }) -join '|') -ne $sourceHash) { throw 'Source PHP changed before cutover' }
        if ((Get-Sha256 $manifestPath) -ne $savedPlan.GetAttribute('manifestHash') -or (Get-FileManifest $stage) -cne [IO.File]::ReadAllText($manifestPath)) { throw 'Staged runtime changed before cutover' }
        Assert-ConfigUnchanged $configHash
        if ($Timer.Elapsed.TotalSeconds -gt ($MaxRunSeconds - 900)) { throw 'Insufficient execution budget for cutover and verification' }
    } catch {
        $preflightFailure = $_.Exception.Message
        if (-not $script:CutoverStarted -and $stage -and [IO.Directory]::Exists($stage)) {
            try { Assert-ProtectedDirectory $stage $true; [IO.Directory]::Delete($stage,$true) } catch { Write-Detail 'Pre-cutover stage retained for review' }
        }
        Set-Status 'ABANDONED - NO IIS CHANGES' $preflightFailure
        throw $preflightFailure
    }
    # The protected recovery plan already exists. Mark intent before either journal write;
    # if the intent cannot be persisted, abort this run without invoking any IIS mutation.
    $script:CutoverStarted = $true
    Set-Status 'CUTOVER IN PROGRESS' "$($c.Version) -> $($c.Package[0]); backup $backupName"
    try {
        Invoke-NativeSwitch (Read-IISXml $origPath) (Read-IISXml $expectedPath) $c.Path $newCgi $configHash $false
        $now = Get-Configuration
        if ((Get-XmlFingerprint $now) -ne (Get-XmlFingerprint (Read-IISXml $expectedPath))) {
            throw 'Native IIS commit differs from planned XML fingerprint'
        }
        Set-Status 'VERIFYING' "Recycling $($activePools.Count) pool(s) and verifying HTTP + process parity"
        if ($activePools.Count -gt 0) { Restart-AffectedPools $activePools $false }
        $postApps = @(Get-IISApplications $now)
        if (@(Get-AffectedApplications $postApps $c.Path).Count -gt 0) { throw 'Old php-cgi.exe still present in effective IIS mappings' }

        # Layer 2B: Post-cutover differential HTTP parity + live w3wp -> new php-cgi.exe process proof.
        Verify-DifferentialProbes $postApps $baseline $newCgi 5 $iniResult.ExpectedModules
        Wait-RuntimeProof $c.Path $newCgi $baseline.WokePools $baseline.Records $activePools
        if (@([IO.Directory]::GetFiles($script:Root,'canary-*.xml')).Count -gt 0) { throw 'Temporary probe cleanup not verified' }

        if ((Get-XmlFingerprint (Get-Configuration)) -ne (Get-XmlFingerprint (Read-IISXml $expectedPath))) {
            throw 'Concurrent IIS configuration edit detected during verification'
        }
        $note = "$($c.Version)->$($c.Package[0])"
        if ($c.Package[0] -like '8.2.*') { $note += ' (8.2 EOL IMMINENT)' }
        if ($c.Owner -match 'CLI TASK') { $note += ' [CLI task uses legacy dir]' }
        Set-Status 'PATCHED' "$note; backup=$backupName"
        Write-ReportEvent 'RUNTIME_RESULT' 'PATCHED' ('Backup='+$backupName+'; old binaries retained') '' 'Live CGI/INI, extensions, HTTP parity and process mapping verified; app-specific checks separate' 
        $script:CutoverStarted = $false
        return $note
    } catch {
        $cause = $_.Exception.Message
        Write-Detail "CUTOVER VERIFICATION FAILURE ($($c.Path)): $cause"
        Write-ReportEvent 'RUNTIME_RESULT' 'CUTOVER_FAILED' $cause '' 'Rollback required' 
        Invoke-TransactionRecovery $script:Tx $cause
        throw "Rolled back $($c.Version)->$($c.Package[0]): $cause"
    }
}

function Assert-ConfigUnchanged([string]$Hash) {
    if ((Get-Sha256 $script:Config) -ne $Hash) { throw 'IIS configuration changed concurrently; retry on next RMM window' }
}

function Find-NonFastCgiPhpHandlers($Doc,$Apps) {
    $problems = @()
    $registrations = @($Doc.SelectNodes('/configuration/system.webServer/fastCgi/application[@fullPath]'))
    foreach ($app in $Apps) {
        try {
            $hx = Read-SafeXml (Invoke-AppCmd @('list','config',$app.Name,'/section:system.webServer/handlers','/config:*'))
            foreach ($h in $hx.SelectNodes('//handlers/add')) {
                $sp = [string]$h.GetAttribute('scriptProcessor'); $mod = [string]$h.GetAttribute('modules')
                if ($sp -notmatch '(?i)php' -and $h.GetAttribute('path') -notmatch '(?i)\.php(?:$|\*)') { continue }
                if ($mod -notmatch '(?:^|,)\s*FastCgiModule\s*(?:,|$)') {
                    $problems += "Non-FastCGI PHP handler ($mod) on $($app.Name)"; continue
                }
                $path = Get-ProcessorPath $sp
                if ($path) {
                    if (-not $script:ReportMappings.ContainsKey($path)) { $script:ReportMappings[$path] = @() }
                    $script:ReportMappings[$path] += (New-Object PSObject -Property @{Pool=$app.Pool;App=$app.Name})
                }
                $parts = @($sp -split '\|',2)
                $arg = ''; if ($parts.Count -eq 2) { $arg = $parts[1] }
                $linked = @($registrations | Where-Object { (Resolve-LocalPath ($_.GetAttribute('fullPath'))) -ieq $path -and $_.GetAttribute('arguments') -ceq $arg })
                if (-not $path -or $linked.Count -ne 1 -or [IO.Path]::GetFileName($path) -ine 'php-cgi.exe') {
                    $problems += "Unsupported/unlinked PHP FastCGI handler on $($app.Name): $sp"
                }
            }
        } catch { throw "IIS handler discovery failed on $($app.Name): $($_.Exception.Message)" }
    }
    return (($problems | Sort-Object -Unique) -join '; ')
}

function Invoke-AutoRun([bool]$ReadOnlyAudit) {
    Write-Detail 'DISCOVERY: enumerating IIS FastCGI registrations and application mappings'
    $discoveryWatch = [Diagnostics.Stopwatch]::StartNew()
    $doc = Get-Configuration
    $apps = @(Get-IISApplications $doc)
    $quarantine = Get-QuarantineMap
    $targets = @()
    $unknownCount = 0
    foreach ($n in $doc.SelectNodes('//fastCgi/application[@fullPath]')) {
        $c = Get-Candidate $n $quarantine
        if (-not $c) {
            if ($n.GetAttribute('fullPath') -match '(?i)php') {
                $unknownCount++; Write-Detail "Unsupported PHP-like FastCGI entry: $($n.GetAttribute('fullPath'))"
                Set-ReportTarget ($n.GetAttribute('fullPath')) '' '' ''
                Write-ReportEvent 'DISCOVERY' 'BLOCKED' 'Unsupported PHP-like FastCGI entry'
                $script:ReportContext = @{}
            }
            continue
        }
        $isCentral = [Object]::ReferenceEquals($n.ParentNode.ParentNode.ParentNode,$doc.DocumentElement)
        if (-not $isCentral) { $c.Reason = 'BLOCKED - non-central FastCGI registration' }
        $targets += $c
        Write-Detail "DISCOVERED: $($c.Version) | $($c.Architecture) | $($c.Reason) | $($c.Path) | $($c.Owner)"
        $targetVersion = ''; if ($c.Package) { $targetVersion = $c.Package[0] }
        Set-ReportTarget $c.Path $c.Version $targetVersion $c.Architecture
        Write-ReportEvent 'DISCOVERY' $c.Reason ('Ownership='+$c.Owner) '' 'Metadata only; mapping and live verification separate'
        $script:ReportContext = @{}
    }

    $nonFastCgi = Find-NonFastCgiPhpHandlers $doc $apps
    foreach ($t in $targets) {
        $targetVersion = ''; if ($t.Package) { $targetVersion = $t.Package[0] }
        Set-ReportTarget $t.Path $t.Version $targetVersion $t.Architecture
        Write-ReportEvent 'EFFECTIVE_MAPPING' $t.Reason ('Ownership='+$t.Owner) '' 'Effective mapping and metadata only; not live application verification'
    }
    $script:ReportContext = @{}
    if ($nonFastCgi) { Write-ReportEvent 'DISCOVERY' 'MANUAL REVIEW' $nonFastCgi }
    try { Test-DistributedConfig $doc $apps '' $false }
    catch { Set-Status 'MANUAL REVIEW' ('Distributed config coverage: ' + $_.Exception.Message); return }
    Write-ReportEvent 'DISCOVERY_COVERAGE' 'PASS' ('IIS discovery and config walk seconds='+[Math]::Round($discoveryWatch.Elapsed.TotalSeconds,2))
    if ($targets.Count -eq 0 -and $unknownCount -eq 0) {
        if ($nonFastCgi) { Set-Status 'MANUAL REVIEW' $nonFastCgi; return }
        foreach ($app in $apps) {
            $hx = Read-SafeXml (Invoke-AppCmd @('list','config',$app.Name,'/section:system.webServer/handlers','/config:*'))
            if (@($hx.SelectNodes('//handlers/add') | Where-Object { $_.GetAttribute('scriptProcessor') -match '(?i)php' }).Count -gt 0) {
                Set-Status 'MANUAL REVIEW' "Distributed PHP handler without central FastCGI on $($app.Name)"; return
            }
        }
        $script:Tx = ''
        Set-Status 'NOT APPLICABLE' 'No IIS PHP FastCGI or CGI registration present'
        return
    }

    $compliant = @(); $eligible = @(); $blocked = @()
    foreach ($t in $targets) {
        if ($t.Reason -like 'PINNED BASELINE MET*') { $compliant += $t; if ($t.Version -like '8.2.*') { $blocked += "$($t.Version): EOL 2026-12-31; migration required" } }
        elseif ($t.Reason -eq 'ELIGIBLE') { $eligible += $t }
        else { $blocked += "$($t.Version): $($t.Reason)" }
    }
    if ($nonFastCgi) { $blocked += $nonFastCgi }
    if ($unknownCount -gt 0) { $blocked += "UnknownFastCgi=$unknownCount" }

    if ($ReadOnlyAudit) {
        $script:Tx = ''
        if ($eligible.Count -eq 0 -and $blocked.Count -eq 0 -and $compliant.Count -gt 0) {
            $vers = (@($compliant | ForEach-Object { $_.Version }) -join ',')
            Set-Status 'IIS BASELINE MET' "Pinned baseline=$($compliant.Count) ($vers); disk inventory separate"
            return
        }
        $summary = "Candidates=$($eligible.Count) Compliant=$($compliant.Count) Blocked=$($blocked.Count)"
        if ($eligible.Count -gt 0) {
            $summary += ' | Eligible: ' + ((@($eligible | ForEach-Object { "$($_.Version)@$($_.Path)" })) -join '; ')
        }
        if ($blocked.Count -gt 0) {
            $summary += ' | ' + ($blocked -join '; ')
        }
        Set-Status 'AUDIT - ACTION NEEDED' $summary
        return
    }

    if ($eligible.Count -eq 0 -and $blocked.Count -eq 0 -and $compliant.Count -gt 0) {
        $script:Tx = ''
        $vers = (@($compliant | ForEach-Object { $_.Version }) -join ',')
        Set-Status 'IIS BASELINE MET' "Pinned baseline=$($compliant.Count) ($vers); disk inventory separate"
        return
    }

    $patchedNotes = @()
    $uniqueEligiblePaths = @($eligible | ForEach-Object { $_.Path } | Sort-Object -Unique)
    foreach ($tPath in $uniqueEligiblePaths) {
        $t = @($eligible | Where-Object { $_.Path -ieq $tPath })[0]
        $targetVersion = ''; if ($t.Package) { $targetVersion = $t.Package[0] }
        $script:Tx = ''; $script:PlanDir = $null
        Set-ReportTarget $t.Path $t.Version $targetVersion $t.Architecture
        Write-ReportEvent 'RUNTIME_START' 'IN PROGRESS' 'Beginning candidate preflight'
        try {
            $note = Invoke-RemediateCandidate $tPath
            $patchedNotes += $note
        } catch {
            if ($script:CutoverStarted -or $script:Recovering) {
                Write-ReportEvent 'RUNTIME_RESULT' 'RECOVERY REQUIRED' $_.Exception.Message
                throw
            }
            # A verified rollback (including REVIEW for pending probe cleanup) is a terminal outcome.
            # Do not overwrite it with a generic error, and do not process subsequent candidates.
            if ($script:Phase -like 'ROLLED BACK*') { return }
            Write-ReportEvent 'RUNTIME_RESULT' 'NOT REMEDIATED' $_.Exception.Message
            if ($script:JournalWriteFailed) { throw }
            if (@([IO.Directory]::GetFiles($script:Root,'canary-*.xml')).Count -gt 0) { throw 'Tracked PHP canary cleanup incomplete; automatic changes blocked' }
            $blocked += "$tPath -> $($_.Exception.Message)"
            Write-Detail "Candidate not remediated: $tPath | $($_.Exception.Message)"
        }
    }

    $script:Tx = ''; $script:PlanDir = $null
    $script:ReportContext = @{}
    if ($patchedNotes.Count -gt 0 -and $blocked.Count -eq 0) {
        Set-Status 'REMEDIATED' ("Patched=" + $patchedNotes.Count + " (" + ($patchedNotes -join ', ') + ") Compliant=" + $compliant.Count + " | Legacy binaries remain")
    } elseif ($patchedNotes.Count -gt 0) {
        Set-Status 'PARTIAL - REVIEW' ("Patched=" + $patchedNotes.Count + " (" + ($patchedNotes -join ', ') + ") | Issues=" + ($blocked -join '; '))
    } else {
        Set-Status 'MANUAL REVIEW' ("Blocked=" + $blocked.Count + " | " + ($blocked -join '; '))
    }
}

# Entry point: single-line CW RMM output contract.
try {
    if (@('Remediate','Audit','Recover','Status') -notcontains $Mode) { throw "Invalid mode: $Mode" }
    $admin = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Elevated native PowerShell required' }
    if (Test-Path -LiteralPath (Join-Path $env:windir 'Sysnative\inetsrv\appcmd.exe')) { throw 'Run native 64-bit PowerShell' }

    Initialize-State
    if ($Mode -eq 'Status') {
        $state = Read-State
        if ($script:Journal) {
            if (Open-RunLock) {
                $state = Read-ValidatedRunState
                if (Test-PendingPhase $state) { $state = 'RECOVERY REQUIRED | ' + $state }
                elseif ($state -match '^STAGING\b') { $state = 'INTERRUPTED PRE-CUTOVER | ' + $state }
            } else { $state = 'BUSY | ' + $state }
        }
        $script:StatusLine = Short-Status $state
    } elseif (-not (Open-RunLock)) {
        Set-ResultOnly 'BUSY' (Read-State)
    } else {
        Initialize-RunReport
        Write-ReportEvent 'RUN_START' 'IN PROGRESS' 'IIS FastCGI scope; separate disk inventory required'
        $prior = Read-ValidatedRunState
        $script:JournalRead = $true
        $priorTx = ''; if ($prior -match 'TX=([a-f0-9]{12})') { $priorTx = $Matches[1] }
        $pending = ($prior -match '^(CUTOVER\b|VERIFYING\b|ROLLBACK\b|RECOVERY REQUIRED\b)')
        if ($pending -and $Mode -ne 'Audit') {
            $script:CutoverStarted = $true
            $script:Tx = $priorTx
        }
        if ($Mode -eq 'Remediate' -or $Mode -eq 'Recover') {
            try { Clear-TrackedCanaries }
            catch {
                if (-not $pending) { throw "Canary cleanup requires review: $($_.Exception.Message)" }
                Write-Detail "Pending recovery takes precedence over canary cleanup: $($_.Exception.Message)"
            }
        }
        Write-Detail ("V2.2-RMM-reviewed (pilot fix 1) Mode=$Mode | PS " + $PSVersionTable.PSVersion + " | CLR " + [Environment]::Version + " | asyncCapture=" + (Test-AsyncCaptureAvailable))
        if (-not $pending -and $Mode -ne 'Audit' -and $ClearQuarantine -and $script:QuarantinePath -and [IO.File]::Exists($script:QuarantinePath)) {
            [IO.File]::Delete($script:QuarantinePath)
            Write-Detail 'Cleared rollback quarantine records'
        }
        $script:RuntimeRoot = Join-Path $script:Root 'runtimes'
        if (-not [IO.Directory]::Exists($script:RuntimeRoot)) {
            [void][IO.Directory]::CreateDirectory($script:RuntimeRoot)
            Set-TrustedOwner $script:RuntimeRoot $true
        }
        Assert-ProtectedDirectory $script:RuntimeRoot $true

        $iisDir = Join-Path $env:windir 'System32\inetsrv'
        $script:AppCmd = Join-Path $iisDir 'appcmd.exe'
        $script:Config = Join-Path $iisDir 'config\applicationHost.config'
        if (-not (Test-SafePath $script:AppCmd $false) -or -not (Test-SafePath $script:Config $false)) {
            if ($prior -match '^(CUTOVER|VERIFYING|ROLLBACK|RECOVERY REQUIRED)') { throw 'IIS configuration unavailable while recovery is pending' }
            if ((Test-Path -LiteralPath $script:AppCmd) -or (Test-Path -LiteralPath $script:Config)) { throw 'IIS present but AppCmd/applicationHost.config unsafe or unreadable' }
            Set-Status 'NOT APPLICABLE' 'IIS not installed'
        } else {
            # Zero-input self-healing: automatically recover any crashed/interrupted cutover before proceeding.
            if ($pending) {
                if ($Mode -eq 'Audit') { Set-ResultOnly 'RECOVERY REQUIRED' $prior }
                else {
                    if (-not $priorTx) { throw "Pending recovery state has no transaction ID: $prior" }
                    Write-Detail "Auto-healing interrupted cutover transaction TX=$priorTx"
                    Invoke-TransactionRecovery $priorTx 'Auto-healed interrupted RMM cutover'
                    # Return rollback result on this run; next RMM run may process remaining healthy candidates.
                }
            } elseif ($Mode -eq 'Recover') {
                if ($prior -match '^STAGING\b' -and $priorTx) {
                    $script:Tx = $priorTx
                    $script:PlanDir = Join-Path $script:Root ('tx-'+$priorTx)
                    Assert-ProtectedDirectory $script:PlanDir $true
                    Set-Status 'ABANDONED - NO IIS CHANGES' "Closed interrupted staging TX=$priorTx"
                } else {
                    Set-ResultOnly 'NO RECOVERY PENDING' $prior
                }
            } elseif ($Mode -eq 'Audit') {
                Invoke-AutoRun $true
            } else {
                Invoke-AutoRun $false
            }
        }
    }
} catch {
    $reason = $_.Exception.Message
    if ($script:CutoverStarted) { $failureState = 'RECOVERY REQUIRED' }
    elseif ($Mode -eq 'Audit') { $failureState = 'AUDIT FAILED' }
    elseif ($Mode -eq 'Status') { $failureState = 'STATUS FAILED' }
    elseif ($Mode -eq 'Recover') { $failureState = 'RECOVER FAILED - REVIEW LOG' }
    else { $failureState = 'REMEDIATION FAILED - REVIEW LOG' }
    Write-ReportEvent 'RUN_FAILURE' $failureState $reason
    try {
        if ($script:Lock -and $script:JournalRead -and $Mode -ne 'Status' -and $failureState -ne 'RECOVER FAILED - REVIEW LOG') { Set-Status $failureState $reason }
        else { Set-ResultOnly $failureState $reason }
    } catch {
        $txText = ''; if ($script:Tx) { $txText = ' | TX='+$script:Tx }
        $script:StatusLine = Short-Status ($failureState + $txText + ' | JOURNAL WRITE FAILED | ' + $reason)
    }
} finally {
    if ($script:RunReport) {
        $script:ReportContext = @{}
        Write-ReportEvent 'RUN_END' (($script:StatusLine -split '\|',2)[0].Trim()) $script:StatusLine '' 'Field output is abbreviated; inspect candidate and phase events'
    }
    if ($script:Lock) { $script:Lock.Dispose() }
}
if ($script:ReportFailed) {
    # No extra stdout line. Preserve original outcome; reserve space for a reporting failure indicator.
    $suffix = ' | REPORT WRITE FAILED'
    if ($script:StatusLine.Length -gt ($FieldLimit-$suffix.Length)) { $script:StatusLine = $script:StatusLine.Substring(0,$FieldLimit-$suffix.Length-3)+'...' }
    $script:StatusLine += $suffix
}
Write-Output $script:StatusLine
# Intentional success exit: the following CW custom-field action must consume %output%.
exit 0
