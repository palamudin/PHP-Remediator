# Run only on the disposable Windows 11 x64 lab VM, elevated Windows PowerShell 5.1.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$PhpDir = Join-Path $env:ProgramFiles 'PHP-8.4.27'
$WebRoot = Join-Path $env:ProgramFiles 'RMM-PHP-Lab-Web'
$Site = 'RMM-PHP-Lab'
$Pool = 'RMM-PHP-LabPool'
$Port = 8084
$Url = "http://127.0.0.1:$Port/index.php"
$ZipName = 'php-8.4.27-nts-Win32-vs17-x64.zip'
$Sha256 = '93bd8a815a52156606fb906d0573437908c61f96e2cc52c03a51e36a41bf5236'
$ZipUrl = "https://downloads.php.net/~windows/releases/archives/$ZipName"
$Cgi = Join-Path $PhpDir 'php-cgi.exe'
$Ini = Join-Path $PhpDir 'php.ini'
$AppCmd = Join-Path $env:windir 'System32\inetsrv\appcmd.exe'
$Admin = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $Admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run elevated Windows PowerShell.' }
if (-not [Environment]::Is64BitProcess -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64') { throw 'Use native x64 Windows PowerShell on the x64 VM.' }
if ((Test-Path -LiteralPath $PhpDir) -or (Test-Path -LiteralPath $WebRoot)) { throw 'Lab directory already exists. Restore the clean VM snapshot or use a fresh fixture; nothing overwritten.' }

Write-Host '[1/7] Enable IIS and FastCGI'
$Features = @('IIS-WebServerRole','IIS-WebServer','IIS-CGI','IIS-DefaultDocument','IIS-StaticContent','IIS-HttpErrors','IIS-RequestFiltering','IIS-ManagementConsole','IIS-ManagementScriptingTools')
$FeatureResult = Enable-WindowsOptionalFeature -Online -FeatureName $Features -All -NoRestart
if (@($FeatureResult | Where-Object { $_.RestartNeeded -eq $true -or [string]$_.RestartNeeded -eq 'Yes' }).Count) { throw 'IIS requires a restart. Restart the VM and rerun this block.' }
if (-not (Test-Path -LiteralPath $AppCmd)) { throw 'IIS AppCmd is unavailable.' }

function Invoke-LabAppCmd([string[]]$Parameters) {
    & $AppCmd @Parameters
    if ($LASTEXITCODE -ne 0) { throw "AppCmd failed ($LASTEXITCODE): $($Parameters -join ' ')" }
}
function Set-LabAcl([string]$Directory) {
    & icacls.exe $Directory /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-17:(OI)(CI)RX' ('IIS AppPool\'+$Pool+':(OI)(CI)RX')
    if ($LASTEXITCODE -ne 0) { throw "ACL failed: $Directory" }
    & icacls.exe $Directory /setowner '*S-1-5-32-544'
    if ($LASTEXITCODE -ne 0) { throw "Owner assignment failed: $Directory" }
}

# Refuse existing IIS names, a matching registration, or occupied port.
[void][Reflection.Assembly]::LoadFrom((Join-Path (Split-Path $AppCmd -Parent) 'Microsoft.Web.Administration.dll'))
$Mgr = New-Object Microsoft.Web.Administration.ServerManager
try {
    if ($Mgr.Sites[$Site] -or $Mgr.ApplicationPools[$Pool]) { throw 'Lab site or pool already exists; refusing overwrite.' }
    foreach ($ExistingSite in $Mgr.Sites) {
        foreach ($Binding in $ExistingSite.Bindings) {
            if ($Binding.BindingInformation -match (':'+$Port+':[^:]*$')) { throw "IIS port $Port is already configured." }
        }
    }
    $FastCgi = $Mgr.GetApplicationHostConfiguration().GetSection('system.webServer/fastCgi').GetCollection()
    foreach ($Entry in $FastCgi) {
        if ([string]$Entry.GetAttributeValue('fullPath') -ieq $Cgi) { throw 'Existing FastCGI registration found.' }
    }
} finally { $Mgr.Dispose() }
if (Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue) { throw "TCP port $Port is already listening." }

$Setup = Join-Path $env:ProgramFiles ('RMM-PHP-Lab-Setup-'+[Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($Setup)
$OldTls = [Net.ServicePointManager]::SecurityProtocol
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Write-Host '[2/7] Install Microsoft VC++ x64 redistributable'
    $Vc = Join-Path $Setup 'vc_redist.x64.exe'
    Invoke-WebRequest -UseBasicParsing -Uri 'https://aka.ms/vc14/vc_redist.x64.exe' -OutFile $Vc
    $Sig = Get-AuthenticodeSignature -FilePath $Vc
    if ($Sig.Status -ne 'Valid' -or $Sig.SignerCertificate.Subject -notmatch 'Microsoft Corporation') { throw 'VC++ redistributable signature validation failed.' }
    $VcResult = Start-Process -FilePath $Vc -ArgumentList '/install /quiet /norestart' -Wait -PassThru
    if ($VcResult.ExitCode -in @(3010,1641)) { throw 'VC++ runtime requires restart. Restart the VM and rerun this block.' }
    if ($VcResult.ExitCode -notin @(0,1638)) { throw "VC++ installer failed: $($VcResult.ExitCode)" }

    Write-Host '[3/7] Download and validate official PHP 8.4.27 NTS archive'
    $Zip = Join-Path $Setup $ZipName
    Invoke-WebRequest -UseBasicParsing -Uri $ZipUrl -OutFile $Zip
    if ((Get-FileHash -LiteralPath $Zip -Algorithm SHA256).Hash -ine $Sha256) { throw 'PHP ZIP SHA256 mismatch. Nothing extracted.' }

    Write-Host '[4/7] Create dedicated application pool and protected directories'
    $Mgr = New-Object Microsoft.Web.Administration.ServerManager
    try {
        $NewPool = $Mgr.ApplicationPools.Add($Pool)
        $NewPool.ManagedRuntimeVersion = ''
        $NewPool.Enable32BitAppOnWin64 = $false
        $NewPool.ProcessModel.IdentityType = [Microsoft.Web.Administration.ProcessModelIdentityType]::ApplicationPoolIdentity
        $Mgr.CommitChanges()
    } finally { $Mgr.Dispose() }
    [void][IO.Directory]::CreateDirectory($PhpDir)
    [void][IO.Directory]::CreateDirectory($WebRoot)
    Set-LabAcl $PhpDir
    Set-LabAcl $WebRoot
    Expand-Archive -LiteralPath $Zip -DestinationPath $PhpDir
    @"
cgi.force_redirect=0
cgi.fix_pathinfo=1
fastcgi.impersonate=1
expose_php=Off
display_errors=Off
log_errors=On
extension_dir="$PhpDir\ext"
extension=mbstring
"@ | Set-Content -LiteralPath $Ini -Encoding ASCII
    $Banner = & $Cgi -c $Ini -v | Out-String
    if ($LASTEXITCODE -ne 0 -or $Banner -notmatch '(?m)^PHP 8\.4\.27\b' -or $Banner -notmatch 'NTS') { throw "Unexpected PHP CGI banner: $Banner" }
    Write-Host $Banner.Trim()

    Write-Host '[5/7] Create local PHP test fixture'
    @'
<?php
header('Content-Type: text/plain');
echo 'FIXTURE_OK | ' . PHP_VERSION . ' | ' . PHP_SAPI . ' | mbstring=' . (extension_loaded('mbstring') ? 'on' : 'off');
'@ | Set-Content -LiteralPath (Join-Path $WebRoot 'index.php') -Encoding ASCII
    Invoke-LabAppCmd @('add','site',"/name:$Site","/bindings:http/127.0.0.1:${Port}:","/physicalPath:$WebRoot")
    Invoke-LabAppCmd @('set','app',"$Site/","/applicationPool:$Pool")

    Write-Host '[6/7] Register FastCGI and add PHP handler only to the lab site'
    Invoke-LabAppCmd @('set','config','/section:system.webServer/fastCgi',"/+[fullPath='$Cgi']",'/commit:apphost')
    Invoke-LabAppCmd @('set','config','/section:system.webServer/fastCgi',"/+[fullPath='$Cgi'].environmentVariables.[name='PHPRC',value='$PhpDir']",'/commit:apphost')
    Invoke-LabAppCmd @('set','config',$Site,'/section:system.webServer/handlers',"/+[name='RMM-PHP-Lab-FastCGI',path='*.php',verb='GET,HEAD,POST',modules='FastCgiModule',scriptProcessor='$Cgi',resourceType='File',requireAccess='Script']",'/accessPolicy:Read,Script','/commit:apphost')
    Start-Service W3SVC
    if ((& $AppCmd list apppool $Pool /text:state | Out-String).Trim() -ne 'Started') { Invoke-LabAppCmd @('start','apppool',$Pool) }
    if ((& $AppCmd list site $Site /text:state | Out-String).Trim() -ne 'Started') { Invoke-LabAppCmd @('start','site',$Site) }

    Write-Host '[7/7] Verify actual PHP execution via IIS'
    $Response = Invoke-WebRequest -UseBasicParsing -Uri $Url -TimeoutSec 30
    $Body = ([string]$Response.Content).Trim()
    if ($Response.StatusCode -ne 200 -or $Body -cne 'FIXTURE_OK | 8.4.27 | cgi-fcgi | mbstring=on') { throw "Unexpected fixture response: HTTP $($Response.StatusCode) | $Body" }
    Write-Host "READY: $Url"
    Write-Output $Body
} finally {
    [Net.ServicePointManager]::SecurityProtocol = $OldTls
    if (Test-Path -LiteralPath $Setup) { Remove-Item -LiteralPath $Setup -Recurse -Force }
}
