<#
.SYNOPSIS
  Wazuh agent deployment for Windows, driven by the Inno Setup wizard.

.DESCRIPTION
  Called by wazuh-autodeploy-setup.exe with the wizard's values, but usable
  standalone from an elevated prompt.

  Steps: download + install the Wazuh MSI, install Sysmon with the bundled
  config, write the event-channel subscriptions, start the service, then
  verify enrollment and report.

  ENROLLMENT: permissive. The manager may run with use_password=no; in that case
  the supplied password is ignored and the result says so. The only hard
  failure is "agent did not enroll".

  VERSION: the MSI is requested at a specific version. Wazuh tolerates minor
  skew between agent and manager; the script reports the version it installed so
  a mismatch is visible rather than silent.
#>
[CmdletBinding()]
param(
    [string] $ManagerHost = '192.168.56.50',
    [string] $AgentName   = $env:COMPUTERNAME,
    # Empty by default. Callers must NOT pass -Password "" (an empty quoted
    # string is stripped by powershell.exe and the parameter binds to nothing,
    # which fails with "Missing an argument"). Omit the switch entirely for a
    # passwordless manager, or use -NoPassword explicitly.
    [string] $Password    = '',
    [switch] $NoPassword,
    [string] $SysmonConfig = '',
    [string] $ResultFile  = '',
    [string] $WazuhVersion = '4.14.10',
    [switch] $SkipSysmon
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$AGENT_PORT  = 1514
$ENROLL_PORT = 1515
$REPO_BASE   = 'https://packages.wazuh.com/4.x/windows'
$MSI_NAME    = "wazuh-agent-$WazuhVersion-1.msi"
$SYSMON_URL  = 'https://download.sysinternals.com/files/Sysmon.zip'

# The Wazuh MSI is a 32-bit package even on x64 Windows, so it lands in
# Program Files (x86). Hardcoding $env:ProgramFiles points at the wrong tree
# and the script fails with "ossec.conf missing" after a successful install.
# Resolve the real directory, preferring whichever actually exists.
$AGENT_DIR = @(
    "${env:ProgramFiles(x86)}\ossec-agent",
    "$env:ProgramFiles\ossec-agent"
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $AGENT_DIR) {
    # Not installed yet: assume x86, which is what the MSI uses.
    $AGENT_DIR = "${env:ProgramFiles(x86)}\ossec-agent"
}
$OSSEC_CONF  = Join-Path $AGENT_DIR 'ossec.conf'
$LOG         = Join-Path $env:TEMP 'wazuh-deploy.log'
$report      = New-Object System.Collections.Generic.List[string]

function Stage($m) { Write-Host "`n=== $m ===" -ForegroundColor Cyan }
function Ok($m)    { Write-Host "  [ok]   $m" -ForegroundColor Green;  $report.Add("ok   $m") }
function Warn2($m) { Write-Host "  [warn] $m" -ForegroundColor Yellow; $report.Add("warn $m") }
function Bad($m)   { Write-Host "  [FAIL] $m" -ForegroundColor Red;    $report.Add("FAIL $m") }

function Write-Result {
    param([string] $verdict)
    $out = @("RESULT: $verdict", "manager=$ManagerHost", "agent=$AgentName",
             "host=$env:COMPUTERNAME", "when=$((Get-Date).ToString('s'))") + $report
    if ($ResultFile) {
        # The result path is under ProgramData, which may not exist on a clean
        # host. Set-Content does not create parent directories, and with
        # ErrorActionPreference=Stop the resulting exception would abort the
        # run before the file was written - the caller then sees exit 1 and no
        # result at all. Create the directory first, and never let a reporting
        # failure mask the actual deployment outcome.
        try {
            $dir = Split-Path -Parent $ResultFile
            if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
            $out -join "`r`n" | Set-Content -Path $ResultFile -Encoding UTF8
        } catch {
            Write-Host "  [warn] could not write result file $ResultFile : $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }
    $out | ForEach-Object { Write-Host "  $_" }
}

function Port-Open($Target, $Port, $TimeoutMs = 4000) {
    $c = New-Object Net.Sockets.TcpClient
    try {
        $r = $c.BeginConnect($Target, $Port, $null, $null)
        if ($r.AsyncWaitHandle.WaitOne($TimeoutMs)) { $c.EndConnect($r); return $true }
        return $false
    } catch { return $false } finally { $c.Close() }
}

try {

# ── preflight ───────────────────────────────────────────────────────────────
Stage 'Preflight'
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Bad 'not elevated'; Write-Result 'ERROR'; exit 1
}
Ok 'elevated'

if (-not [Environment]::Is64BitOperatingSystem) { Bad '64-bit Windows required'; Write-Result 'ERROR'; exit 1 }
Ok ((Get-CimInstance Win32_OperatingSystem).Caption)

# The manager is NOT required to install. The agent binary, its config and its
# service are all local; only enrollment needs the manager, and the agent
# retries authd by itself, so a manager that comes up later is picked up
# without re-running this installer. Gating the install on reachability used to
# abort a run that had nothing wrong with it.
$ManagerUp = $false
if (Port-Open $ManagerHost $ENROLL_PORT) {
    $ManagerUp = $true
    Ok "manager reachable on `:$ENROLL_PORT"
    if (Port-Open $ManagerHost $AGENT_PORT) { Ok "manager reachable on `:$AGENT_PORT" }
    else { Warn2 "manager `:$AGENT_PORT silent - data may not flow" }
} else {
    Warn2 "manager $ManagerHost`:$ENROLL_PORT unreachable - installing anyway"
    Warn2 'enrollment will complete automatically once the manager is reachable'
}

# ── download MSI ────────────────────────────────────────────────────────────
Stage "Wazuh agent $WazuhVersion"
$msi = Join-Path $env:TEMP $MSI_NAME
if (-not (Test-Path $msi)) {
    try {
        Invoke-WebRequest -Uri "$REPO_BASE/$MSI_NAME" -OutFile $msi -UseBasicParsing -TimeoutSec 300
        Ok "downloaded $([math]::Round((Get-Item $msi).Length/1MB,1)) MB"
    } catch {
        # Version may have been superseded in the package pool. Say so clearly.
        Bad "cannot download $MSI_NAME - the pool may serve a newer build"
        Warn2 "check https://packages.wazuh.com/4.x/windows/ for the current filename"
        Write-Result 'ERROR'; exit 1
    }
} else { Ok "cached $msi" }

# ── install agent ───────────────────────────────────────────────────────────
Stage 'Installing agent'
# Verbose MSI logging (/l*v) is intentionally omitted - it records every MSI
# property in plaintext, including WAZUH_REGISTRATION_PASSWORD, in $LOG under
# %TEMP%. Errors-only (/l*e) keeps a diagnostic trail without the secret.
# Residual exposure: msiexec public properties are still visible on the process
# command line (Sysmon EID 1 / Security 4688). The MSI offers no way to pass a
# registration password off the command line; treat -Password as a
# short-lived, single-use credential and rotate it after deployment.
$args = @('/i', "`"$msi`"", '/qn', '/norestart', '/l*e', "`"$LOG`"",
          "WAZUH_MANAGER=$ManagerHost",
          "WAZUH_MANAGER_PORT=$AGENT_PORT",
          "WAZUH_REGISTRATION_PORT=$ENROLL_PORT",
          "WAZUH_AGENT_NAME=$AgentName")
# Only pass a password if one was actually supplied. An empty value can confuse
# the MSI, and callers that cannot pass "" should use -NoPassword instead.
$havePw = -not $NoPassword -and $Password -and $Password -ne 'CHANGE_ME_ENROLLMENT_PASSWORD'
if ($havePw) {
    $args += "WAZUH_REGISTRATION_PASSWORD=$Password"
    Ok 'enrollment password supplied'
} else { Warn2 'no enrollment password - relying on passwordless manager' }

$p = Start-Process msiexec.exe -ArgumentList $args -Wait -PassThru
switch ($p.ExitCode) {
    0     { Ok 'MSI installed' }
    3010  { Ok 'MSI installed (reboot recommended)' }
    default {
        Bad "MSI exit $($p.ExitCode) - see $LOG"
        Write-Result 'ERROR'; exit 1
    }
}
if (-not (Test-Path $OSSEC_CONF)) { Bad "ossec.conf missing at $OSSEC_CONF"; Write-Result 'ERROR'; exit 1 }
Ok "config: $OSSEC_CONF"

# ── Sysmon ──────────────────────────────────────────────────────────────────
if (-not $SkipSysmon) {
    Stage 'Sysmon'
    $sysmonExe = Join-Path $env:ProgramFiles 'Sysmon64.exe'
    if (-not (Test-Path $sysmonExe)) {
        $zip = Join-Path $env:TEMP 'Sysmon.zip'
        try {
            if (-not (Test-Path $zip)) {
                Invoke-WebRequest -Uri $SYSMON_URL -OutFile $zip -UseBasicParsing -TimeoutSec 180
            }
            $ext = Join-Path $env:TEMP 'Sysmon-extract'
            if (Test-Path $ext) { Remove-Item $ext -Recurse -Force }
            Expand-Archive -Path $zip -DestinationPath $ext -Force
            Copy-Item (Join-Path $ext 'Sysmon64.exe') $env:ProgramFiles -Force
            Ok 'Sysmon binaries placed'
        } catch { Bad "Sysmon download failed: $($_.Exception.Message)" }
    } else { Ok 'Sysmon already installed' }

    if ((Test-Path $sysmonExe) -and $SysmonConfig -and (Test-Path $SysmonConfig)) {
        $svc = Get-Service Sysmon64 -ErrorAction SilentlyContinue
        # Sysmon writes normal progress to stderr. With $ErrorActionPreference
        # ='Stop' PowerShell promotes that to a terminating error, so every call
        # must be wrapped in a try/catch that also relaxes the preference for the
        # duration of the native call.
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            if ($svc) {
                $out = & $sysmonExe -c $SysmonConfig 2>&1 | Out-String
                Ok 'Sysmon config applied'
            } else {
                # -accepteula MUST precede -i, or Sysmon prints usage and exits.
                $out = & $sysmonExe -accepteula -i $SysmonConfig 2>&1 | Out-String
                Ok 'Sysmon installed'
            }
        } catch {
            Warn2 "Sysmon call failed: $($_.Exception.Message)"
        } finally {
            $ErrorActionPreference = $prevEap
        }
        if ($out -match 'Usage:') { Warn2 'Sysmon printed usage - argument order suspect' }
        if ($out -match 'must be a single path component') { Warn2 'Sysmon rejected ArchiveDirectory' }
        Start-Sleep -Seconds 3
        # The service is named "Sysmon" on 32-bit installs and "Sysmon64" on
        # 64-bit. Checking only Sysmon64 reports a false "absent" on x64.
        $svc2 = Get-Service -Name 'Sysmon','Sysmon64' -ErrorAction SilentlyContinue |
                Select-Object -First 1
        if ($svc2 -and $svc2.Status -eq 'Running') { Ok "$($svc2.Name) running ($($svc2.StartType))" }
        else { Warn2 "no Sysmon service running (state: $(if ($svc2) { $svc2.Status } else { 'absent' }))" }
    } elseif (-not $SysmonConfig) { Warn2 'no sysmon config path given' }
    elseif (-not (Test-Path $SysmonConfig)) { Warn2 "sysmon config not found: $SysmonConfig" }
} else { Warn2 'Sysmon skipped' }

# ── channels ────────────────────────────────────────────────────────────────
Stage 'Event channels'
$channels = [ordered]@{
    'Security'                                         = 'Event/System[EventID != 5156]'
    'System'                                           = ''
    'Application'                                      = ''
    'Microsoft-Windows-Sysmon/Operational'             = ''
    'Directory Service'                                = ''
    'Microsoft-Windows-Windows Defender/Operational'   = ''
    'Microsoft-Windows-PowerShell/Operational'         = ''
}
$sb = New-Object Text.StringBuilder
[void]$sb.AppendLine('  <!-- deploy-wazuh-windows:begin -->')
foreach ($ch in $channels.Keys) {
    [void]$sb.AppendLine('  <localfile>')
    [void]$sb.AppendLine("    <location>$ch</location>")
    [void]$sb.AppendLine('    <log_format>eventchannel</log_format>')
    if ($channels[$ch]) { [void]$sb.AppendLine("    <query>$($channels[$ch])</query>") }
    [void]$sb.AppendLine('  </localfile>')
}
[void]$sb.AppendLine('  <!-- deploy-wazuh-windows:end -->')

$conf = Get-Content $OSSEC_CONF -Raw
# Remove a block this script wrote previously, so re-running is idempotent.
$conf = [regex]::Replace($conf,
    '(?s)\s*<!-- deploy-wazuh-windows:begin -->.*?<!-- deploy-wazuh-windows:end -->', '')

# Wazuh's own ossec.conf template already ships Security, System and
# Application as eventchannel localfiles. Appending our block on top of those
# leaves ten entries with two Security subscriptions - and with two <query>
# values the vendor's one (which drops 5145) wins. Rules 100101-100106 and
# 100131 depend on 5140/5145, so that silently deletes evidence.
#
# Strip every existing eventchannel entry, not just ours, before writing.
# Parse as XML for this: textual removal of <localfile> blocks is fragile
# because of attribute and whitespace variation in the vendor template.
$removed = 0
try {
    [xml]$doc = $conf
    $root = $doc.ossec_config
    $stale = @($root.localfile | Where-Object { $_.log_format -eq 'eventchannel' })
    foreach ($lf in $stale) { [void]$root.RemoveChild($lf); $removed++ }
    # Drop marker comments left by earlier runs of this script.
    $comments = @($root.ChildNodes | Where-Object {
        $_.NodeType -eq 'Comment' -and $_.Value -match 'deploy-wazuh-windows'
    })
    foreach ($c in $comments) { [void]$root.RemoveChild($c) }
    $conf = $doc.OuterXml
    if ($removed -gt 0) { Ok "removed $removed pre-existing eventchannel entries" }
} catch {
    Warn2 "could not parse ossec.conf for channel dedupe: $($_.Exception.Message)"
}

# Insert before the LAST closing </ossec_config>. A regex anchored with \s*$
# fails on files that end with CRLF (which this one does), so the block was
# silently never written. Use an explicit index-based insert instead.
$marker = '</ossec_config>'
$idx = $conf.LastIndexOf($marker)
if ($idx -lt 0) {
    Bad "cannot find $marker in $OSSEC_CONF - config not modified"
} else {
    $conf = $conf.Substring(0, $idx) + $sb.ToString() + $conf.Substring($idx)
    $bak = "$OSSEC_CONF.bak-$(Get-Date -Format yyyyMMdd-HHmmss)"
    if (-not (Test-Path $bak)) { Copy-Item $OSSEC_CONF $bak -Force; Ok "backed up: $bak" }
    Set-Content -Path $OSSEC_CONF -Value $conf -Encoding UTF8 -NoNewline
    # Verify the write actually landed rather than trusting Set-Content.
    $readback = Get-Content $OSSEC_CONF -Raw
    $landed = ($readback -match 'deploy-wazuh-windows:begin') -and
              ($readback -match 'deploy-wazuh-windows:end')
    if ($landed) { Ok "$($channels.Count) channels written and verified" }
    else { Bad 'channel block did not persist to ossec.conf' }
}

$agentd = Join-Path $AGENT_DIR 'wazuh-agent.exe'
if (Test-Path $agentd) {
    # There is no "-t" config-test on the Windows agent (that flag belongs to
    # wazuh-analysisd on the manager). Trying it fails with "Unknown option: -t".
    # Fall back to a well-formedness check on the file we just wrote.
    try {
        [xml]$check = Get-Content $OSSEC_CONF -Raw
        $lf = $check.ossec_config.localfile
        Ok "config re-parsed, $($lf.Count) localfile entries"
    } catch {
        Bad "ossec.conf is not valid XML: $($_.Exception.Message)"
    }
}

# ── service ─────────────────────────────────────────────────────────────────
Stage 'Service'
Set-Service WazuhSvc -StartupType Automatic
if ((Get-Service WazuhSvc).Status -ne 'Running') { Start-Service WazuhSvc }
Start-Sleep -Seconds 5
if ((Get-Service WazuhSvc).Status -eq 'Running') { Ok 'WazuhSvc running' }
else { Bad 'WazuhSvc not running'; Write-Result 'ERROR'; exit 1 }

# ── enrollment ──────────────────────────────────────────────────────────────
Stage 'Enrollment'
$keys = Join-Path $AGENT_DIR 'client.keys'
$enrolled = $false
if ((Test-Path $keys) -and ((Get-Item $keys).Length -gt 0)) { $enrolled = $true }

if ($enrolled) {
    Ok 'client.keys populated - enrolled'
} elseif (-not $ManagerUp) {
    # Nothing to wait for: authd cannot answer, so the retry loop would only
    # burn a minute and then report a failure for a manager we already knew was
    # down. The agent enrolls on its own when the manager returns.
    Ok 'enrollment pending: manager was unreachable at install time'
} else {
    for ($i = 0; $i -lt 12; $i++) {
        if ((Test-Path $keys) -and ((Get-Item $keys).Length -gt 0)) { $enrolled = $true; break }
        Start-Sleep -Seconds 5
    }
    if ($enrolled) { Ok 'client.keys populated - enrolled' }
    else {
        Bad 'no key after 60s'
        $al = Join-Path $AGENT_DIR 'ossec.log'
        if (Test-Path $al) { Get-Content $al -Tail 8 | ForEach-Object { Warn2 $_ } }
    }
}

Stage 'Summary'
Ok "agent version requested: $WazuhVersion"
Ok "manager: $ManagerHost"
Ok "agent dir: $AGENT_DIR"
Ok "enrollment password: $(if ($havePw) {'supplied'} else {'none (permissive)'})"

Ok "enrollment: $(if ($enrolled) { 'enrolled' } elseif (-not $ManagerUp) { 'pending (manager unreachable)' } else { 'NOT ENROLLED' })"

# The install succeeded once the agent is on disk and its service is running -
# both are local facts. Enrollment is the only manager-dependent step, and the
# agent retries it on its own, so a deferred enrollment is not an install
# failure. A manager that IS reachable and still yields no key is a failure.
if ($enrolled -or -not $ManagerUp) { Write-Result 'OK'; exit 0 }
Write-Result 'NOT_ENROLLED'; exit 1

} catch {
    Bad "unhandled: $($_.Exception.Message)"
    Write-Result 'ERROR'
    exit 1
}
