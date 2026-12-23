<#
    Script Name: VMware vSphere ESXi 7.0 Host Security Settings Remediation Utility
    Copyright (C) 2024 Broadcom, Inc. All rights reserved.

    MODIFIED VERSION: adapted for vSphere 7.0 from the vSphere 8.0.3 remediation utilities,
    using the values and remediation commands of the vSphere Security Configuration Guide 7
    (703-20250422-01). This is not an official Broadcom release.

    Licensed under the Apache License, Version 2.0 (the "License");
    you may not use this file except in compliance with the License.
    You may obtain a copy of the License at

        http://www.apache.org/licenses/LICENSE-2.0

    Unless required by applicable law or agreed to in writing, software
    distributed under the License is distributed on an "AS IS" BASIS,
    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
    See the License for the specific language governing permissions and
    limitations under the License.
#>

<#
    This software is provided as is and any express or implied warranties,
    including, but not limited to, the implied warranties of merchantability and
    fitness for a particular purpose are disclaimed. In no event shall the
    copyright holder or contributors be liable for any direct, indirect,
    incidental, special, exemplary, or consequential damages (including, but not
    limited to, procurement of substitute goods or services; loss of use, data,
    or profits; or business interruption) however caused and on any theory of
    liability, whether in contract, strict liability, or tort (including
    negligence or otherwise) arising in any way out of the use of this software,
    even if advised of the possibility of such damage. The provider makes no
    claims, promises, or guarantees about the accuracy, completeness, or adequacy
    of this sample. Organizations should engage appropriate legal, business,
    technical, and audit expertise within their specific organization for review
    of requirements and effectiveness of implementations. You acknowledge that
    there may be performance or other considerations, and that this example may
    make assumptions which may not be valid in your environment or organization.
    This software is not supported by anyone.

    Make backups of all configurations and data before using this tool. Where
    prompted, monitor task progress directly in the vSphere Client.

    This utility CHANGES the configuration immediately when it runs (same behavior as the
    vSphere 8 version).
#>

Param (
    # ESXi Host Name
    [Parameter(Mandatory=$true)]
    [ValidateNotNullOrEmpty()]
    [string]$Name,
    # Output File Name
    [Parameter(Mandatory=$false)]
    [ValidateNotNullOrEmpty()]
    [string]$OutputFileName,
    # Accept-EULA
    [Parameter(Mandatory=$false)]
    [switch]$AcceptEULA,
    # Skip safety checks
    [Parameter(Mandatory=$false)]
    [switch]$NoSafetyChecks,

    # ---- Site-specific values (when not given, the matching items are reported as REVIEW) ----
    # Remote syslog target, for example udp://syslog.example.com:514 (esxi-7.logs-remote)
    [Parameter(Mandatory=$false)]
    [string]$LogHost,
    # Persistent directory for the host logs, for example "[datastore1] /logs/esxi01" (esxi-7.logs-persistent)
    [Parameter(Mandatory=$false)]
    [string]$LogDir,
    # Persistent directory for the audit records, for example "[datastore1] /audit/esxi01" (esxi-7.logs-audit-persistent)
    [Parameter(Mandatory=$false)]
    [string]$AuditDir,
    # Legal banner for Annotations.WelcomeMessage and Config.Etc.Issue. Only applied when they are empty.
    [Parameter(Mandatory=$false)]
    [string]$Banner = "Authorized users only. Actual or attempted unauthorized use of this system is prohibited and may result in criminal, civil, security, or administrative proceedings and/or penalties. Use of this information system indicates consent to monitoring and recording, without notice or permission. Users have no expectation of privacy in any use of this system. Any information stored on, or transiting this system, or obtained by monitoring and/or recording, may be disclosed to law enforcement and/or used in accordance with Federal law, State statute, and organization policy. If you are not an authorized user of this system, exit the system at this time.",
    # NTP servers, used only when the host has none (esxi-7.timekeeping-sources). Default: the guide's sample values.
    [Parameter(Mandatory=$false)]
    [string[]]$NtpServers = @('0.vmware.pool.ntp.org', '1.vmware.pool.ntp.org', '2.vmware.pool.ntp.org', '3.vmware.pool.ntp.org'),
    # Software acceptance level used when the host is at CommunitySupported
    [Parameter(Mandatory=$false)]
    [ValidateSet('VMwareCertified', 'VMwareAccepted', 'PartnerSupported')]
    [string]$AcceptanceLevel = 'PartnerSupported',

    # ---- Opt-in changes (they can interrupt operations, they are not made without the switch) ----
    # Lockdown mode normal and removal of the exception users (esxi-7.lockdown-mode, esxi-7.lockdown-exception-users)
    [Parameter(Mandatory=$false)]
    [switch]$EnableLockdownMode,
    # Standard switch and port group security policies (esxi-7.network-reject-*-standardswitch)
    [Parameter(Mandatory=$false)]
    [switch]$RemediateStandardSwitches,
    # Firewall enabled with default action DROP (esxi-7.firewall-incoming-default)
    [Parameter(Mandatory=$false)]
    [switch]$RemediateFirewallDefault,
    # Restrict the allowed IP addresses of these rulesets, for example sshServer (esxi-7.firewall-restrict-access). Needs -FirewallAllowedIP.
    [Parameter(Mandatory=$false)]
    [string[]]$FirewallRulesets,
    # Allowed addresses or networks for those rulesets, for example 192.168.0.0/16
    [Parameter(Mandatory=$false)]
    [string[]]$FirewallAllowedIP,
    # Secure Boot enforcement (esxi-7.secureboot). Only done when the host supports UEFI Secure Boot.
    [Parameter(Mandatory=$false)]
    [switch]$EnableSecureBootEnforcement,
    # TPM configuration encryption (esxi-7.tpm-configuration). It cannot be deactivated afterwards.
    [Parameter(Mandatory=$false)]
    [switch]$EnableTpmEncryption
)

#####################
# Log to both screen and file
function Log-Message {
    param (
        [Parameter(Mandatory=$false)]
        [AllowEmptyString()]
        [AllowNull()]
        [string]$Message = "",

        [Parameter(Mandatory=$false)]
        [ValidateSet("INFO", "WARNING", "ERROR", "EULA", "PASS", "FAIL", "UPDATE", "NA", "REVIEW")]
        [string]$Level = "INFO"
    )

    if ($script:Summary.ContainsKey($Level)) { $script:Summary[$Level]++ }

    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $logEntry = "[$timestamp] [$Level] $Message"

    # Output to screen
    switch ($Level) {
        "INFO"    { Write-Host $logEntry -ForegroundColor White }
        "WARNING" { Write-Host $logEntry -ForegroundColor Yellow }
        "ERROR"   { Write-Host $logEntry -ForegroundColor Red }
        "EULA"    { Write-Host $logEntry -ForegroundColor Cyan }
        "PASS"    { Write-Host $logEntry -ForegroundColor Gray }
        "FAIL"    { Write-Host $logEntry -ForegroundColor Yellow }
        "UPDATE"  { Write-Host $logEntry -ForegroundColor Green }
        "NA"      { Write-Host $logEntry -ForegroundColor DarkGray }
        "REVIEW"  { Write-Host $logEntry -ForegroundColor Magenta }
    }

    # Append to file
    if ($OutputFileName) {
        $logEntry | Out-File -FilePath $OutputFileName -Append
    }
}

#####################
# Accept EULA and terms to continue
Function Accept-EULA() {
    Log-Message "This software is provided as is and any express or implied warranties, including," -Level "EULA"
    Log-Message "but not limited to, the implied warranties of merchantability and fitness for a particular" -Level "EULA"
    Log-Message "purpose are disclaimed. In no event shall the copyright holder or contributors be liable" -Level "EULA"
    Log-Message "for any direct, indirect, incidental, special, exemplary, or consequential damages (including," -Level "EULA"
    Log-Message "but not limited to, procurement of substitute goods or services; loss of use, data, or" -Level "EULA"
    Log-Message "profits; or business interruption) however caused and on any theory of liability, whether" -Level "EULA"
    Log-Message "in contract, strict liability, or tort (including negligence or otherwise) arising in any" -Level "EULA"
    Log-Message "way out of the use of this software, even if advised of the possibility of such damage." -Level "EULA"
    Log-Message "The provider makes no claims, promises, or guarantees about the accuracy, completeness, or" -Level "EULA"
    Log-Message "adequacy of this sample. Organizations should engage appropriate legal, business, technical," -Level "EULA"
    Log-Message "and audit expertise within their specific organization for review of requirements and" -Level "EULA"
    Log-Message "effectiveness of implementations. You acknowledge that there may be performance or other" -Level "EULA"
    Log-Message "considerations, and that this example may make assumptions which may not be valid in your" -Level "EULA"
    Log-Message "environment or organization." -Level "EULA"
    Log-Message "" -Level "EULA"
    Log-Message "This utility WILL CHANGE the configuration of your environment." -Level "WARNING"
    Log-Message "Type Y and press Enter to accept all terms and risk. Anything else exits." -Level "EULA"

    # Read-Host works in the console, PowerShell ISE and VS Code (RawUI.ReadKey does not work in ISE)
    $answer = Read-Host "Accept (Y/N)"
    if ($answer -ne 'Y') {
        Log-Message "EULA not accepted. Exiting." -Level "ERROR"
        Exit
    }
}

#####################
# Check to see if we are attached to a single vCenter Server 7.0
Function Check-vCenter() {
    if ($global:DefaultVIServers.Count -ne 1) {
        Log-Message "Connect to a single vCenter Server (use Connect-VIServer) prior to running this script." -Level "ERROR"
        Exit
    }
    $vcVersion = [version]$global:DefaultVIServers[0].Version
    if ($vcVersion.Major -ne 7) {
        Log-Message "This script is for vCenter Server 7.0. Detected version: $vcVersion" -Level "ERROR"
        Exit
    }
    if ($vcVersion -lt [version]'7.0.3') {
        Log-Message "vCenter Server $vcVersion is older than 7.0.3. Some changes may fail or be reported as NA." -Level "WARNING"
    }
}

#####################
# Run one step. An unexpected failure is reported and the utility continues.
Function Invoke-Check {
    param ([string]$Title, [scriptblock]$Check)
    try {
        & $Check
    } catch {
        Log-Message "$name`: $Title could not be evaluated: $($_.Exception.Message)" -Level "ERROR"
    }
}

# Make one change
Function Invoke-Change {
    param ([string]$Title, [string]$Current, [string]$Target, [scriptblock]$Change)
    try {
        & $Change
        Log-Message "$name`: $Title has been updated ($Current -> $Target)" -Level "UPDATE"
    } catch {
        Log-Message "$name`: $Title could not be updated: $($_.Exception.Message)" -Level "ERROR"
    }
}

# Same as Invoke-Change, but only when the matching opt-in switch was given
Function Invoke-OptInChange {
    param ([string]$Title, [string]$Current, [string]$Target, [bool]$Enabled, [string]$SwitchName, [scriptblock]$Change)
    if (-not $Enabled) {
        Log-Message "$name`: $Title is not compliant ($Current). It is not changed unless -$SwitchName is used" -Level "REVIEW"
        return
    }
    Invoke-Change -Title $Title -Current $Current -Target $Target -Change $Change
}

# Items that have no API or depend on the site
Function Report-Manual {
    param ([string]$Control, [string]$Text)
    Log-Message "$name`: $Control - $Text" -Level "REVIEW"
}

#######################################################################################################

$script:Summary = @{ PASS = 0; FAIL = 0; REVIEW = 0; NA = 0; ERROR = 0; UPDATE = 0 }
$script:SyslogChanged = $false
$script:NtpChanged = $false

$currentDateTime = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
Log-Message "VMware ESXi 7.0 Host Security Remediation v1.0 - controls of vSphere 7 SCG 703-20250422-01 only" -Level "INFO"
Log-Message "Remediation of $name started at $currentDateTime from $env:COMPUTERNAME by $env:USERNAME" -Level "INFO"

if ($false -eq $AcceptEULA) {
    Accept-EULA
}
Log-Message "EULA accepted." -Level "INFO"
Log-Message "$name`: changes WILL be made." -Level "WARNING"

if ($false -eq $NoSafetyChecks) {
    Check-vCenter
} else {
    Log-Message "Safety checks skipped." -Level "INFO"
}

#####################
# Read the ESXi host into objects and views once to save time & resources
$hostMatches = @(Get-VMHost $name -ErrorAction Stop)
if ($hostMatches.Count -ne 1) {
    Log-Message "$name`: $($hostMatches.Count) hosts match this name. Use the exact name of one host (wildcards are not accepted)." -Level "ERROR"
    Exit
}
$obj = $hostMatches[0]
$view = Get-View -VIObject $obj
$ESXcli = Get-EsxCli -VMHost $obj -V2

$hostVersion = [version]$obj.Version
Log-Message "$name`: ESXi version $($obj.Version) build $($obj.Build)" -Level "INFO"
if ($false -eq $NoSafetyChecks) {
    if ($hostVersion.Major -ne 7) {
        Log-Message "$name`: This script is designed for VMware ESXi 7.0. Exiting." -Level "ERROR"
        Exit
    }
    if ($hostVersion -lt [version]'7.0.3') {
        Log-Message "$name`: Host is older than 7.0.3. Some changes may fail." -Level "WARNING"
    }
}

#####################
# Advanced parameters with a fixed suggested value
# (same list and values as audit-esxi-7.ps1)
$scg_adv = [ordered]@{
    'Security.AccountUnlockTime' = 900                        # esxi-7.account-auto-unlock-time
    'Security.AccountLockFailures' = 5                        # esxi-7.account-lockout
    'Security.PasswordHistory' = 5                            # esxi-7.account-password-history
    'Security.PasswordMaxDays' = 9999                         # esxi-7.account-password-max-days (the guide's command says 99999, the suggested value is 9999)
    'Security.PasswordQualityControl' = 'retry=3 min=disabled,15,15,15,15 max=64 similar=deny passphrase=3'  # esxi-7.account-password-policies
    'Config.HostAgent.vmacore.soap.sessionTimeout' = 30       # esxi-7.api-soap-timeout
    'UserVars.SuppressHyperthreadWarning' = 0                 # esxi-7.cpu-hyperthread-warning
    'UserVars.DcuiTimeOut' = 600                              # esxi-7.dcui-timeout
    'Config.HostAgent.plugins.solo.enableMob' = $false        # esxi-7.deactivate-mob
    'UserVars.HostClientSessionTimeout' = 900                 # esxi-7.host-client-session-timeout
    'DCUI.Access' = 'root'                                    # esxi-7.lockdown-dcui-access
    'Syslog.global.auditRecord.storageEnable' = $true         # esxi-7.logs-audit-local
    'Syslog.global.auditRecord.storageCapacity' = 100         # esxi-7.logs-audit-local-capacity
    'Syslog.global.auditRecord.remoteEnable' = $true          # esxi-7.logs-audit-remote
    'Syslog.global.logFiltersEnable' = $false                 # esxi-7.logs-filter
    'Config.HostAgent.log.level' = 'info'                     # esxi-7.logs-level
    'Syslog.global.logLevel' = 'info'                         # esxi-7.logs-level-global
    'Syslog.global.certificate.checkSSLCerts' = $true         # esxi-7.logs-remote-tls
    'Syslog.global.certificate.strictX509Compliance' = $true  # esxi-7.logs-remote-tls-x509
    'Net.BlockGuestBPDU' = 1                                  # esxi-7.network-bpdu
    'Net.DVFilterBindIpAddress' = ''                          # esxi-7.network-dvfilter
    'UserVars.ESXiShellInteractiveTimeOut' = 900              # esxi-7.shell-interactive-timeout
    'UserVars.ESXiShellTimeOut' = 900                         # esxi-7.shell-timeout
    'UserVars.SuppressShellWarning' = 0                       # esxi-7.shell-warning
    'UserVars.ESXiVPsDisabledProtocols' = 'sslv3,tlsv1,tlsv1.1'  # esxi-7.tls-protocols
    'Mem.ShareForceSalting' = 2                               # esxi-7.transparent-page-sharing
}

foreach ($param in $scg_adv.GetEnumerator()) {
    Invoke-Check $param.Name {
        $setting = Get-AdvancedSetting -Entity $obj -Name $param.Name -ErrorAction Stop
        if ($null -eq $setting) {
            Log-Message "$name`: $($param.Name) is not available on this host (review manually)" -Level "NA"
        } elseif ($setting.Value -eq $param.Value) {
            Log-Message "$name`: $($param.Name) configured correctly ($($setting.Value))" -Level "PASS"
        } else {
            Invoke-Change $param.Name "$($setting.Value)" "$($param.Value)" {
                $setting | Set-AdvancedSetting -Value $param.Value -Confirm:$false -ErrorAction Stop | Out-Null
                if ($param.Name -like 'Syslog.*') { $script:SyslogChanged = $true }
            }
        }
    }
}

#####################
# Login banners: only applied when empty (esxi-7.annotations-welcomemessage, esxi-7.etc-issue)
foreach ($settingName in 'Annotations.WelcomeMessage', 'Config.Etc.Issue') {
    Invoke-Check $settingName {
        $setting = Get-AdvancedSetting -Entity $obj -Name $settingName -ErrorAction Stop
        if ($null -eq $setting) {
            Log-Message "$name`: $settingName is not available on this host (review manually)" -Level "NA"
        } elseif (-not [string]::IsNullOrEmpty("$($setting.Value)")) {
            Log-Message "$name`: $settingName is already configured, confirm that it is the approved banner" -Level "PASS"
        } else {
            Invoke-Change $settingName '(empty)' '(banner)' {
                $setting | Set-AdvancedSetting -Value $Banner -Confirm:$false -ErrorAction Stop | Out-Null
            }
        }
    }
}

#####################
# Remote logging and persistent log locations (site-specific)
# esxi-7.logs-remote
Invoke-Check "Syslog.global.logHost" {
    $setting = Get-AdvancedSetting -Entity $obj -Name 'Syslog.global.logHost' -ErrorAction Stop
    if (-not [string]::IsNullOrEmpty("$($setting.Value)")) {
        Log-Message "$name`: Syslog.global.logHost configured ($($setting.Value))" -Level "PASS"
    } elseif ([string]::IsNullOrEmpty($LogHost)) {
        Report-Manual "esxi-7.logs-remote" "No remote syslog server is configured. It is site-specific: use -LogHost"
    } else {
        Invoke-Change 'Syslog.global.logHost' '(empty)' $LogHost {
            $setting | Set-AdvancedSetting -Value $LogHost -Confirm:$false -ErrorAction Stop | Out-Null
            $script:SyslogChanged = $true
        }
    }
}

# esxi-7.logs-persistent
Invoke-Check "Log persistence" {
    $syslog = $ESXcli.system.syslog.config.get.Invoke()
    if ("$($syslog.LocalLogOutputIsPersistent)" -eq 'true') {
        Log-Message "$name`: Local log location is persistent ($($syslog.LocalLogOutput))" -Level "PASS"
    } elseif ([string]::IsNullOrEmpty($LogDir)) {
        Report-Manual "esxi-7.logs-persistent" "Local log location is not persistent ($($syslog.LocalLogOutput)). It is site-specific: use -LogDir"
    } else {
        $setting = Get-AdvancedSetting -Entity $obj -Name 'Syslog.global.logDir' -ErrorAction Stop
        Invoke-Change 'Syslog.global.logDir' "$($setting.Value)" $LogDir {
            $setting | Set-AdvancedSetting -Value $LogDir -Confirm:$false -ErrorAction Stop | Out-Null
            $script:SyslogChanged = $true
        }
    }
}

# esxi-7.logs-audit-persistent
# (the guide's remediation command sets Syslog.global.logDir; the audit record parameter is Syslog.global.auditRecord.storageDirectory)
Invoke-Check "Audit record directory" {
    $setting = Get-AdvancedSetting -Entity $obj -Name 'Syslog.global.auditRecord.storageDirectory' -ErrorAction Stop
    $auditdir = "$($setting.Value)"
    if ([string]::IsNullOrEmpty($auditdir)) {
        if ([string]::IsNullOrEmpty($AuditDir)) {
            Report-Manual "esxi-7.logs-audit-persistent" "Audit record directory is not configured. It is site-specific: use -AuditDir"
        } else {
            Invoke-Change 'Syslog.global.auditRecord.storageDirectory' '(empty)' $AuditDir {
                $setting | Set-AdvancedSetting -Value $AuditDir -Confirm:$false -ErrorAction Stop | Out-Null
                $script:SyslogChanged = $true
            }
        }
    } else {
        Log-Message "$name`: Audit record directory is configured, confirm that it is on persistent storage ($auditdir)" -Level "PASS"
    }
}

# Reload syslog so the Syslog.* changes take effect
if ($script:SyslogChanged) {
    try {
        $ESXcli.system.syslog.reload.Invoke() | Out-Null
        Log-Message "$name`: Syslog configuration reloaded" -Level "UPDATE"
    } catch {
        Log-Message "$name`: Syslog could not be reloaded: $($_.Exception.Message)" -Level "ERROR"
    }
}

#####################
# esxi-7.timekeeping-sources (done before the ntpd service, which is restarted if the servers change)
Invoke-Check "NTP servers" {
    $current = @(Get-VMHostNtpServer -VMHost $obj -ErrorAction Stop)
    if ($current.Count -gt 0) {
        Log-Message "$name`: NTP servers configured ($($current -join ', '))" -Level "PASS"
    } else {
        Invoke-Change 'NTP servers' '(none)' ($NtpServers -join ', ') {
            Add-VMHostNtpServer -VMHost $obj -NtpServer $NtpServers -Confirm:$false -ErrorAction Stop | Out-Null
            $script:NtpChanged = $true
        }
    }
}

#####################
# esxi-7.deactivate-cim, -shell, -slp, -snmp, -ssh and esxi-7.timekeeping-services
Invoke-Check "ESXi services" {
    foreach ($service in "sfcbd-watchdog", "TSM", "slpd", "snmpd", "TSM-SSH") {
        $svc = Get-VMHostService -VMHost $obj -ErrorAction Stop | Where-Object { $_.Key -eq $service }
        if ($null -eq $svc) {
            Log-Message "$name`: Service $service is not available on this host" -Level "NA"
            continue
        }
        if ($svc.Policy -eq 'off') {
            Log-Message "$name`: $service startup policy configured correctly ($($svc.Policy))" -Level "PASS"
        } else {
            Invoke-Change "$service startup policy" "$($svc.Policy)" 'off' {
                $svc | Set-VMHostService -Policy Off -Confirm:$false -ErrorAction Stop | Out-Null
            }
        }
        if ($svc.Running -eq $false) {
            Log-Message "$name`: $service is not running" -Level "PASS"
        } else {
            Invoke-Change "$service running state" 'running' 'stopped' {
                $svc | Stop-VMHostService -Confirm:$false -ErrorAction Stop | Out-Null
            }
        }
    }

    # You might also have PTP, in which case ntpd may be intentionally off.
    $svc = Get-VMHostService -VMHost $obj -ErrorAction Stop | Where-Object { $_.Key -eq 'ntpd' }
    if ($null -eq $svc) {
        Log-Message "$name`: Service ntpd is not available on this host" -Level "NA"
    } else {
        if ($svc.Policy -eq 'on') {
            Log-Message "$name`: ntpd startup policy configured correctly ($($svc.Policy))" -Level "PASS"
        } else {
            Invoke-Change "ntpd startup policy" "$($svc.Policy)" 'on' {
                $svc | Set-VMHostService -Policy On -Confirm:$false -ErrorAction Stop | Out-Null
            }
        }
        if ($svc.Running -eq $false) {
            Invoke-Change "ntpd running state" 'stopped' 'running' {
                $svc | Start-VMHostService -Confirm:$false -ErrorAction Stop | Out-Null
            }
        } elseif ($script:NtpChanged) {
            Invoke-Change "ntpd service" 'running with the old servers' 'restarted' {
                $svc | Restart-VMHostService -Confirm:$false -ErrorAction Stop | Out-Null
            }
        } else {
            Log-Message "$name`: ntpd is running" -Level "PASS"
        }
    }
}

#####################
# esxi-7.vib-acceptance-level-supported
Invoke-Check "Acceptance level" {
    $value = $ESXcli.software.acceptance.get.Invoke()
    if ($value -in 'PartnerSupported', 'VMwareCertified', 'VMwareAccepted') {
        Log-Message "$name`: Host Image Profile Acceptance Level configured correctly ($value)" -Level "PASS"
    } else {
        Invoke-Change 'Host Image Profile Acceptance Level' "$value" $AcceptanceLevel {
            $arguments = $ESXcli.software.acceptance.set.CreateArgs()
            $arguments.level = $AcceptanceLevel
            $ESXcli.software.acceptance.set.Invoke($arguments) | Out-Null
        }
    }
}

#####################
# esxi-7.firewall-incoming-default (opt-in)
Invoke-Check "Firewall default policy" {
    $fw = $ESXcli.network.firewall.get.Invoke()
    $current = "Enabled=$($fw.Enabled), DefaultAction=$($fw.DefaultAction)"
    if (("$($fw.Enabled)" -eq 'true') -and ($fw.DefaultAction -eq 'DROP')) {
        Log-Message "$name`: Firewall enabled and blocking by default ($current)" -Level "PASS"
    } else {
        Invoke-OptInChange 'Firewall default policy' $current 'Enabled=true, DefaultAction=DROP' ([bool]$RemediateFirewallDefault) 'RemediateFirewallDefault' {
            $arguments = $ESXcli.network.firewall.set.CreateArgs()
            $arguments.defaultaction = $false
            $arguments.enabled = $true
            $ESXcli.network.firewall.set.Invoke($arguments) | Out-Null
        }
    }
}

# esxi-7.firewall-restrict-access (the authorized sources are site-specific)
Invoke-Check "Firewall allowed sources" {
    if (($null -eq $FirewallRulesets) -or ($null -eq $FirewallAllowedIP) -or ($FirewallRulesets.Count -eq 0) -or ($FirewallAllowedIP.Count -eq 0)) {
        Report-Manual "esxi-7.firewall-restrict-access" "Allowed sources are site-specific and are not changed. Use -FirewallRulesets and -FirewallAllowedIP to restrict them"
        return
    }
    $allowed = @($ESXcli.network.firewall.ruleset.allowedip.list.Invoke())
    foreach ($ruleset in $FirewallRulesets) {
        $entry = $allowed | Where-Object { $_.Ruleset -eq $ruleset }
        if ($null -eq $entry) {
            Log-Message "$name`: Firewall ruleset '$ruleset' was not found" -Level "ERROR"
            continue
        }
        $current = @($entry.AllowedIPAddresses)
        $toAdd = @($FirewallAllowedIP | Where-Object { $current -notcontains $_ })
        if (($current -contains 'All') -or ($toAdd.Count -gt 0)) {
            if ($current -contains 'All') { $toAdd = @($FirewallAllowedIP) }
            Invoke-Change "Firewall ruleset '$ruleset' allowed sources" ($current -join ', ') ($FirewallAllowedIP -join ', ') {
                # As in the guide: the firewall is deactivated temporarily so the connection is not lost, and always enabled again
                $arguments = $ESXcli.network.firewall.set.CreateArgs()
                $arguments.enabled = $false
                $ESXcli.network.firewall.set.Invoke($arguments) | Out-Null
                try {
                    $arguments = $ESXcli.network.firewall.ruleset.set.CreateArgs()
                    $arguments.allowedall = $false
                    $arguments.rulesetid = $ruleset
                    $ESXcli.network.firewall.ruleset.set.Invoke($arguments) | Out-Null
                    foreach ($ip in $toAdd) {
                        $arguments = $ESXcli.network.firewall.ruleset.allowedip.add.CreateArgs()
                        $arguments.ipaddress = $ip
                        $arguments.rulesetid = $ruleset
                        $ESXcli.network.firewall.ruleset.allowedip.add.Invoke($arguments) | Out-Null
                    }
                } finally {
                    $arguments = $ESXcli.network.firewall.set.CreateArgs()
                    $arguments.enabled = $true
                    $ESXcli.network.firewall.set.Invoke($arguments) | Out-Null
                }
            }
        } else {
            Log-Message "$name`: Firewall ruleset '$ruleset' already allows the requested sources ($($current -join ', '))" -Level "PASS"
        }
    }
}

#####################
# esxi-7.lockdown-exception-users and esxi-7.lockdown-mode (opt-in)
Invoke-Check "Lockdown mode" {
    $accessManager = Get-View $view.ConfigManager.HostAccessManager -ErrorAction Stop

    $users = @($accessManager.QueryLockdownExceptions() | Where-Object { $_ })
    if ($users.Count -eq 0) {
        Log-Message "$name`: Lockdown Mode exception users configured correctly (none)" -Level "PASS"
    } else {
        Invoke-OptInChange 'Lockdown Mode exception users' ($users -join ', ') '(none)' ([bool]$EnableLockdownMode) 'EnableLockdownMode' {
            $accessManager.UpdateLockdownExceptions($null)
        }
    }

    $value = "$($accessManager.LockdownMode)"
    if ($value -eq 'lockdownDisabled') {
        Invoke-OptInChange 'Lockdown Mode' $value 'lockdownNormal' ([bool]$EnableLockdownMode) 'EnableLockdownMode' {
            $accessManager.ChangeLockdownMode('lockdownNormal')
        }
    } elseif ($value -eq 'lockdownStrict') {
        Log-Message "$name`: Lockdown Mode is strict, the guide suggests lockdownNormal. Not changed ($value)" -Level "REVIEW"
    } else {
        Log-Message "$name`: Lockdown Mode configured correctly ($value)" -Level "PASS"
    }
}

#####################
# esxi-7.secureboot and esxi-7.tpm-configuration (opt-in)
Invoke-Check "Secure Boot / TPM" {
    $encryption = $ESXcli.system.settings.encryption.get.Invoke()

    $value = "$($encryption.RequireSecureBoot)"
    if ($value -eq 'true') {
        Log-Message "$name`: Secure Boot enforcement configured correctly ($value)" -Level "PASS"
    } elseif ($view.Capability.UefiSecureBoot -ne $true) {
        Log-Message "$name`: Secure Boot enforcement is not enabled and the host does not report UEFI Secure Boot support, it is not changed ($value)" -Level "REVIEW"
    } else {
        Invoke-OptInChange 'Secure Boot enforcement' $value 'true' ([bool]$EnableSecureBootEnforcement) 'EnableSecureBootEnforcement' {
            $arguments = $ESXcli.system.settings.encryption.set.CreateArgs()
            $arguments.requiresecureboot = $true
            $ESXcli.system.settings.encryption.set.Invoke($arguments) | Out-Null
        }
    }

    $value = "$($encryption.Mode)"
    if ($value -eq 'TPM') {
        Log-Message "$name`: TPM configuration encryption configured correctly ($value)" -Level "PASS"
    } else {
        Invoke-OptInChange 'TPM configuration encryption (cannot be deactivated afterwards)' $value 'TPM' ([bool]$EnableTpmEncryption) 'EnableTpmEncryption' {
            $arguments = $ESXcli.system.settings.encryption.set.CreateArgs()
            $arguments.mode = 'TPM'
            $ESXcli.system.settings.encryption.set.Invoke($arguments) | Out-Null
        }
    }
}

#####################
# esxi-7.network-reject-forged-transmit-standardswitch, -mac-changes-, -promiscuous-mode- (opt-in)
# esxi-7.network-vgt is only reported
Invoke-Check "Standard switches" {
    $switches = Get-VirtualSwitch -VMHost $obj -Standard -ErrorAction Stop

    $policies = [ordered]@{
        'AllowPromiscuous' = 'promiscuous mode'
        'MacChanges'       = 'MAC address changes'
        'ForgedTransmits'  = 'forged transmits'
    }

    foreach ($vswitch in $switches) {
        $policy = $vswitch | Get-SecurityPolicy
        foreach ($p in $policies.Keys) {
            $value = $policy.$p
            if ($value -eq $false) {
                Log-Message "$name`: Standard switch '$vswitch' rejects $($policies[$p]) ($value)" -Level "PASS"
            } else {
                Invoke-OptInChange "Standard switch '$vswitch' $($policies[$p])" "$value" 'false' ([bool]$RemediateStandardSwitches) 'RemediateStandardSwitches' {
                    $setArguments = @{ $p = $false }
                    $vswitch | Get-SecurityPolicy | Set-SecurityPolicy @setArguments -Confirm:$false -ErrorAction Stop | Out-Null
                }
            }
        }

        foreach ($portgroup in (Get-VirtualPortGroup -VirtualSwitch $vswitch -Standard)) {
            $policy = $portgroup | Get-SecurityPolicy
            foreach ($p in $policies.Keys) {
                $value = $policy.$p
                if ($value -eq $false) {
                    Log-Message "$name`: Standard portgroup '$portgroup' rejects $($policies[$p]) ($value)" -Level "PASS"
                } else {
                    # As in the guide: the port group goes back to inheriting the (compliant) switch policy
                    Invoke-OptInChange "Standard portgroup '$portgroup' $($policies[$p])" "$value" 'inherit from switch' ([bool]$RemediateStandardSwitches) 'RemediateStandardSwitches' {
                        $setArguments = @{ "$($p)Inherited" = $true }
                        $portgroup | Get-SecurityPolicy | Set-SecurityPolicy @setArguments -Confirm:$false -ErrorAction Stop | Out-Null
                    }
                }
            }

            $vlan = $portgroup.VLanId
            if ($vlan -eq 4095) {
                Report-Manual "esxi-7.network-vgt" "Standard portgroup '$portgroup' uses VLAN 4095 (VGT). The right VLAN is site-specific, change it manually (Set-VirtualPortGroup -VLanId)"
            }
        }
    }
}

#####################
# Controls that are never changed by this utility
Invoke-Check "Active Directory" {
    $auth = Get-VMHostAuthentication -VMHost $obj -ErrorAction Stop
    if ($null -ne $auth.Domain) {
        Report-Manual "esxi-7.ad-auth-proxy" "Host is joined to $($auth.Domain). The guide has no remediation command, confirm the authentication proxy configuration"
    }
}
Report-Manual "esxi-7.iscsi-mutual-chap" "iSCSI bidirectional CHAP depends on the storage array, configure it manually if iSCSI is in use"
Report-Manual "esxi-7.vmk-management" "Confirm that management traffic is only enabled on the intended VMkernel adapters"

Log-Message "$name`: Summary: UPDATE=$($script:Summary.UPDATE) PASS=$($script:Summary.PASS) REVIEW=$($script:Summary.REVIEW) NA=$($script:Summary.NA) ERROR=$($script:Summary.ERROR)" -Level "INFO"
Log-Message "Remediation of $name completed at $(Get-Date -Format "yyyy-MM-dd HH:mm:ss")" -Level "INFO"
Log-Message "Re-run audit-esxi-7.ps1 to verify the remediation. Some changes need a service restart or a reboot to take full effect." -Level "INFO"
Log-Message "Remember to address security controls that are not covered by this utility." -Level "INFO"
