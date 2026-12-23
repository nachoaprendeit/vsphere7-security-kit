<#
    Script Name: VMware vSphere ESXi 7.0 Host Security Settings Audit Utility
    Copyright (C) 2024 Broadcom, Inc. All rights reserved.

    MODIFIED VERSION: adapted for vSphere 7.0 from audit-esxi-8.ps1.
    This is not an official Broadcom release.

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
    [switch]$NoSafetyChecks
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
    Log-Message "Type Y and press Enter to accept all terms and risk. Anything else exits." -Level "EULA"

    # Read-Host works in the console, PowerShell ISE and VS Code (RawUI.ReadKey does not work in ISE)
    $answer = Read-Host "Accept (Y/N)"
    if ($answer -ne 'Y') {
        Log-Message "EULA not accepted. Exiting." -Level "ERROR"
        Exit
    }
}

#####################
# PowerCLI version (informational only, it does not stop the audit)
Function Check-PowerCLI() {
    $installed = Get-Module -ListAvailable -Name 'VMware.VimAutomation.Core' |
        Sort-Object Version -Descending | Select-Object -First 1
    if ($null -eq $installed) {
        Log-Message "PowerCLI could not be detected. Continuing anyway." -Level "WARNING"
    } else {
        Log-Message "PowerCLI core module version: $($installed.Version)" -Level "INFO"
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
        Log-Message "vCenter Server $vcVersion is older than 7.0.3. Some checks may be reported as NA." -Level "WARNING"
    }
}

#####################
# Run one check. An unexpected failure is reported and the audit continues.
Function Invoke-Check {
    param ([string]$Title, [scriptblock]$Check)
    try {
        & $Check
    } catch {
        Log-Message "$name`: $Title could not be evaluated: $($_.Exception.Message)" -Level "ERROR"
    }
}

# Report PASS / FAIL, or NA when the host does not expose the value
Function Report-Result {
    param ([string]$Title, $Value, [bool]$Passed)
    if ($null -eq $Value) {
        Log-Message "$name`: $Title is not available on this host (review manually)" -Level "NA"
    } elseif ($Passed) {
        Log-Message "$name`: $Title configured correctly ($Value)" -Level "PASS"
    } else {
        Log-Message "$name`: $Title not configured correctly ($Value)" -Level "FAIL"
    }
}

#######################################################################################################

$script:Summary = @{ PASS = 0; FAIL = 0; REVIEW = 0; NA = 0; ERROR = 0 }

$currentDateTime = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
Log-Message "VMware ESXi 7.0 Host Security Audit v1.2 - controls of vSphere 7 SCG 703-20250422-01 only" -Level "INFO"
Log-Message "Audit of $name started at $currentDateTime from $env:COMPUTERNAME by $env:USERNAME" -Level "INFO"

# Accept EULA and terms to continue
if ($false -eq $AcceptEULA) {
    Accept-EULA
}
Log-Message "EULA accepted." -Level "INFO"

# Safety checks
if ($false -eq $NoSafetyChecks) {
    Check-PowerCLI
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

# SCG: esxi-7.supported, esxi-7.updates (informational, compare the build with the current release)
$hostVersion = [version]$obj.Version
Log-Message "$name`: ESXi version $($obj.Version) build $($obj.Build)" -Level "INFO"
if ($false -eq $NoSafetyChecks) {
    if ($hostVersion.Major -ne 7) {
        Log-Message "$name`: This script is designed for VMware ESXi 7.0. Exiting." -Level "ERROR"
        Exit
    }
    if ($hostVersion -lt [version]'7.0.3') {
        Log-Message "$name`: Host is older than 7.0.3. Some checks may be reported as NA." -Level "WARNING"
    }
}

#####################
# Advanced parameters with a fixed suggested value
$scg_adv = [ordered]@{
    'Security.AccountUnlockTime' = 900                        # esxi-7.account-auto-unlock-time
    'Security.AccountLockFailures' = 5                        # esxi-7.account-lockout
    'Security.PasswordHistory' = 5                            # esxi-7.account-password-history
    'Security.PasswordMaxDays' = 9999                         # esxi-7.account-password-max-days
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
        $vmval = (Get-AdvancedSetting -Entity $obj -Name $param.Name).Value
        Report-Result $param.Name $vmval ($vmval -eq $param.Value)
    }
}

#####################
# Site-specific values that must not be empty
# esxi-7.annotations-welcomemessage, esxi-7.etc-issue, esxi-7.logs-remote
foreach ($settingName in 'Annotations.WelcomeMessage', 'Config.Etc.Issue', 'Syslog.global.logHost') {
    Invoke-Check $settingName {
        $setting = Get-AdvancedSetting -Entity $obj -Name $settingName
        if ($null -eq $setting) {
            Report-Result $settingName $null $false
        } else {
            Report-Result $settingName "$($setting.Value)" (-not [string]::IsNullOrEmpty("$($setting.Value)"))
        }
    }
}

#####################
# esxi-7.logs-persistent (site-specific directory, it only has to be persistent)
Invoke-Check "Log persistence" {
    $syslog = $ESXcli.system.syslog.config.get.Invoke()
    $logdir = (Get-AdvancedSetting -Entity $obj -Name 'Syslog.global.logDir').Value
    $persistent = $syslog.LocalLogOutputIsPersistent
    Report-Result "Persistent log location (Syslog.global.logDir=$logdir, output=$($syslog.LocalLogOutput))" $persistent ("$persistent" -eq 'true')
}

# esxi-7.logs-audit-persistent (site-specific directory)
Invoke-Check "Audit record directory" {
    $auditdir = (Get-AdvancedSetting -Entity $obj -Name 'Syslog.global.auditRecord.storageDirectory').Value
    if ([string]::IsNullOrEmpty($auditdir)) {
        Log-Message "$name`: Audit record directory is not configured" -Level "FAIL"
    } else {
        Log-Message "$name`: Confirm that the audit record directory is on persistent storage ($auditdir)" -Level "REVIEW"
    }
}

#####################
# esxi-7.ad-auth-proxy (only applies if the feature is in use)
Invoke-Check "Active Directory" {
    $auth = Get-VMHostAuthentication -VMHost $obj -ErrorAction Stop
    if ($null -eq $auth.Domain) {
        Log-Message "$name`: Host is not joined to Active Directory (feature not in use)" -Level "INFO"
    } else {
        Log-Message "$name`: Joined to $($auth.Domain) ($($auth.DomainMembershipStatus)). Confirm the authentication proxy configuration" -Level "REVIEW"
    }
}

#####################
# esxi-7.deactivate-cim, -shell, -slp, -snmp, -ssh and esxi-7.timekeeping-services
Invoke-Check "ESXi services" {
    $allServices = Get-VMHostService -VMHost $obj -ErrorAction Stop

    foreach ($service in "sfcbd-watchdog", "TSM", "slpd", "snmpd", "TSM-SSH") {
        $svc = $allServices | Where-Object { $_.Key -eq $service }
        Report-Result "$service running state" $svc.Running ($svc.Running -eq $false)
        Report-Result "$service startup policy" $svc.Policy ($svc.Policy -eq 'off')
    }

    # You might also have PTP, in which case this may fail but your environment is alright.
    $svc = $allServices | Where-Object { $_.Key -eq 'ntpd' }
    Report-Result "ntpd running state" $svc.Running ($svc.Running -eq $true)
    Report-Result "ntpd startup policy" $svc.Policy ($svc.Policy -eq 'on')
}

# esxi-7.timekeeping-sources
Invoke-Check "NTP servers" {
    $value = Get-VMHostNtpServer -VMHost $obj -ErrorAction Stop
    if ($null -eq $value) {
        Log-Message "$name`: NTP servers not configured" -Level "FAIL"
    } else {
        Log-Message "$name`: NTP servers configured ($($value -join ', '))" -Level "PASS"
    }
}

#####################
# esxi-7.firewall-incoming-default
Invoke-Check "Firewall default policy" {
    $fw = $ESXcli.network.firewall.get.Invoke()
    $value = "Enabled=$($fw.Enabled), DefaultAction=$($fw.DefaultAction)"
    Report-Result "Firewall enabled and blocking by default" $value (("$($fw.Enabled)" -eq 'true') -and ($fw.DefaultAction -eq 'DROP'))
}

# esxi-7.firewall-restrict-access (the authorized sources are site-specific)
Invoke-Check "Firewall allowed sources" {
    $enabled = @(($ESXcli.network.firewall.ruleset.list.Invoke() | Where-Object { "$($_.Enabled)" -eq 'true' }).Name)
    foreach ($rule in $ESXcli.network.firewall.ruleset.allowedip.list.Invoke()) {
        if ($enabled -contains $rule.Ruleset) {
            $sources = $rule.AllowedIPAddresses -join ', '
            if ($sources -eq 'All') {
                Log-Message "$name`: Firewall ruleset '$($rule.Ruleset)' allows connections from any address" -Level "REVIEW"
            } else {
                Log-Message "$name`: Firewall ruleset '$($rule.Ruleset)' is restricted, confirm the sources ($sources)" -Level "REVIEW"
            }
        }
    }
}

#####################
# esxi-7.iscsi-mutual-chap (only applies if the feature is in use)
Invoke-Check "iSCSI mutual CHAP" {
    $hbas = @(Get-VMHostHba -VMHost $obj -ErrorAction Stop | Where-Object { $_.Type -eq 'IScsi' })
    if ($hbas.Count -eq 0) {
        Log-Message "$name`: No iSCSI adapters (feature not in use)" -Level "INFO"
    }
    foreach ($hba in $hbas) {
        $mutual = $hba.AuthenticationProperties.MutualChapEnabled
        Report-Result "iSCSI adapter $($hba.Device) bidirectional CHAP" $mutual ($mutual -eq $true)
    }
}

#####################
# esxi-7.lockdown-exception-users and esxi-7.lockdown-mode
Invoke-Check "Lockdown mode" {
    $accessManager = Get-View $view.ConfigManager.HostAccessManager -ErrorAction Stop

    $users = @($accessManager.QueryLockdownExceptions() | Where-Object { $_ })
    if ($users.Count -eq 0) {
        Log-Message "$name`: Lockdown Mode exception users configured correctly (none)" -Level "PASS"
    } else {
        Log-Message "$name`: Lockdown Mode exception users not configured correctly ($($users -join ', '))" -Level "FAIL"
    }

    $value = "$($accessManager.LockdownMode)"
    if ($value -eq 'lockdownStrict') {
        Log-Message "$name`: Lockdown Mode is strict, the guide suggests lockdownNormal ($value)" -Level "REVIEW"
    } else {
        Report-Result "Lockdown Mode" $value ($value -eq 'lockdownNormal')
    }
}

#####################
# esxi-7.secureboot and esxi-7.tpm-configuration
Invoke-Check "Secure Boot / TPM" {
    $encryption = $ESXcli.system.settings.encryption.get.Invoke()
    $value = $encryption.RequireSecureBoot
    Report-Result "Secure Boot enforcement" $value ("$value" -eq 'true')
    $value = $encryption.Mode
    Report-Result "TPM configuration encryption" $value ($value -eq 'TPM')
}

#####################
# esxi-7.vib-acceptance-level-supported
Invoke-Check "Acceptance level" {
    $value = $ESXcli.software.acceptance.get.Invoke()
    Report-Result "Host Image Profile Acceptance Level" $value ($value -in 'PartnerSupported', 'VMwareCertified', 'VMwareAccepted')
}

#####################
# esxi-7.network-reject-forged-transmit-standardswitch, -mac-changes-, -promiscuous-mode-
# and esxi-7.network-vgt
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
            Report-Result "Standard switch '$vswitch' rejects $($policies[$p])" $value ($value -eq $false)
        }

        foreach ($portgroup in (Get-VirtualPortGroup -VirtualSwitch $vswitch)) {
            $policy = $portgroup | Get-SecurityPolicy
            foreach ($p in $policies.Keys) {
                $value = $policy.$p
                Report-Result "Standard portgroup '$portgroup' rejects $($policies[$p])" $value ($value -eq $false)
            }

            $vlan = $portgroup.VLanId
            Report-Result "Standard portgroup '$portgroup' does not use VLAN 4095" $vlan ($vlan -ne 4095)
        }
    }
}

#####################
# esxi-7.vmk-management (site-specific)
Invoke-Check "VMkernel adapters" {
    $vmks = Get-VMHostNetworkAdapter -VMHost $obj -VMKernel -ErrorAction Stop
    foreach ($vmk in $vmks) {
        if ($vmk.ManagementTrafficEnabled) {
            Log-Message "$name`: VMkernel NIC '$vmk' ($($vmk.IP)) has management enabled, confirm that this is intended" -Level "REVIEW"
        } else {
            Log-Message "$name`: VMkernel NIC '$vmk' ($($vmk.IP)) does not have management enabled" -Level "INFO"
        }
    }
}

Log-Message "$name`: Summary: PASS=$($script:Summary.PASS) FAIL=$($script:Summary.FAIL) REVIEW=$($script:Summary.REVIEW) NA=$($script:Summary.NA) ERROR=$($script:Summary.ERROR)" -Level "INFO"
Log-Message "$name`: Audit of $name completed at $(Get-Date -Format "yyyy-MM-dd HH:mm:ss")" -Level "INFO"
