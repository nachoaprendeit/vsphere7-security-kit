<#
    Script Name: VMware vCenter 7.0 Security Settings Remediation Utility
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
    # vCenter Server name
    [Parameter(Mandatory=$true)]
    [ValidateNotNullOrEmpty()]
    [string]$Name,
    # Output File Name
    [Parameter(Mandatory=$false)]
    [ValidateNotNullOrEmpty()]
    [string]$OutputFileName,
    # Credential for the SSO (Connect-SsoAdminServer) and appliance (Connect-CisServer) changes.
    # Not needed if you already connected with connect.ps1.
    [Parameter(Mandatory=$false)]
    [System.Management.Automation.PSCredential]$Credential,
    # Accept-EULA
    [Parameter(Mandatory=$false)]
    [switch]$AcceptEULA,
    # Skip safety checks
    [Parameter(Mandatory=$false)]
    [switch]$NoSafetyChecks,

    # ---- Site-specific values ----
    # Legal banner for etc.issue. Only applied when it is empty (vcenter-7.etc-issue).
    [Parameter(Mandatory=$false)]
    [string]$Banner = "Authorized users only. Actual or attempted unauthorized use of this system is prohibited and may result in criminal, civil, security, or administrative proceedings and/or penalties. Use of this information system indicates consent to monitoring and recording, without notice or permission. Users have no expectation of privacy in any use of this system. Any information stored on, or transiting this system, or obtained by monitoring and/or recording, may be disclosed to law enforcement and/or used in accordance with Federal law, State statute, and organization policy. If you are not an authorized user of this system, exit the system at this time.",
    # NTP servers of the appliance, used by -RemediateApplianceTime. Default: the guide's sample values.
    [Parameter(Mandatory=$false)]
    [string[]]$ApplianceNtpServers = @('0.vmware.pool.ntp.org', '1.vmware.pool.ntp.org', '2.vmware.pool.ntp.org', '3.vmware.pool.ntp.org'),

    # ---- Opt-in changes ----
    # Distributed switch and port group settings (vcenter-7.network-*)
    [Parameter(Mandatory=$false)]
    [switch]$RemediateDistributedSwitches,
    # Appliance time synchronization with NTP (vcenter-7.vami-time). Make sure the servers are reachable first.
    [Parameter(Mandatory=$false)]
    [switch]$RemediateApplianceTime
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

# Wait for a vSphere task and raise its error, if any
Function Wait-VimTask {
    param ($Task)
    $t = Get-View -Id $Task
    while (($t.Info.State -eq 'running') -or ($t.Info.State -eq 'queued')) {
        Start-Sleep -Milliseconds 500
        $t.UpdateViewData('Info')
    }
    if ($t.Info.State -eq 'error') {
        throw $t.Info.Error.LocalizedMessage
    }
}

# Reconfigure a distributed port group. $Fill receives the spec and fills in the settings to change.
Function Update-DvPortgroup {
    param ($Portgroup, [scriptblock]$Fill)
    $pgView = Get-VDPortgroup -Id $Portgroup.Id | Get-View
    $spec = New-Object VMware.Vim.DVPortgroupConfigSpec
    $spec.ConfigVersion = $pgView.Config.ConfigVersion
    & $Fill $spec
    Wait-VimTask ($pgView.ReconfigureDVPortgroup_Task($spec))
}

$script:Summary = @{ PASS = 0; FAIL = 0; REVIEW = 0; NA = 0; ERROR = 0; UPDATE = 0 }

$currentDateTime = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
Log-Message "VMware vCenter 7.0 Security Remediation v1.0 - controls of vSphere 7 SCG 703-20250422-01 only" -Level "INFO"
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

$vc = $global:DefaultVIServers | Select-Object -First 1
if ($null -eq $vc) {
    Log-Message "Connect to the vCenter Server (use Connect-VIServer) prior to running this script." -Level "ERROR"
    Exit
}

#####################
# Optional connections for SSO policies and the vCenter appliance (VAMI)
$connectedSso = $false
$connectedCis = $false
if ($Credential) {
    if (($null -eq $global:DefaultSsoAdminServers) -or ($global:DefaultSsoAdminServers.Count -eq 0)) {
        try {
            Connect-SsoAdminServer -Server $Name -User $Credential.UserName -Password $Credential.GetNetworkCredential().Password -ErrorAction Stop | Out-Null
            $connectedSso = $true
        } catch {
            Log-Message "$name`: Could not connect to the SSO admin service: $($_.Exception.Message)" -Level "WARNING"
        }
    }
    if (($null -eq $global:DefaultCisServers) -or ($global:DefaultCisServers.Count -eq 0)) {
        try {
            Connect-CisServer -Server $Name -Credential $Credential -ErrorAction Stop | Out-Null
            $connectedCis = $true
        } catch {
            Log-Message "$name`: Could not connect to the CIS service: $($_.Exception.Message)" -Level "WARNING"
        }
    }
}

Log-Message "$name`: vCenter Server version $($vc.Version) build $($vc.Build)" -Level "INFO"

#####################
# Advanced settings of the vCenter Server
# vcenter-7.etc-issue (site-specific text, only applied when empty)
Invoke-Check "etc.issue" {
    $setting = Get-AdvancedSetting -Entity $vc -Name 'etc.issue' -ErrorAction Stop
    if ($null -ne $setting -and -not [string]::IsNullOrEmpty("$($setting.Value)")) {
        Log-Message "$name`: etc.issue is set, confirm that the text is the approved banner" -Level "PASS"
    } else {
        Invoke-Change 'etc.issue' '(empty)' '(banner)' {
            if ($null -ne $setting) {
                $setting | Set-AdvancedSetting -Value $Banner -Confirm:$false -ErrorAction Stop | Out-Null
            } else {
                New-AdvancedSetting -Entity $vc -Name 'etc.issue' -Value $Banner -Force -Confirm:$false -ErrorAction Stop | Out-Null
            }
        }
    }
}

$vc_adv = [ordered]@{
    'vpxd.event.syslog.enabled'                  = 'true'   # vcenter-7.events-remote-logging
    'config.log.level'                           = 'info'   # vcenter-7.logs-level-global
    'VirtualCenter.VimPasswordExpirationInDays'  = '30'     # vcenter-7.vpxuser-rotation
}
foreach ($key in $vc_adv.Keys) {
    Invoke-Check $key {
        $setting = Get-AdvancedSetting -Entity $vc -Name $key -ErrorAction Stop
        $value = $null
        if ($null -ne $setting) { $value = "$($setting.Value)" }
        if ($value -eq $vc_adv[$key]) {
            Log-Message "$name`: $key configured correctly ($value)" -Level "PASS"
        } else {
            Invoke-Change $key "$value" $vc_adv[$key] {
                if ($null -ne $setting) {
                    $setting | Set-AdvancedSetting -Value $vc_adv[$key] -Confirm:$false -ErrorAction Stop | Out-Null
                } else {
                    New-AdvancedSetting -Entity $vc -Name $key -Value $vc_adv[$key] -Force -Confirm:$false -ErrorAction Stop | Out-Null
                }
            }
        }
    }
}

#####################
# SSO policies (needs VMware.vSphere.SsoAdmin and Connect-SsoAdminServer)
$ssoReady = ($null -ne (Get-Command Get-SsoLockoutPolicy -ErrorAction SilentlyContinue)) -and
            ($null -ne $global:DefaultSsoAdminServers) -and ($global:DefaultSsoAdminServers.Count -gt 0)
if ($ssoReady) {
    Invoke-Check "SSO lockout policy" {
        $p = Get-SsoLockoutPolicy
        $interval = $p.FailedAttempIntervalSec
        if ($null -eq $interval) { $interval = $p.FailedAttemptIntervalSec }
        $items = @(
            @{ Param = 'MaxFailedAttempts';        Target = 5;   Current = $p.MaxFailedAttempts },        # vcenter-7.administration-sso-lockout-policy-max-attempts
            @{ Param = 'FailedAttemptIntervalSec'; Target = 900; Current = $interval },                   # vcenter-7.administration-failed-login-interval
            @{ Param = 'AutoUnlockIntervalSec';    Target = 0;   Current = $p.AutoUnlockIntervalSec }     # vcenter-7.administration-sso-lockout-policy-unlock-time
        )
        foreach ($it in $items) {
            if ($it.Current -eq $it.Target) {
                Log-Message "$name`: SSO $($it.Param) configured correctly ($($it.Current))" -Level "PASS"
            } else {
                Invoke-Change "SSO $($it.Param)" "$($it.Current)" "$($it.Target)" {
                    $setArguments = @{ $it.Param = $it.Target }
                    Get-SsoLockoutPolicy | Set-SsoLockoutPolicy @setArguments -ErrorAction Stop | Out-Null
                }
            }
        }
    }
    Invoke-Check "SSO password policy" {
        $p = Get-SsoPasswordPolicy
        $items = @(
            @{ Param = 'PasswordLifetimeDays';              Target = 9999; Current = $p.PasswordLifetimeDays },               # vcenter-7.administration-sso-password-lifetime
            @{ Param = 'ProhibitedPreviousPasswordsCount';  Target = 5;    Current = $p.ProhibitedPreviousPasswordsCount },   # vcenter-7.administration-sso-password-reuse
            @{ Param = 'MinLength';                         Target = 15;   Current = $p.MinLength;  AtLeast = $true },        # vcenter-7.administration-sso-password-policy
            @{ Param = 'MaxLength';                         Target = 64;   Current = $p.MaxLength },
            @{ Param = 'MinNumericCount';                   Target = 1;    Current = $p.MinNumericCount },
            @{ Param = 'MinSpecialCharCount';               Target = 1;    Current = $p.MinSpecialCharCount },
            @{ Param = 'MinAlphabeticCount';                Target = 2;    Current = $p.MinAlphabeticCount },
            @{ Param = 'MinUppercaseCount';                 Target = 1;    Current = $p.MinUppercaseCount },
            @{ Param = 'MinLowercaseCount';                 Target = 1;    Current = $p.MinLowercaseCount },
            @{ Param = 'MaxIdenticalAdjacentCharacters';    Target = 3;    Current = $p.MaxIdenticalAdjacentCharacters }
        )
        foreach ($it in $items) {
            if ($it.AtLeast) { $ok = ($it.Current -ge $it.Target) } else { $ok = ($it.Current -eq $it.Target) }
            if ($ok) {
                Log-Message "$name`: SSO $($it.Param) configured correctly ($($it.Current))" -Level "PASS"
            } else {
                Invoke-Change "SSO $($it.Param)" "$($it.Current)" "$($it.Target)" {
                    $setArguments = @{ $it.Param = $it.Target }
                    Get-SsoPasswordPolicy | Set-SsoPasswordPolicy @setArguments -ErrorAction Stop | Out-Null
                }
            }
        }
    }
} else {
    Log-Message "$name`: vcenter-7.administration-sso-* need the VMware.vSphere.SsoAdmin module and Connect-SsoAdminServer (use connect.ps1 or -Credential)" -Level "NA"
}

#####################
# vCenter appliance (VAMI) (needs Connect-CisServer)
$cisReady = ($null -ne (Get-Command Get-CisService -ErrorAction SilentlyContinue)) -and
            ($null -ne $global:DefaultCisServers) -and ($global:DefaultCisServers.Count -gt 0)
if ($cisReady) {
    # vcenter-7.vami-access-ssh
    Invoke-Check "VAMI SSH" {
        $ssh = (Get-CisService -Name "com.vmware.appliance.access.ssh").get()
        if ($ssh -eq $false) {
            Log-Message "$name`: Appliance SSH login is deactivated ($ssh)" -Level "PASS"
        } else {
            Invoke-Change 'Appliance SSH login' "$ssh" 'false' {
                (Get-CisService -Name "com.vmware.appliance.access.ssh").set($false) | Out-Null
            }
        }
    }

    # vcenter-7.vami-syslog (the guide has no remediation command)
    Invoke-Check "VAMI syslog" {
        $fwd = @((Get-CisService -Name "com.vmware.appliance.logging.forwarding").get())
        if ($fwd.Count -eq 0) {
            Report-Manual "vcenter-7.vami-syslog" "No remote syslog server is configured on the appliance. Configure it manually in the VAMI"
        } else {
            Log-Message "$name`: Appliance syslog forwarding configured ($(($fwd | ForEach-Object { $_.hostname }) -join ', '))" -Level "PASS"
        }
    }

    # vcenter-7.vami-time (opt-in)
    Invoke-Check "VAMI time" {
        $ntp = @((Get-CisService -Name "com.vmware.appliance.ntp").get())
        if ($ntp.Count -gt 0) {
            Log-Message "$name`: Appliance NTP servers defined ($($ntp -join ', '))" -Level "PASS"
        } else {
            Invoke-OptInChange 'Appliance NTP servers' '(none)' ($ApplianceNtpServers -join ', ') ([bool]$RemediateApplianceTime) 'RemediateApplianceTime' {
                # An array is sent (the guide's example passes the servers as one comma-separated string)
                (Get-CisService -Name "com.vmware.appliance.ntp").set(@($ApplianceNtpServers)) | Out-Null
            }
        }
        $mode = (Get-CisService -Name "com.vmware.appliance.timesync").get()
        if ("$mode" -eq 'NTP') {
            Log-Message "$name`: Appliance time synchronization mode configured correctly ($mode)" -Level "PASS"
        } else {
            Invoke-OptInChange 'Appliance time synchronization mode' "$mode" 'NTP' ([bool]$RemediateApplianceTime) 'RemediateApplianceTime' {
                (Get-CisService -Name "com.vmware.appliance.timesync").set("NTP") | Out-Null
            }
        }
    }
} else {
    Log-Message "$name`: vcenter-7.vami-access-ssh / vami-syslog / vami-time need Connect-CisServer (use connect.ps1 or -Credential)" -Level "NA"
}

#####################
# Distributed switches and port groups (opt-in; uplink port groups are skipped)
if ($null -eq (Get-Command Get-VDSwitch -ErrorAction SilentlyContinue)) {
    Log-Message "$name`: vcenter-7.network-* need the VMware.VimAutomation.Vds module" -Level "NA"
} else {
    Invoke-Check "Distributed switches" {
        $vdswitches = @(Get-VDSwitch -ErrorAction Stop)
        if ($vdswitches.Count -eq 0) {
            Log-Message "$name`: No distributed switches (network-* controls do not apply)" -Level "INFO"
        }

        $secProps = [ordered]@{ 'AllowPromiscuous' = 'promiscuous mode'; 'MacChanges' = 'MAC address changes'; 'ForgedTransmits' = 'forged transmits' }
        $overrideFalse = 'UplinkTeamingOverrideAllowed','LivePortMovingAllowed','VlanOverrideAllowed','SecurityPolicyOverrideAllowed',
                         'VendorConfigOverrideAllowed','ShapingOverrideAllowed','IpfixOverrideAllowed','TrafficFilterOverrideAllowed'
        $optIn = [bool]$RemediateDistributedSwitches

        foreach ($vds in $vdswitches) {
            $cfg = $vds.ExtensionData.Config

            # vcenter-7.network-reject-* (switch level)
            $policy = Get-VDSecurityPolicy -VDSwitch $vds
            foreach ($p in $secProps.Keys) {
                $value = $policy.$p
                if ($value -eq $false) {
                    Log-Message "$name`: Distributed switch '$vds' rejects $($secProps[$p]) ($value)" -Level "PASS"
                } else {
                    Invoke-OptInChange "Distributed switch '$vds' $($secProps[$p])" "$value" 'false' $optIn 'RemediateDistributedSwitches' {
                        $setArguments = @{ $p = $false }
                        Get-VDSecurityPolicy -VDSwitch $vds | Set-VDSecurityPolicy @setArguments -Confirm:$false -ErrorAction Stop | Out-Null
                    }
                }
            }

            # vcenter-7.network-restrict-discovery-protocol
            $lldp = $cfg.LinkDiscoveryProtocolConfig
            if ($null -ne $lldp -and "$($lldp.Operation)" -eq 'none') {
                Log-Message "$name`: Distributed switch '$vds' discovery protocol is deactivated ($($lldp.Protocol): $($lldp.Operation))" -Level "PASS"
            } else {
                $protocol = 'cdp'
                if ($null -ne $lldp -and -not [string]::IsNullOrEmpty("$($lldp.Protocol)")) { $protocol = "$($lldp.Protocol)" }
                Invoke-OptInChange "Distributed switch '$vds' discovery protocol" "$($lldp.Operation)" 'none' $optIn 'RemediateDistributedSwitches' {
                    $vdsView = Get-VDSwitch -Id $vds.Id | Get-View
                    $spec = New-Object VMware.Vim.VMwareDVSConfigSpec
                    $spec.LinkDiscoveryProtocolConfig = New-Object VMware.Vim.LinkDiscoveryProtocolConfig
                    $spec.LinkDiscoveryProtocolConfig.Protocol = $protocol
                    $spec.LinkDiscoveryProtocolConfig.Operation = 'none'
                    $spec.ConfigVersion = $vdsView.Config.ConfigVersion
                    Wait-VimTask ($vdsView.ReconfigureDvs_Task($spec))
                }
            }

            # vcenter-7.network-restrict-netflow-usage (collector) and vcenter-7.network-restrict-port-mirroring
            $collector = "$($cfg.IpfixConfig.CollectorIpAddress)"
            if (-not [string]::IsNullOrEmpty($collector)) {
                Report-Manual "vcenter-7.network-restrict-netflow-usage" "Distributed switch '$vds' has a NetFlow collector ($collector). Confirm that it is authorized, it is not removed automatically"
            }
            $vspan = @($cfg.VspanSession)
            if ($vspan.Count -gt 0 -and $null -ne $vspan[0]) {
                Report-Manual "vcenter-7.network-restrict-port-mirroring" "Distributed switch '$vds' has $($vspan.Count) port mirroring session(s). Confirm that they are authorized"
            }

            foreach ($pg in (Get-VDPortgroup -VDSwitch $vds | Where-Object { -not $_.ExtensionData.Config.Uplink })) {
                # vcenter-7.network-reject-* (port group level)
                $policy = Get-VDSecurityPolicy -VDPortgroup $pg
                foreach ($p in $secProps.Keys) {
                    $value = $policy.$p
                    if ($value -eq $false) {
                        Log-Message "$name`: Distributed portgroup '$pg' rejects $($secProps[$p]) ($value)" -Level "PASS"
                    } else {
                        Invoke-OptInChange "Distributed portgroup '$pg' $($secProps[$p])" "$value" 'false' $optIn 'RemediateDistributedSwitches' {
                            $setArguments = @{ $p = $false }
                            Get-VDSecurityPolicy -VDPortgroup $pg | Set-VDSecurityPolicy @setArguments -Confirm:$false -ErrorAction Stop | Out-Null
                        }
                    }
                }

                # vcenter-7.network-reset-port
                $reset = $pg.ExtensionData.Config.Policy.PortConfigResetAtDisconnect
                if ($reset -eq $true) {
                    Log-Message "$name`: Distributed portgroup '$pg' resets port configuration at disconnect ($reset)" -Level "PASS"
                } else {
                    Invoke-OptInChange "Distributed portgroup '$pg' reset port configuration at disconnect" "$reset" 'true' $optIn 'RemediateDistributedSwitches' {
                        Update-DvPortgroup $pg {
                            param ($spec)
                            $spec.DefaultPortConfig = New-Object VMware.Vim.VMwareDVSPortSetting
                            $spec.Policy = New-Object VMware.Vim.VMwareDVSPortgroupPolicy
                            $spec.Policy.PortConfigResetAtDisconnect = $true
                        }
                    }
                }

                # vcenter-7.network-restrict-port-level-overrides
                $pol = $pg.ExtensionData.Config.Policy
                $bad = @($overrideFalse | Where-Object { $pol.$_ -eq $true })
                if ($pol.BlockOverrideAllowed -ne $true) { $bad += 'BlockOverrideAllowed=false' }
                if ($bad.Count -eq 0) {
                    Log-Message "$name`: Distributed portgroup '$pg' port-level overrides configured correctly" -Level "PASS"
                } else {
                    Invoke-OptInChange "Distributed portgroup '$pg' port-level overrides" ($bad -join ', ') 'only Block Ports allowed' $optIn 'RemediateDistributedSwitches' {
                        Update-DvPortgroup $pg {
                            param ($spec)
                            $spec.DefaultPortConfig = New-Object VMware.Vim.VMwareDVSPortSetting
                            $spec.Policy = New-Object VMware.Vim.VMwareDVSPortgroupPolicy
                            $spec.Policy.UplinkTeamingOverrideAllowed = $false
                            $spec.Policy.BlockOverrideAllowed = $true
                            $spec.Policy.LivePortMovingAllowed = $false
                            $spec.Policy.VlanOverrideAllowed = $false
                            $spec.Policy.SecurityPolicyOverrideAllowed = $false
                            $spec.Policy.VendorConfigOverrideAllowed = $false
                            $spec.Policy.ShapingOverrideAllowed = $false
                            $spec.Policy.IpfixOverrideAllowed = $false
                            $spec.Policy.TrafficFilterOverrideAllowed = $false
                        }
                    }
                }

                # vcenter-7.network-restrict-netflow-usage (port group)
                $ipfix = $pg.ExtensionData.Config.DefaultPortConfig.IpfixEnabled
                if (($null -ne $ipfix) -and ($ipfix.Value -eq $true)) {
                    Invoke-OptInChange "Distributed portgroup '$pg' NetFlow" 'true' 'false' $optIn 'RemediateDistributedSwitches' {
                        Update-DvPortgroup $pg {
                            param ($spec)
                            $spec.DefaultPortConfig = New-Object VMware.Vim.VMwareDVSPortSetting
                            $spec.DefaultPortConfig.IpfixEnabled = New-Object VMware.Vim.BoolPolicy
                            $spec.DefaultPortConfig.IpfixEnabled.Inherited = $false
                            $spec.DefaultPortConfig.IpfixEnabled.Value = $false
                        }
                    }
                } else {
                    Log-Message "$name`: Distributed portgroup '$pg' does not have NetFlow enabled" -Level "PASS"
                }

                # vcenter-7.network-vgt (the right VLAN is site-specific)
                $vlan = $pg.ExtensionData.Config.DefaultPortConfig.Vlan
                if (($null -ne $vlan) -and ($vlan.GetType().Name -match 'Trunk')) {
                    Report-Manual "vcenter-7.network-vgt" "Distributed portgroup '$pg' uses VLAN trunking (VGT) ($($pg.VlanConfiguration)). Change it manually (Set-VDVlanConfiguration)"
                }
            }
        }
    }
}

#####################
# Controls without a public API or that depend on the site
Report-Manual "vcenter-7.administration-client-session-timeout" "Confirm that the vSphere Client session timeout is 15 minutes (Administration > Client Configuration)"
Report-Manual "vcenter-7.administration-login-message-*" "Configure the login message from an appliance shell: /opt/vmware/bin/sso-config.sh -set_logon_banner -title <title> <file>. Deactivate the shell again afterwards"
Report-Manual "vcenter-7.administration-sso-groups" "Confirm that no unnecessary SSO group memberships exist (Administration > Single Sign On > Users and Groups)"
Report-Manual "vcenter-7.events-database-retention" "Confirm that task and event retention is 30 days (Settings > Advanced Settings, config.vpxd.task.maxAge / event.maxAge)"
Report-Manual "vcenter-7.vami-administration-password-expiration" "Confirm that the appliance root password expiration is configured in the VAMI"
Report-Manual "vcenter-7.vami-backup" "Confirm that a file-based backup schedule is configured in the VAMI"
Report-Manual "vcenter-7.supported / vcenter-7.vami-updates" "Confirm that version $($vc.Version) build $($vc.Build) is a current, supported release"

if ($connectedSso) { try { Disconnect-SsoAdminServer -Server $global:DefaultSsoAdminServers -ErrorAction SilentlyContinue } catch {} }
if ($connectedCis) { try { Disconnect-CisServer -Server * -Confirm:$false -ErrorAction SilentlyContinue } catch {} }

Log-Message "$name`: Summary: UPDATE=$($script:Summary.UPDATE) PASS=$($script:Summary.PASS) REVIEW=$($script:Summary.REVIEW) NA=$($script:Summary.NA) ERROR=$($script:Summary.ERROR)" -Level "INFO"
Log-Message "Remediation of $name completed at $(Get-Date -Format "yyyy-MM-dd HH:mm:ss")" -Level "INFO"
Log-Message "Re-run audit-vcenter-7.ps1 to verify the remediation." -Level "INFO"
Log-Message "Remember to address security controls that are not covered by this utility." -Level "INFO"
