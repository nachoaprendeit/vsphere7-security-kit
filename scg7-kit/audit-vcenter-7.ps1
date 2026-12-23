<#
    Script Name: VMware vCenter Server 7.0 Security Settings Audit Utility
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
    # vCenter Server name
    [Parameter(Mandatory=$true)]
    [ValidateNotNullOrEmpty()]
    [string]$Name,
    # Output File Name
    [Parameter(Mandatory=$false)]
    [ValidateNotNullOrEmpty()]
    [string]$OutputFileName,
    # Optional credential for the SSO (Connect-SsoAdminServer) and appliance (Connect-CisServer) checks
    [Parameter(Mandatory=$false)]
    [System.Management.Automation.PSCredential]$Credential,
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



Function Check-vCenter() {
    if ($global:DefaultVIServers.Count -ne 1) {
        Log-Message "Connect to a single vCenter Server (use Connect-VIServer) prior to running this script." -Level "ERROR"
        Exit
    }
    if ([version]$global:DefaultVIServers[0].Version -lt [version]'7.0' -or [version]$global:DefaultVIServers[0].Version -ge [version]'8.0') {
        Log-Message "This script is for vCenter Server 7.0. Detected version: $($global:DefaultVIServers[0].Version)" -Level "ERROR"
        Exit
    }
}

# Controls that have no public API or are site-specific: reported for manual confirmation
Function Report-Manual {
    param ([string]$ControlId, [string]$Text)
    Log-Message "$name`: $ControlId - $Text" -Level "REVIEW"
}

#######################################################################################################

$script:Summary = @{ PASS = 0; FAIL = 0; REVIEW = 0; NA = 0; ERROR = 0 }

$currentDateTime = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
Log-Message "VMware vCenter Server 7.0 Security Audit v1.0 (vcenter-7 controls, SCG 703-20250422-01)" -Level "INFO"
Log-Message "Audit of $name started at $currentDateTime from $env:COMPUTERNAME by $env:USERNAME" -Level "INFO"

if ($false -eq $AcceptEULA) {
    Accept-EULA
}
Log-Message "EULA accepted." -Level "INFO"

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

# vcenter-7.supported and vcenter-7.vami-updates
Log-Message "$name`: vCenter Server version $($vc.Version) build $($vc.Build)" -Level "INFO"
Report-Manual "vcenter-7.supported / vcenter-7.vami-updates" "Confirm that version $($vc.Version) build $($vc.Build) is a current, supported release"

#####################
# Advanced settings of the vCenter Server
# vcenter-7.etc-issue (site-specific text, it must not be empty)
Invoke-Check "etc.issue" {
    $setting = Get-AdvancedSetting -Entity $vc -Name 'etc.issue' -ErrorAction Stop
    if ($null -eq $setting -or [string]::IsNullOrEmpty("$($setting.Value)")) {
        Log-Message "$name`: etc.issue is not set (the guide asks for the organization's legal banner)" -Level "FAIL"
    } else {
        Log-Message "$name`: etc.issue is set, confirm that the text is the approved banner" -Level "PASS"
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
        Report-Result $key $value ($value -eq $vc_adv[$key])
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
        Report-Result "SSO max failed login attempts" $p.MaxFailedAttempts ($p.MaxFailedAttempts -eq 5)
        Report-Result "SSO failed attempt interval (s)" $interval ($interval -eq 900)
        Report-Result "SSO auto unlock interval (s)" $p.AutoUnlockIntervalSec ($p.AutoUnlockIntervalSec -eq 0)
    }
    Invoke-Check "SSO password policy" {
        $p = Get-SsoPasswordPolicy
        Report-Result "SSO password lifetime (days)" $p.PasswordLifetimeDays ($p.PasswordLifetimeDays -eq 9999)
        Report-Result "SSO password reuse restriction" $p.ProhibitedPreviousPasswordsCount ($p.ProhibitedPreviousPasswordsCount -eq 5)
        $expected = [ordered]@{
            MinLength = 15; MaxLength = 64; MinSpecialCharCount = 1; MinAlphabeticCount = 2
            MinUppercaseCount = 1; MinLowercaseCount = 1; MinNumericCount = 1; MaxIdenticalAdjacentCharacters = 3
        }
        foreach ($k in $expected.Keys) {
            Report-Result "SSO password policy $k" $p.$k ($p.$k -eq $expected[$k])
        }
    }
} else {
    Log-Message "$name`: vcenter-7.administration-sso-* checks need the VMware.vSphere.SsoAdmin module and Connect-SsoAdminServer (or use -Credential)" -Level "NA"
}

#####################
# vCenter appliance (VAMI) (needs Connect-CisServer)
$cisReady = ($null -ne (Get-Command Get-CisService -ErrorAction SilentlyContinue)) -and
            ($null -ne $global:DefaultCisServers) -and ($global:DefaultCisServers.Count -gt 0)
if ($cisReady) {
    Invoke-Check "VAMI SSH" {
        $ssh = (Get-CisService -Name "com.vmware.appliance.access.ssh").get()
        Report-Result "Appliance SSH login deactivated" $ssh ($ssh -eq $false)
    }
    Invoke-Check "VAMI syslog" {
        $fwd = @((Get-CisService -Name "com.vmware.appliance.logging.forwarding").get())
        if ($fwd.Count -eq 0) {
            Log-Message "$name`: No remote syslog server configured on the appliance" -Level "FAIL"
        } else {
            Log-Message "$name`: Appliance syslog forwarding configured ($(($fwd | ForEach-Object { $_.hostname }) -join ', '))" -Level "PASS"
        }
    }
    Invoke-Check "VAMI time" {
        $mode = (Get-CisService -Name "com.vmware.appliance.timesync").get()
        $ntp = @((Get-CisService -Name "com.vmware.appliance.ntp").get())
        Report-Result "Appliance time synchronization mode" $mode ("$mode" -eq 'NTP')
        if ($ntp.Count -eq 0) {
            Log-Message "$name`: No NTP servers configured on the appliance" -Level "FAIL"
        } else {
            Log-Message "$name`: Appliance NTP servers ($($ntp -join ', '))" -Level "PASS"
        }
    }
} else {
    Log-Message "$name`: vcenter-7.vami-access-ssh / vami-syslog / vami-time need Connect-CisServer (or use -Credential)" -Level "NA"
}

#####################
# Distributed switches and port groups (uplink port groups are skipped)
if ($null -eq (Get-Command Get-VDSwitch -ErrorAction SilentlyContinue)) {
    Log-Message "$name`: vcenter-7.network-* checks need the VMware.VimAutomation.Vds module" -Level "NA"
} else {
    Invoke-Check "Distributed switches" {
        $vdswitches = @(Get-VDSwitch -ErrorAction Stop)
        if ($vdswitches.Count -eq 0) {
            Log-Message "$name`: No distributed switches (network-* controls do not apply)" -Level "INFO"
        }

        $secProps = [ordered]@{ 'AllowPromiscuous' = 'promiscuous mode'; 'MacChanges' = 'MAC address changes'; 'ForgedTransmits' = 'forged transmits' }
        $overrideFalse = 'UplinkTeamingOverrideAllowed','LivePortMovingAllowed','VlanOverrideAllowed','SecurityPolicyOverrideAllowed',
                         'VendorConfigOverrideAllowed','ShapingOverrideAllowed','IpfixOverrideAllowed','TrafficFilterOverrideAllowed'

        foreach ($vds in $vdswitches) {
            $cfg = $vds.ExtensionData.Config

            # vcenter-7.network-reject-* (switch level)
            $policy = Get-VDSecurityPolicy -VDSwitch $vds
            foreach ($p in $secProps.Keys) {
                Report-Result "Distributed switch '$vds' rejects $($secProps[$p])" $policy.$p ($policy.$p -eq $false)
            }

            # vcenter-7.network-restrict-discovery-protocol
            $lldp = $cfg.LinkDiscoveryProtocolConfig
            if ($null -eq $lldp) {
                Report-Result "Distributed switch '$vds' discovery protocol" $null $false
            } else {
                Report-Result "Distributed switch '$vds' discovery protocol ($($lldp.Protocol))" $lldp.Operation ("$($lldp.Operation)" -eq 'none')
            }

            # vcenter-7.network-restrict-netflow-usage (collector)
            $collector = "$($cfg.IpfixConfig.CollectorIpAddress)"
            if ([string]::IsNullOrEmpty($collector)) {
                Log-Message "$name`: Distributed switch '$vds' has no NetFlow collector" -Level "PASS"
            } else {
                Log-Message "$name`: Distributed switch '$vds' has a NetFlow collector ($collector)" -Level "FAIL"
            }

            # vcenter-7.network-restrict-port-mirroring
            $vspan = @($cfg.VspanSession)
            if ($vspan.Count -eq 0 -or $null -eq $vspan[0]) {
                Log-Message "$name`: Distributed switch '$vds' has no port mirroring sessions" -Level "PASS"
            } else {
                Log-Message "$name`: Distributed switch '$vds' has $($vspan.Count) port mirroring session(s)" -Level "FAIL"
            }

            foreach ($pg in (Get-VDPortgroup -VDSwitch $vds | Where-Object { -not $_.ExtensionData.Config.Uplink })) {
                # vcenter-7.network-reject-* (port group level)
                $policy = Get-VDSecurityPolicy -VDPortgroup $pg
                foreach ($p in $secProps.Keys) {
                    Report-Result "Distributed portgroup '$pg' rejects $($secProps[$p])" $policy.$p ($policy.$p -eq $false)
                }

                # vcenter-7.network-reset-port
                $reset = $pg.ExtensionData.Config.Policy.PortConfigResetAtDisconnect
                Report-Result "Distributed portgroup '$pg' resets port configuration at disconnect" $reset ($reset -eq $true)

                # vcenter-7.network-restrict-port-level-overrides
                $pol = $pg.ExtensionData.Config.Policy
                Report-Result "Distributed portgroup '$pg' Block Ports override" $pol.BlockOverrideAllowed ($pol.BlockOverrideAllowed -eq $true)
                $bad = @($overrideFalse | Where-Object { $pol.$_ -eq $true })
                if ($bad.Count -eq 0) {
                    Log-Message "$name`: Distributed portgroup '$pg' has no other port-level overrides allowed" -Level "PASS"
                } else {
                    Log-Message "$name`: Distributed portgroup '$pg' allows port-level overrides ($($bad -join ', '))" -Level "FAIL"
                }

                # vcenter-7.network-restrict-netflow-usage (port group)
                $ipfix = $pg.ExtensionData.Config.DefaultPortConfig.IpfixEnabled
                if (($null -ne $ipfix) -and ($ipfix.Value -eq $true)) {
                    Log-Message "$name`: Distributed portgroup '$pg' has NetFlow enabled" -Level "FAIL"
                } else {
                    Log-Message "$name`: Distributed portgroup '$pg' does not have NetFlow enabled" -Level "PASS"
                }

                # vcenter-7.network-vgt
                $vlan = $pg.ExtensionData.Config.DefaultPortConfig.Vlan
                $vlanType = if ($null -ne $vlan) { $vlan.GetType().Name } else { '' }
                if ($vlanType -match 'Trunk') {
                    Log-Message "$name`: Distributed portgroup '$pg' uses VLAN trunking (VGT) ($($pg.VlanConfiguration))" -Level "FAIL"
                } else {
                    Log-Message "$name`: Distributed portgroup '$pg' does not use VLAN trunking ($($pg.VlanConfiguration))" -Level "PASS"
                }
            }
        }
    }
}

#####################
# Controls without a public API or that depend on the site
Report-Manual "vcenter-7.administration-client-session-timeout" "Confirm that the vSphere Client session timeout is 15 minutes (Administration > Client Configuration)"
Report-Manual "vcenter-7.administration-login-message-*" "Confirm that the login message is enabled with the approved title and text (sso-config.sh -set_logon_banner)"
Report-Manual "vcenter-7.administration-sso-groups" "Confirm that no unnecessary SSO group memberships exist (Administration > Single Sign On > Users and Groups)"
Report-Manual "vcenter-7.events-database-retention" "Confirm that task and event retention is 30 days (Settings > Advanced Settings, config.vpxd.task.maxAge / event.maxAge)"
Report-Manual "vcenter-7.vami-administration-password-expiration" "Confirm that the appliance root password expiration is configured in the VAMI"
Report-Manual "vcenter-7.vami-backup" "Confirm that a file-based backup schedule is configured in the VAMI"

if ($connectedSso) { try { Disconnect-SsoAdminServer -Server $global:DefaultSsoAdminServers -ErrorAction SilentlyContinue } catch {} }
if ($connectedCis) { try { Disconnect-CisServer -Server * -Confirm:$false -ErrorAction SilentlyContinue } catch {} }

Log-Message "$name`: Summary: PASS=$($script:Summary.PASS) FAIL=$($script:Summary.FAIL) REVIEW=$($script:Summary.REVIEW) NA=$($script:Summary.NA) ERROR=$($script:Summary.ERROR)" -Level "INFO"
Log-Message "$name`: Audit of $name completed at $(Get-Date -Format "yyyy-MM-dd HH:mm:ss")" -Level "INFO"
