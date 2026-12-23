<#
    Script Name: VMware vSphere 7.0 Virtual Machine Security Settings Remediation Utility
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
    # Virtual machine name
    [Parameter(Mandatory=$true)]
    [ValidateNotNullOrEmpty()]
    [string]$Name,
    # Virtual machine Id (avoids ambiguity when several VMs share a name)
    [Parameter(Mandatory=$false)]
    [string]$Id,
    # Output File Name
    [Parameter(Mandatory=$false)]
    [ValidateNotNullOrEmpty()]
    [string]$OutputFileName,
    # Accept-EULA
    [Parameter(Mandatory=$false)]
    [switch]$AcceptEULA,
    # Skip safety checks (vCenter version)
    [Parameter(Mandatory=$false)]
    [switch]$NoSafetyChecks,
    # Also change VMware virtual appliances and vCLS VMs (not supported by Broadcom, not recommended)
    [Parameter(Mandatory=$false)]
    [switch]$IncludeAppliances,
    # Take a snapshot before proceeding
    [Parameter(Mandatory=$false)]
    [switch]$TakeSnapshot,

    # ---- Opt-in changes (the VM must be powered off for most of them) ----
    # Remove unnecessary virtual devices: CD-ROM, USB, floppy, serial, parallel, audio, AHCI (vm-7.remove-unnecessary-devices)
    [Parameter(Mandatory=$false)]
    [switch]$RemoveExtraDevices,
    # Remove PCI passthrough devices (vm-7.pci-passthrough)
    [Parameter(Mandatory=$false)]
    [switch]$RemovePassthroughDevices,
    # Enable UEFI Secure Boot (guest-7.secure-boot). The guest OS must support it.
    [Parameter(Mandatory=$false)]
    [switch]$EnableSecureBoot,
    # Upgrade virtual hardware older than vmx-13 (guest-7.virtual-hardware)
    [Parameter(Mandatory=$false)]
    [switch]$UpdateHardwareVersion,
    # Virtual hardware version used by -UpdateHardwareVersion (the guide's command uses vmx-19)
    [Parameter(Mandatory=$false)]
    [ValidatePattern('^vmx-\d+$')]
    [string]$HardwareVersion = 'vmx-19'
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

$currentDateTime = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
Log-Message "VMware vSphere 7.0 Virtual Machine Security Remediation v1.0 (vm-7 and guest-7 controls, SCG 703-20250422-01)" -Level "INFO"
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
# Read the VM once
try {
    if ($Id) { $vms = @(Get-VM -Id $Id -ErrorAction Stop) } else { $vms = @(Get-VM -Name $Name -ErrorAction Stop) }
} catch {
    Log-Message "$name`: VM could not be read: $($_.Exception.Message)" -Level "ERROR"
    Exit
}
if ($vms.Count -ne 1) {
    Log-Message "$name`: $($vms.Count) VMs match this name. Use -Id to select one." -Level "ERROR"
    Exit
}
$vm = $vms[0]
$view = $vm.ExtensionData

# Broadcom/VMware support policy does not permit changes to VMware virtual appliances or vCLS VMs.
# This check always runs (it is not skipped by -NoSafetyChecks); only -IncludeAppliances skips it.
if (-not $IncludeAppliances) {
    $isAppliance = $false
    if ("$($vm.Notes)" -match 'VMware|vSphere Cluster Service') { $isAppliance = $true }
    if ("$($vm.Name)" -match '^vCLS') { $isAppliance = $true }
    if ($isAppliance) {
        Log-Message "$name`: The specified object may be a VMware virtual appliance or vCLS VM, so it is skipped." -Level "WARNING"
        Log-Message "$name`: Altering these types of objects is not supported and may result in operational issues. Use -IncludeAppliances to override." -Level "WARNING"
        Exit
    }
}

#####################
# Take a snapshot before proceeding
if ($TakeSnapshot) {
    try {
        New-Snapshot -VM $vm -Name "Security Configuration Guide Remediation" -Description "Snapshot taken before security remediation" -Confirm:$false -ErrorAction Stop | Out-Null
        Log-Message "$name`: Snapshot taken, as requested. Do not forget to remove it after verifying the remediation." -Level "UPDATE"
    } catch {
        Log-Message "$name`: Failed to take a snapshot before remediation: $($_.Exception.Message). Stopping." -Level "ERROR"
        Exit
    }
}

$extra = @{}
try {
    foreach ($s in (Get-AdvancedSetting -Entity $vm -ErrorAction Stop)) { $extra[$s.Name] = "$($s.Value)" }
} catch {
    Log-Message "$name`: Advanced settings could not be read: $($_.Exception.Message). Stopping." -Level "ERROR"
    Exit
}

#####################
# vm-7: settings that must be set to a value (same values as audit-vm-7.ps1)
$vm_fixed = [ordered]@{
    'mks.enable3d'                 = 'FALSE'   # vm-7.deactivate-non-essential-3d-features
    'RemoteDisplay.maxConnections' = '1'       # vm-7.limit-console-connections
}
foreach ($key in $vm_fixed.Keys) {
    Invoke-Check $key {
        if (-not $extra.ContainsKey($key)) {
            Invoke-Change $key '(undefined)' $vm_fixed[$key] {
                New-AdvancedSetting -Entity $vm -Name $key -Value $vm_fixed[$key] -Force -Confirm:$false -ErrorAction Stop | Out-Null
            }
        } elseif ($extra[$key] -eq $vm_fixed[$key]) {
            Log-Message "$name`: $key configured correctly ($($extra[$key]))" -Level "PASS"
        } else {
            Invoke-Change $key $extra[$key] $vm_fixed[$key] {
                Get-AdvancedSetting -Entity $vm -Name $key -ErrorAction Stop | Set-AdvancedSetting -Value $vm_fixed[$key] -Confirm:$false -ErrorAction Stop | Out-Null
            }
        }
    }
}

#####################
# vm-7: settings that may be undefined (the default matches the guide). They are removed when they differ.
$vm_default = [ordered]@{
    'isolation.tools.copy.disable'        = 'TRUE'      # vm-7.deactivate-console-copy
    'isolation.tools.paste.disable'       = 'TRUE'      # vm-7.deactivate-console-paste
    'isolation.tools.diskShrink.disable'  = 'TRUE'      # vm-7.deactivate-disk-shrinking-shrink
    'isolation.tools.diskWiper.disable'   = 'TRUE'      # vm-7.deactivate-disk-shrinking-wiper
    'isolation.device.connectable.disable' = 'TRUE'     # vm-7.isolation-device-connectable-deactivate
    'isolation.tools.dnd.disable'         = 'TRUE'      # vm-7.isolation-tools-dnd-deactivate
    'tools.setInfo.sizeLimit'             = '1048576'   # vm-7.limit-setinfo-size
    'log.keepOld'                         = '10'        # vm-7.log-retention
    'log.rotateSize'                      = '2048000'   # vm-7.log-rotation-size
    'tools.guestlib.enableHostInfo'       = 'FALSE'     # vm-7.restrict-host-info
    'tools.guest.desktop.autolock'        = 'TRUE'      # vm-7.vmrc-lock
}
foreach ($key in $vm_default.Keys) {
    Invoke-Check $key {
        if (-not $extra.ContainsKey($key)) {
            Log-Message "$name`: $key is undefined, the default ($($vm_default[$key])) applies" -Level "PASS"
        } elseif ($extra[$key] -eq $vm_default[$key]) {
            Log-Message "$name`: $key configured correctly ($($extra[$key]))" -Level "PASS"
        } else {
            Invoke-Change $key $extra[$key] '(removed, default applies)' {
                Get-AdvancedSetting -Entity $vm -Name $key -ErrorAction Stop | Remove-AdvancedSetting -Confirm:$false -ErrorAction Stop | Out-Null
            }
        }
    }
}

# vm-7.transparentpagesharing-inter-vm-enabled (must stay undefined)
Invoke-Check "sched.mem.pshare.salt" {
    if ($extra.ContainsKey('sched.mem.pshare.salt')) {
        Invoke-Change 'sched.mem.pshare.salt' $extra['sched.mem.pshare.salt'] '(removed)' {
            Get-AdvancedSetting -Entity $vm -Name 'sched.mem.pshare.salt' -ErrorAction Stop | Remove-AdvancedSetting -Confirm:$false -ErrorAction Stop | Out-Null
        }
    } else {
        Log-Message "$name`: sched.mem.pshare.salt is undefined" -Level "PASS"
    }
}

# vm-7.dvfilter
Invoke-Check "dvfilter" {
    $filters = @($extra.Keys | Where-Object { $_ -match '^ethernet\d+\.filter\d+\.name' })
    if ($filters.Count -eq 0) {
        Log-Message "$name`: No network filters (dvfilter) configured" -Level "PASS"
    }
    foreach ($key in $filters) {
        Log-Message "$name`: Network filter $key = $($extra[$key]). Make sure it is not a legitimate security product filter before applying" -Level "REVIEW"
        Invoke-Change $key $extra[$key] '(removed)' {
            Get-AdvancedSetting -Entity $vm -Name $key -ErrorAction Stop | Remove-AdvancedSetting -Confirm:$false -ErrorAction Stop | Out-Null
        }
    }
}

#####################
# vm-7.log-enable
Invoke-Check "VM logging" {
    $value = $view.Config.Flags.EnableLogging
    if ($value -eq $true) {
        Log-Message "$name`: Diagnostic logging configured correctly ($value)" -Level "PASS"
    } else {
        Invoke-Change 'Diagnostic logging' "$value" 'true' {
            $spec = New-Object VMware.Vim.VirtualMachineConfigSpec
            $spec.Flags = New-Object VMware.Vim.VirtualMachineFlagInfo
            $spec.Flags.EnableLogging = $true
            $view.ReconfigVM($spec)
        }
    }
}

# vm-7.vmotion-encrypted
Invoke-Check "vMotion encryption" {
    $value = "$($view.Config.MigrateEncryption)"
    if ($value -eq 'required') {
        Log-Message "$name`: Encrypted vMotion configured correctly ($value)" -Level "PASS"
    } else {
        Invoke-Change 'Encrypted vMotion' $value 'required' {
            $spec = New-Object VMware.Vim.VirtualMachineConfigSpec
            $spec.MigrateEncryption = 'required'
            $view.ReconfigVM($spec)
        }
    }
}

# vm-7.ft-encrypted (only relevant when Fault Tolerance is in use)
Invoke-Check "FT encryption" {
    $ftState = "$($view.Runtime.FaultToleranceState)"
    $mode = "$($view.Config.FtEncryptionMode)"
    if ($ftState -eq 'notConfigured' -or $ftState -eq '') {
        Log-Message "$name`: Fault Tolerance is not in use (FtEncryptionMode=$mode), nothing to change" -Level "INFO"
    } elseif ($mode -eq 'ftEncryptionRequired') {
        Log-Message "$name`: Encrypted Fault Tolerance configured correctly ($mode)" -Level "PASS"
    } else {
        Invoke-Change 'Encrypted Fault Tolerance' $mode 'ftEncryptionRequired' {
            $spec = New-Object VMware.Vim.VirtualMachineConfigSpec
            $spec.FtEncryptionMode = 'ftEncryptionRequired'
            $view.ReconfigVM($spec)
        }
    }
}

#####################
# vm-7.pci-passthrough (opt-in, the VM must be powered off)
Invoke-Check "PCI passthrough" {
    $devices = @(Get-PassthroughDevice -VM $vm -ErrorAction Stop)
    if ($devices.Count -eq 0) {
        Log-Message "$name`: No PCI passthrough devices" -Level "PASS"
    } else {
        $list = ($devices | ForEach-Object { $_.Name }) -join ', '
        Invoke-OptInChange 'PCI passthrough devices' $list '(removed)' ([bool]$RemovePassthroughDevices) 'RemovePassthroughDevices' {
            Get-PassthroughDevice -VM $vm | Remove-PassthroughDevice -Confirm:$false -ErrorAction Stop | Out-Null
        }
    }
}

# vm-7.remove-unnecessary-devices (the guide has no remediation command, this is opt-in)
Invoke-Check "Unnecessary devices" {
    $found = $false
    foreach ($pass in 1, 2) {
        # The AHCI controller can only be removed after its CD-ROM, so it is handled in a second pass with a fresh view
        $vmNow = Get-VM -Id $vm.Id -ErrorAction Stop
        if ($pass -eq 1) {
            $pattern = "VirtualUSBController|VirtualUSBXHCIController|VirtualParallelPort|VirtualFloppy|VirtualSerialPort|VirtualHdAudioCard|VirtualEnsoniq1371|VirtualCdrom"
        } else {
            $pattern = "VirtualAHCIController"
        }
        $devs = @($vmNow.ExtensionData.Config.Hardware.Device | Where-Object { $_.GetType().Name -match $pattern })
        foreach ($d in $devs) {
            $found = $true
            $devname = $d.GetType().Name
            Invoke-OptInChange "Device $devname ($($d.DeviceInfo.Label))" 'present' '(removed)' ([bool]$RemoveExtraDevices) 'RemoveExtraDevices' {
                $spec = New-Object VMware.Vim.VirtualMachineConfigSpec
                $deviceChange = New-Object VMware.Vim.VirtualDeviceConfigSpec
                $deviceChange.Operation = 'remove'
                $deviceChange.Device = $d
                $spec.DeviceChange = @($deviceChange)
                $vmNow.ExtensionData.ReconfigVM($spec)
            }
        }
    }
    if (-not $found) {
        Log-Message "$name`: No unnecessary virtual hardware" -Level "PASS"
    }
}

#####################
# guest-7.secure-boot (opt-in, the VM must be powered off)
Invoke-Check "Secure Boot" {
    if ("$($view.Config.Firmware)" -ne 'efi') {
        Report-Manual "guest-7.secure-boot" "The VM uses BIOS firmware, Secure Boot needs UEFI. Change the firmware manually (the guest OS must support it)"
    } else {
        $value = $view.Config.BootOptions.EfiSecureBootEnabled
        if ($value -eq $true) {
            Log-Message "$name`: Secure Boot configured correctly ($value)" -Level "PASS"
        } else {
            Invoke-OptInChange 'Secure Boot' "$value" 'true' ([bool]$EnableSecureBoot) 'EnableSecureBoot' {
                $spec = New-Object VMware.Vim.VirtualMachineConfigSpec
                $bootOptions = New-Object VMware.Vim.VirtualMachineBootOptions
                $bootOptions.EfiSecureBootEnabled = $true
                $spec.BootOptions = $bootOptions
                $view.ReconfigVM($spec)
            }
        }
    }
}

# guest-7.virtual-hardware (opt-in, the VM must be powered off)
Invoke-Check "Virtual hardware version" {
    $value = "$($view.Config.Version)"
    $n = 0
    if (-not [int]::TryParse(($value -replace 'vmx-', ''), [ref]$n)) {
        Log-Message "$name`: Virtual hardware version is not available ($value)" -Level "NA"
    } elseif ($n -ge 13) {
        Log-Message "$name`: Virtual hardware version configured correctly ($value)" -Level "PASS"
    } elseif ("$($vm.PowerState)" -ne 'PoweredOff') {
        Log-Message "$name`: Virtual hardware $value is older than vmx-13, but the VM must be powered off to upgrade it ($($vm.PowerState))" -Level "REVIEW"
    } else {
        Invoke-OptInChange 'Virtual hardware version' $value $HardwareVersion ([bool]$UpdateHardwareVersion) 'UpdateHardwareVersion' {
            Set-VM -VM $vm -HardwareVersion $HardwareVersion -Confirm:$false -ErrorAction Stop | Out-Null
        }
    }
}

Report-Manual "guest-7.tools-*" "The VMwareToolboxCmd settings must be configured inside the guest operating system"

Log-Message "$name`: Summary: UPDATE=$($script:Summary.UPDATE) PASS=$($script:Summary.PASS) REVIEW=$($script:Summary.REVIEW) NA=$($script:Summary.NA) ERROR=$($script:Summary.ERROR)" -Level "INFO"
Log-Message "Remediation of $name completed at $(Get-Date -Format "yyyy-MM-dd HH:mm:ss")" -Level "INFO"
Log-Message "Re-run audit-vm-7.ps1 to verify the remediation. Advanced settings only take effect after the VM is powered off and on again." -Level "INFO"
Log-Message "Remember to address security controls that are not covered by this utility." -Level "INFO"
