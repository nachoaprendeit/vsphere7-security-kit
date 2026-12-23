<#
    Script Name: VMware vSphere 7.0 Virtual Machine Security Settings Audit Utility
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
    # Virtual machine name
    [Parameter(Mandatory=$true)]
    [ValidateNotNullOrEmpty()]
    [string]$Name,
    # Virtual machine Id (used by audit-all-7.ps1 to avoid ambiguity with duplicate names)
    [Parameter(Mandatory=$false)]
    [string]$Id,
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

#######################################################################################################

$script:Summary = @{ PASS = 0; FAIL = 0; REVIEW = 0; NA = 0; ERROR = 0 }

$currentDateTime = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
Log-Message "VMware vSphere 7.0 Virtual Machine Security Audit v1.0 (vm-7 and guest-7 controls, SCG 703-20250422-01)" -Level "INFO"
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

$extra = @{}
try {
    foreach ($s in (Get-AdvancedSetting -Entity $vm -ErrorAction Stop)) { $extra[$s.Name] = "$($s.Value)" }
} catch {
    Log-Message "$name`: Advanced settings could not be read: $($_.Exception.Message)" -Level "ERROR"
}

#####################
# vm-7: settings that must be set to a value (action "Modify" in the guide)
$vm_fixed = [ordered]@{
    'mks.enable3d'                 = 'FALSE'   # vm-7.deactivate-non-essential-3d-features
    'RemoteDisplay.maxConnections' = '1'       # vm-7.limit-console-connections
}
foreach ($key in $vm_fixed.Keys) {
    Invoke-Check $key {
        if (-not $extra.ContainsKey($key)) {
            Log-Message "$name`: $key is not set (guide suggests $($vm_fixed[$key]))" -Level "FAIL"
        } else {
            Report-Result $key $extra[$key] ($extra[$key] -eq $vm_fixed[$key])
        }
    }
}

#####################
# vm-7: settings that may be undefined, in which case the default already matches the guide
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
        } else {
            Report-Result $key $extra[$key] ($extra[$key] -eq $vm_default[$key])
        }
    }
}

# vm-7.transparentpagesharing-inter-vm-enabled (must stay undefined)
Invoke-Check "sched.mem.pshare.salt" {
    if ($extra.ContainsKey('sched.mem.pshare.salt')) {
        Log-Message "$name`: sched.mem.pshare.salt is defined ($($extra['sched.mem.pshare.salt'])), the guide suggests leaving it undefined" -Level "FAIL"
    } else {
        Log-Message "$name`: sched.mem.pshare.salt is undefined" -Level "PASS"
    }
}

# vm-7.dvfilter
Invoke-Check "dvfilter" {
    $filters = @($extra.Keys | Where-Object { $_ -match '^ethernet\d+\.filter\d+\.name' })
    if ($filters.Count -eq 0) {
        Log-Message "$name`: No network filters (dvfilter) configured" -Level "PASS"
    } else {
        Log-Message "$name`: Network filters configured ($($filters -join ', '))" -Level "FAIL"
    }
}

#####################
# vm-7.log-enable
Invoke-Check "VM logging" {
    $value = $view.Config.Flags.EnableLogging
    Report-Result "VM logging enabled" $value ($value -eq $true)
}

# vm-7.pci-passthrough
Invoke-Check "PCI passthrough" {
    $devices = @(Get-PassthroughDevice -VM $vm -ErrorAction Stop)
    if ($devices.Count -eq 0) {
        Log-Message "$name`: No PCI passthrough devices" -Level "PASS"
    } else {
        Log-Message "$name`: PCI passthrough devices present ($(($devices | ForEach-Object { $_.Name }) -join ', '))" -Level "FAIL"
    }
}

# vm-7.remove-unnecessary-devices
Invoke-Check "Unnecessary devices" {
    $unnecessary = "VirtualUSBController|VirtualUSBXHCIController|VirtualParallelPort|VirtualFloppy|VirtualSerialPort|VirtualHdAudioCard|VirtualAHCIController|VirtualEnsoniq1371|VirtualCdrom"
    $devs = @($view.Config.Hardware.Device | Where-Object { $_.GetType().Name -match $unnecessary })
    if ($devs.Count -eq 0) {
        Log-Message "$name`: No unnecessary virtual hardware" -Level "PASS"
    }
    foreach ($d in $devs) {
        Log-Message "$name`: VM has a $($d.GetType().Name) device ($($d.DeviceInfo.Label)). Evaluate and consider removing it" -Level "REVIEW"
    }
}

# vm-7.ft-encrypted (only relevant when Fault Tolerance is in use)
Invoke-Check "FT encryption" {
    $ftState = "$($view.Runtime.FaultToleranceState)"
    $mode = "$($view.Config.FtEncryptionMode)"
    if ($ftState -eq 'notConfigured' -or $ftState -eq '') {
        Log-Message "$name`: Fault Tolerance is not in use (FtEncryptionMode=$mode)" -Level "INFO"
    } else {
        Report-Result "FT encryption mode" $mode ($mode -eq 'ftEncryptionRequired')
    }
}

# vm-7.vmotion-encrypted
Invoke-Check "vMotion encryption" {
    $value = $view.Config.MigrateEncryption
    Report-Result "vMotion encryption" $value ("$value" -eq 'required')
}

#####################
# guest-7 controls that can be audited from vCenter
# guest-7.secure-boot
Invoke-Check "Secure Boot" {
    if ("$($view.Config.Firmware)" -ne 'efi') {
        Log-Message "$name`: Secure Boot is not available, the VM uses BIOS firmware" -Level "FAIL"
    } else {
        $value = $view.Config.BootOptions.EfiSecureBootEnabled
        Report-Result "Secure Boot" $value ($value -eq $true)
    }
}

# guest-7.virtual-hardware
Invoke-Check "Virtual hardware version" {
    $value = "$($view.Config.Version)"
    $n = 0
    if ([int]::TryParse(($value -replace 'vmx-', ''), [ref]$n)) {
        Report-Result "Virtual hardware version" $value ($n -ge 13)
    } else {
        Report-Result "Virtual hardware version" $null $false
    }
}

# guest-7.tools-updates
Invoke-Check "VMware Tools version" {
    Log-Message "$name`: VMware Tools version $($vm.Guest.ToolsVersion), status $($view.Guest.ToolsVersionStatus2)" -Level "INFO"
}

# guest-7.tools-* (13 controls) are VMwareToolboxCmd settings inside the guest OS
Log-Message "$name`: The guest-7.tools-* controls (VMwareToolboxCmd) must be checked inside the guest operating system" -Level "INFO"

Log-Message "$name`: Summary: PASS=$($script:Summary.PASS) FAIL=$($script:Summary.FAIL) REVIEW=$($script:Summary.REVIEW) NA=$($script:Summary.NA) ERROR=$($script:Summary.ERROR)" -Level "INFO"
Log-Message "$name`: Audit of $name completed at $(Get-Date -Format "yyyy-MM-dd HH:mm:ss")" -Level "INFO"
