<#
    Script Name: VMware vSphere 7.0 Security Settings Audit Utility (all)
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
    # Output directory (one text file per VM, host and vCenter, plus a summary CSV)
    [Parameter(Mandatory=$true)]
    [ValidateNotNullOrEmpty()]
    [string]$OutputDirName,
    # Optional credential for the vCenter SSO and appliance checks
    [Parameter(Mandatory=$false)]
    [System.Management.Automation.PSCredential]$Credential,
    # Skip the virtual machine audits (useful in very large environments)
    [Parameter(Mandatory=$false)]
    [switch]$SkipVMs,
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

# Replace characters that are not valid in file names
Function Get-SafeName([string]$Text) {
    return ($Text -replace '[\\/:*?"<>|]', '_')
}

#######################################################################################################

$script:Summary = @{ PASS = 0; FAIL = 0; REVIEW = 0; NA = 0; ERROR = 0 }

$here = $PSScriptRoot
if ([string]::IsNullOrEmpty($here)) { $here = Split-Path -Parent $MyInvocation.MyCommand.Path }

$currentDateTime = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
Log-Message "VMware vSphere 7.0 Security Settings Audit Utility v1.0 (SCG 703-20250422-01)" -Level "INFO"
Log-Message "Audit started at $currentDateTime from $env:COMPUTERNAME by $env:USERNAME" -Level "INFO"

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
# The audit scripts must be next to this one
$vmScript = Join-Path $here 'audit-vm-7.ps1'
$esxiScript = Join-Path $here 'audit-esxi-7.ps1'
$vcScript = Join-Path $here 'audit-vcenter-7.ps1'
foreach ($f in $vmScript, $esxiScript, $vcScript) {
    if (!(Test-Path -Path $f -PathType Leaf)) {
        Log-Message "Required script not found: $f" -Level "ERROR"
        Exit 1
    }
}

#####################
# Output directory: created if missing, must be empty
if (!(Test-Path -Path $OutputDirName -PathType Container)) {
    New-Item -Path $OutputDirName -ItemType Directory -ErrorAction Stop | Out-Null
}
if ((Get-ChildItem -Path $OutputDirName -Force | Measure-Object).Count -ne 0) {
    Log-Message "The directory '$OutputDirName' is not empty. Please empty it and try again." -Level "ERROR"
    Exit 1
}

#####################
# Read the inventory once
$vms = @(Get-VM | Sort-Object -Property Name)
$allHosts = @(Get-VMHost | Sort-Object -Property Name)
$hosts = @($allHosts | Where-Object { ([version]$_.Version).Major -eq 7 })
foreach ($h in ($allHosts | Where-Object { ([version]$_.Version).Major -ne 7 })) {
    Log-Message "Host $($h.Name) runs ESXi $($h.Version) and is skipped (this utility is for ESXi 7.0)" -Level "WARNING"
}
foreach ($h in ($hosts | Where-Object { [version]$_.Version -lt [version]'7.0.3' })) {
    Log-Message "Host $($h.Name) runs ESXi $($h.Version), older than 7.0.3. Some checks may be reported as NA" -Level "WARNING"
}
Log-Message "Inventory: $($vms.Count) VMs, $($hosts.Count) ESXi 7 hosts" -Level "INFO"

#####################
# Run the audits
$results = @()

if ($SkipVMs) {
    Log-Message "VM audits skipped (-SkipVMs)." -Level "INFO"
} else {
    $i = 0
    foreach ($vm in $vms) {
        $i++
        Write-Progress -Activity "Auditing virtual machines" -Status "$i of $($vms.Count): $($vm.Name)" -PercentComplete (100 * $i / $vms.Count)
        $file = Join-Path $OutputDirName "vm-$(Get-SafeName $vm.Name).txt"
        try {
            & $vmScript -Name $vm.Name -Id $vm.Id -AcceptEULA -NoSafetyChecks -OutputFileName $file
        } catch {
            Log-Message "VM $($vm.Name) could not be audited: $($_.Exception.Message)" -Level "ERROR"
        }
        $results += [pscustomobject]@{ Type = 'VM'; Name = $vm.Name; File = $file }
    }
    Write-Progress -Activity "Auditing virtual machines" -Completed
}

foreach ($esxi in $hosts) {
    $file = Join-Path $OutputDirName "esxi-$(Get-SafeName $esxi.Name).txt"
    try {
        & $esxiScript -Name $esxi.Name -AcceptEULA -NoSafetyChecks -OutputFileName $file
    } catch {
        Log-Message "Host $($esxi.Name) could not be audited: $($_.Exception.Message)" -Level "ERROR"
    }
    $results += [pscustomobject]@{ Type = 'ESXi'; Name = $esxi.Name; File = $file }
}

$vcName = $global:DefaultVIServers[0].Name
$file = Join-Path $OutputDirName "vcenter-$(Get-SafeName $vcName).txt"
try {
    if ($Credential) {
        & $vcScript -Name $vcName -Credential $Credential -AcceptEULA -NoSafetyChecks -OutputFileName $file
    } else {
        & $vcScript -Name $vcName -AcceptEULA -NoSafetyChecks -OutputFileName $file
    }
} catch {
    Log-Message "vCenter $vcName could not be audited: $($_.Exception.Message)" -Level "ERROR"
}
$results += [pscustomobject]@{ Type = 'vCenter'; Name = $vcName; File = $file }

#####################
# Summary of every audited object
$summary = foreach ($r in $results) {
    $count = { param($tag) if (Test-Path $r.File) { @(Select-String -Path $r.File -SimpleMatch "[$tag]").Count } else { 0 } }
    [pscustomobject]@{
        Type   = $r.Type
        Name   = $r.Name
        FAIL   = & $count 'FAIL'
        REVIEW = & $count 'REVIEW'
        NA     = & $count 'NA'
        ERROR  = & $count 'ERROR'
        PASS   = & $count 'PASS'
    }
}
$summaryFile = Join-Path $OutputDirName '00-summary.csv'
$summary | Export-Csv -Path $summaryFile -NoTypeInformation -Encoding UTF8
Log-Message "Summary written to $summaryFile" -Level "INFO"
$summary | Format-Table -AutoSize | Out-String | Write-Host

Log-Message "Audit completed at $(Get-Date -Format "yyyy-MM-dd HH:mm:ss"). Output in $OutputDirName" -Level "INFO"
