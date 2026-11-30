<#
.SYNOPSIS
    INTERNAL TEST: compares EntraCloudAcl (over SMB) with Microsoft's RestSetAcls module
    (over the Azure Files REST API) on an Azure Files share, and reports whether the
    resulting DACLs are the same.

.DESCRIPTION
    Internal validation script. Not customer documentation.

    Run it on an Entra-joined Windows client that can reach the share at
    \\<storage-account>.file.core.windows.net\<share> with Microsoft Entra Kerberos.

    What it does:
      1. Checks prerequisites: Az.Storage, RestSetAcls, EntraCloudAcl, an Az sign-in, the SMB
         path, and a Kerberos ticket for the share.
      2. Creates two empty test folders over SMB: <prefix>-A and <prefix>-B.
      3. Captures folder A's DACL before any change (baseline, over REST).
      4. Folder A: Add-EntraCloudAce  -Sid <GroupSid> -AccessRights Modify  (ContainerInherit, ObjectInherit)  over SMB.
         Folder B: Add-AzFileAce -Principal <GroupSid> -AccessRights Modify (ContainerInherit, ObjectInherit) over REST.
      5. Reads both folders both ways: Get-EntraCloudAcl (SMB) and Get-AzFileAcl (REST).
      6. Normalizes each DACL to (Kind, Type, Flags, Mask, SID) and compares:
           A SMB vs A REST, B SMB vs B REST, A vs B (REST), A vs B (SMB), plus the
           target entry on A and on B.
      7. Remove-EntraCloudAce on A (SMB), then reads A over REST and confirms the group's explicit
         entry is gone and A matches its baseline.
      8. Prints a PASS / DIFF table, the details of any difference, and the test-user steps.
      9. With -Cleanup, deletes both test folders.

    Every change goes through ShouldProcess. With -WhatIf, the script checks prerequisites,
    prints the plan and changes nothing.

    RestSetAcls parameters used (checked against RestSetAcls 0.2.14 from the PowerShell Gallery):
      Add-AzFileAce -Context -FileShareName -FilePath -Type -Principal -AccessRights -InheritanceFlags -PropagationFlags
      Get-AzFileAcl -Context -FileShareName -FilePath [-OutputFormat Sddl]
    A SID passed as -Principal is used as is, without a Microsoft Graph lookup.
    Importing RestSetAcls requires its declared dependencies: Az.Storage 8.1.0+, plus
    Microsoft.Graph.Authentication, .Users and .Groups 2.27.0+.

.PARAMETER StorageAccountName
    Storage account name (without the domain).
.PARAMETER ShareName
    Azure Files share name.
.PARAMETER ResourceGroupName
    Resource group of the storage account. The script reads an account key from it to build
    the REST storage context.
.PARAMETER GroupSid
    SID of the Entra cloud-only group (S-1-12-1-...).
.PARAMETER TestUserUpn
    Optional. UPN of a cloud-only test user in the group. The script prints access-validation
    steps for this user.
.PARAMETER ParentPath
    Optional folder inside the share, using / separators, where the test folders are created.
    Default: the share root.
.PARAMETER EntraCloudAclPath
    Optional path to EntraCloudAcl.psd1. Defaults to ..\EntraCloudAcl\EntraCloudAcl.psd1
    relative to this script, or an installed copy.
.PARAMETER EndpointSuffix
    Azure Files DNS suffix. Default: file.core.windows.net.
.PARAMETER LogPath
    Transcript file. Default: .\Compare-AzureFiles-<timestamp>.log
.PARAMETER Cleanup
    Delete the two test folders at the end.

.EXAMPLE
    .\Compare-AzureFiles.ps1 -StorageAccountName <storage-account> -ShareName <share> -ResourceGroupName <resource-group> -GroupSid '<group-SID>' -WhatIf

.EXAMPLE
    .\Compare-AzureFiles.ps1 -StorageAccountName <storage-account> -ShareName <share> -ResourceGroupName <resource-group> -GroupSid '<group-SID>' -TestUserUpn '<test-user-UPN>' -Cleanup -Confirm:$false
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Interactive test report; output is captured by the transcript.')]
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory)][ValidatePattern('^[a-z0-9]{3,24}$')][string]$StorageAccountName,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$ShareName,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$ResourceGroupName,
    [Parameter(Mandatory)][ValidatePattern('^S-1-\d+(-\d+)+$')][string]$GroupSid,
    [string]$TestUserUpn,
    [string]$ParentPath = '',
    [string]$EntraCloudAclPath,
    [string]$EndpointSuffix = 'file.core.windows.net',
    [string]$LogPath = (Join-Path (Get-Location) ("Compare-AzureFiles-{0:yyyyMMdd-HHmmss}.log" -f (Get-Date))),
    [switch]$Cleanup
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

#region Helpers ---------------------------------------------------------------------

function Write-Step([string]$Text) { Write-Host ''; Write-Host "==> $Text" -ForegroundColor Cyan }

function ConvertTo-NormalizedDacl {
    <# Parses any SDDL (with or without O:/G:/S: parts, with SID aliases) into comparable objects. #>
    param([Parameter(Mandatory)][string]$Sddl)
    $sd = [System.Security.AccessControl.RawSecurityDescriptor]::new($Sddl)
    $ctl = $sd.ControlFlags
    $result = [ordered]@{
        Protected     = [bool]($ctl -band [System.Security.AccessControl.ControlFlags]::DiscretionaryAclProtected)
        AutoInherited = [bool]($ctl -band [System.Security.AccessControl.ControlFlags]::DiscretionaryAclAutoInherited)
        Aces          = @()
    }
    if ($null -eq $sd.DiscretionaryAcl) { $result.Aces = $null; return [pscustomobject]$result }
    $i = 0
    $result.Aces = @(foreach ($ace in $sd.DiscretionaryAcl) {
        # AceFlags is a byte enum; compare as ints for Windows PowerShell 5.1.
        $f = [int]$ace.AceFlags
        $flags = @()
        if ($f -band [int][System.Security.AccessControl.AceFlags]::ObjectInherit)      { $flags += 'OI' }
        if ($f -band [int][System.Security.AccessControl.AceFlags]::ContainerInherit)   { $flags += 'CI' }
        if ($f -band [int][System.Security.AccessControl.AceFlags]::InheritOnly)        { $flags += 'IO' }
        if ($f -band [int][System.Security.AccessControl.AceFlags]::NoPropagateInherit) { $flags += 'NP' }
        $sid = $null; $mask = 0
        if ($ace -is [System.Security.AccessControl.KnownAce]) { $sid = $ace.SecurityIdentifier.Value; $mask = $ace.AccessMask }
        $type = switch ($ace.AceType) { 'AccessAllowed' { 'Allow' } 'AccessDenied' { 'Deny' } default { [string]$ace.AceType } }
        $kind = if ($f -band [int][System.Security.AccessControl.AceFlags]::Inherited) { 'Inherited' } else { 'Explicit' }
        $flagText = if ($flags) { $flags -join '' } else { '-' }
        [pscustomobject]@{
            Index = $i++; Kind = $kind; Type = $type; Flags = $flagText
            Mask  = ('0x{0:X8}' -f $mask); Sid = $sid
            Key   = "$kind|$type|$flagText|$('0x{0:X8}' -f $mask)|$sid"
        }
    })
    [pscustomobject]$result
}

function Compare-NormalizedDacl {
    <# Returns @{ Status; Detail; Diff } comparing two normalized DACLs. #>
    param($Left, $Right, [string]$LeftName, [string]$RightName)
    $diff = @()
    $lk = @($Left.Aces  | ForEach-Object Key)
    $rk = @($Right.Aces | ForEach-Object Key)
    $cmp = Compare-Object -ReferenceObject $lk -DifferenceObject $rk
    foreach ($c in $cmp) {
        $side = if ($c.SideIndicator -eq '<=') { "only in $LeftName" } else { "only in $RightName" }
        $diff += [pscustomobject]@{ Where = $side; Entry = $c.InputObject }
    }
    $notes = @()
    if ($Left.Protected -ne $Right.Protected) { $notes += "Protected flag: $LeftName=$($Left.Protected), $RightName=$($Right.Protected)" }
    if ($Left.AutoInherited -ne $Right.AutoInherited) { $notes += "AutoInherited flag: $LeftName=$($Left.AutoInherited), $RightName=$($Right.AutoInherited)" }
    if ($diff.Count) {
        return @{ Status = 'DIFF'; Detail = "$($diff.Count) entr$(if ($diff.Count -eq 1) {'y'} else {'ies'}) differ"; Diff = $diff; Notes = $notes }
    }
    if (($lk -join "`n") -ne ($rk -join "`n")) {
        return @{ Status = 'DIFF'; Detail = 'Same entries, different order'; Diff = @(); Notes = $notes }
    }
    if ($notes) { return @{ Status = 'PASS*'; Detail = 'Same entries and order; control flags differ (see notes)'; Diff = @(); Notes = $notes } }
    return @{ Status = 'PASS'; Detail = 'Identical entries, order and control flags'; Diff = @(); Notes = @() }
}

function Test-TargetAce {
    <# Checks that exactly one explicit Allow, OICI, Modify entry for the SID exists. #>
    param($Dacl, [string]$Sid)
    $expectedMask = '0x001301BF'
    $hits = @($Dacl.Aces | Where-Object { $_.Sid -eq $Sid -and $_.Kind -eq 'Explicit' })
    if ($hits.Count -eq 0) { return @{ Status = 'DIFF'; Detail = 'No explicit entry for the group SID' } }
    if ($hits.Count -gt 1) { return @{ Status = 'DIFF'; Detail = "$($hits.Count) explicit entries for the group SID: $(($hits | ForEach-Object Key) -join '; ')" } }
    $h = $hits[0]
    if ($h.Type -eq 'Allow' -and $h.Flags -eq 'OICI' -and $h.Mask -eq $expectedMask) {
        return @{ Status = 'PASS'; Detail = "Allow OICI $expectedMask (Modify)" }
    }
    return @{ Status = 'DIFF'; Detail = "Found $($h.Type) $($h.Flags) $($h.Mask); expected Allow OICI $expectedMask" }
}

#endregion

$results = New-Object System.Collections.Generic.List[object]
function Add-Result([string]$Check, [hashtable]$R) {
    $results.Add([pscustomobject]@{ Check = $Check; Result = $R.Status; Detail = $R.Detail })
    if ($R.ContainsKey('Diff') -and $R.Diff) {
        Write-Host "  Differences for '$Check':" -ForegroundColor Yellow
        $R.Diff | Format-Table -AutoSize | Out-String | Write-Host
    }
    if ($R.ContainsKey('Notes') -and $R.Notes) { $R.Notes | ForEach-Object { Write-Host "  Note: $_" -ForegroundColor Yellow } }
}

$transcribing = $false
try {
    Start-Transcript -Path $LogPath -IncludeInvocationHeader | Out-Null
    $transcribing = $true
} catch { Write-Warning "Could not start transcript at '$LogPath': $($_.Exception.Message)" }

try {
    #region 1. Prerequisites ----------------------------------------------------------
    Write-Step 'Checking prerequisites'
    if ($PSVersionTable.PSEdition -eq 'Core' -and -not $IsWindows) { throw 'Run this script on Windows (Entra-joined client).' }

    foreach ($m in 'Az.Accounts', 'Az.Storage', 'RestSetAcls') {
        if (-not (Get-Module -ListAvailable -Name $m)) { throw "Module '$m' is not installed. Install-Module $m -Scope CurrentUser" }
        Import-Module $m -ErrorAction Stop
        Write-Host "  $m $((Get-Module $m).Version) imported"
    }
    if (-not $EntraCloudAclPath) {
        $candidate = Join-Path $PSScriptRoot '..\EntraCloudAcl\EntraCloudAcl.psd1'
        $EntraCloudAclPath = if (Test-Path $candidate) { $candidate } else { 'EntraCloudAcl' }
    }
    Import-Module $EntraCloudAclPath -Force -ErrorAction Stop
    Write-Host "  EntraCloudAcl $((Get-Module EntraCloudAcl).Version) imported from $((Get-Module EntraCloudAcl).ModuleBase)"
    foreach ($cmd in 'Add-AzFileAce', 'Get-AzFileAcl', 'Add-EntraCloudAce', 'Remove-EntraCloudAce', 'Get-EntraCloudAcl') {
        if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) { throw "Command '$cmd' not found after import." }
    }
    if ($GroupSid -notmatch '^S-1-12-1-') { Write-Warning "GroupSid '$GroupSid' is not an Entra cloud SID (S-1-12-1-...). Continuing anyway." }

    if (-not (Get-AzContext)) { throw 'Not signed in to Azure. Run Connect-AzAccount (and Set-AzContext -Subscription <subscription>) first.' }
    Write-Host "  Az context: $((Get-AzContext).Subscription.Name)"

    $keys = Get-AzStorageAccountKey -ResourceGroupName $ResourceGroupName -Name $StorageAccountName -ErrorAction Stop
    $ctx = New-AzStorageContext -StorageAccountName $StorageAccountName -StorageAccountKey $keys[0].Value -ErrorAction Stop
    $null = Get-AzStorageShare -Context $ctx -Name $ShareName -ErrorAction Stop
    Write-Host "  REST access to share '$ShareName' OK (storage account key context)"

    $smbHost = "$StorageAccountName.$EndpointSuffix"
    $smbRoot = "\\$smbHost\$ShareName"
    $parentRel = $ParentPath.Trim('/').Trim('\') -replace '\\', '/'
    $smbParent = if ($parentRel) { Join-Path $smbRoot ($parentRel -replace '/', '\') } else { $smbRoot }
    if (-not (Test-Path -LiteralPath $smbParent)) {
        throw "Cannot reach '$smbParent' over SMB. Check the Entra Kerberos setup for the storage account and that this client can open the share."
    }
    Write-Host "  SMB path reachable: $smbParent"
    $klist = (& klist 2>$null) -join "`n"
    if ($klist -match [regex]::Escape("cifs/$smbHost")) { Write-Host "  Kerberos ticket for cifs/$smbHost found" }
    else { Write-Warning "No Kerberos ticket for cifs/$smbHost in 'klist'. If SMB is using a storage key or NTLM instead of Entra Kerberos, the SMB results don't represent Entra Kerberos." }
    #endregion

    $prefix = 'EntraCloudAcl-Compare-{0:yyyyMMdd-HHmmss}' -f (Get-Date)
    $names = @{ A = "$prefix-A"; B = "$prefix-B" }
    $smb = @{ A = Join-Path $smbParent $names.A; B = Join-Path $smbParent $names.B }
    $rel = @{}
    foreach ($k in 'A', 'B') { $rel[$k] = if ($parentRel) { "$parentRel/$($names[$k])" } else { $names[$k] } }

    Write-Host ''
    Write-Host "  Folder A (EntraCloudAcl, SMB):  $($smb.A)"
    Write-Host "  Folder B (RestSetAcls, REST):   $($smb.B)"
    Write-Host "  Group SID:                      $GroupSid"
    Write-Host "  Entry under test:               Allow Modify (0x001301BF), ContainerInherit+ObjectInherit"

    #region 2. Create folders --------------------------------------------------------
    Write-Step 'Creating test folders over SMB'
    foreach ($k in 'A', 'B') {
        if ($PSCmdlet.ShouldProcess($smb[$k], 'Create test folder')) {
            New-Item -ItemType Directory -Path $smb[$k] -ErrorAction Stop | Out-Null
            Write-Host "  Created $($smb[$k])"
        }
    }
    if (-not ((Test-Path -LiteralPath $smb.A) -and (Test-Path -LiteralPath $smb.B))) {
        Write-Host ''
        Write-Host 'Test folders were not created (-WhatIf or declined). Prerequisites passed; nothing was changed.' -ForegroundColor Yellow
        return
    }
    #endregion

    #region 3. Baseline --------------------------------------------------------------
    Write-Step 'Capturing the baseline DACL of A (REST)'
    $baselineA = Get-AzFileAcl -Context $ctx -FileShareName $ShareName -FilePath $rel.A -OutputFormat Sddl
    Write-Host "  A baseline (REST): $baselineA"
    #endregion

    #region 4. Add the entry both ways ----------------------------------------------
    Write-Step 'Adding the group entry: A with Add-EntraCloudAce (SMB), B with Add-AzFileAce (REST)'
    $inh = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $prop = [System.Security.AccessControl.PropagationFlags]::None
    Add-EntraCloudAce -Path $smb.A -Sid $GroupSid -AccessRights Modify -InheritanceFlags $inh -PropagationFlags $prop -Confirm:$false -Verbose
    if ($PSCmdlet.ShouldProcess($rel.B, 'Add-AzFileAce Allow Modify (OICI) for the group SID over REST')) {
        $key = Add-AzFileAce -Context $ctx -FileShareName $ShareName -FilePath $rel.B -Type Allow -Principal $GroupSid `
            -AccessRights Modify -InheritanceFlags $inh -PropagationFlags $prop -Confirm:$false
        Write-Host "  RestSetAcls returned permission key: $key"
    }
    #endregion

    #region 5-6. Read back both ways and compare ------------------------------------
    Write-Step 'Reading both folders over SMB (Get-EntraCloudAcl) and REST (Get-AzFileAcl)'
    $sddl = @{
        ASmb  = (Get-EntraCloudAcl -Path $smb.A).Sddl
        BSmb  = (Get-EntraCloudAcl -Path $smb.B).Sddl
        ARest = Get-AzFileAcl -Context $ctx -FileShareName $ShareName -FilePath $rel.A -OutputFormat Sddl
        BRest = Get-AzFileAcl -Context $ctx -FileShareName $ShareName -FilePath $rel.B -OutputFormat Sddl
    }
    foreach ($k in 'ASmb', 'ARest', 'BSmb', 'BRest') { Write-Host ("  {0,-6} {1}" -f $k, $sddl[$k]) }
    $n = @{}
    foreach ($k in $sddl.Keys) { $n[$k] = ConvertTo-NormalizedDacl -Sddl $sddl[$k] }

    Write-Step 'Comparing'
    Add-Result 'A: SMB vs REST (EntraCloudAcl write)'   (Compare-NormalizedDacl -Left $n.ASmb -Right $n.ARest -LeftName 'A-SMB' -RightName 'A-REST')
    Add-Result 'B: SMB vs REST (RestSetAcls write)'     (Compare-NormalizedDacl -Left $n.BSmb -Right $n.BRest -LeftName 'B-SMB' -RightName 'B-REST')
    Add-Result 'A vs B, read over REST'                 (Compare-NormalizedDacl -Left $n.ARest -Right $n.BRest -LeftName 'A-REST' -RightName 'B-REST')
    Add-Result 'A vs B, read over SMB'                  (Compare-NormalizedDacl -Left $n.ASmb -Right $n.BSmb -LeftName 'A-SMB' -RightName 'B-SMB')
    Add-Result 'Target entry on A (REST)'               (Test-TargetAce $n.ARest $GroupSid)
    Add-Result 'Target entry on B (REST)'               (Test-TargetAce $n.BRest $GroupSid)
    #endregion

    #region 7. Remove on A and confirm over REST -------------------------------------
    Write-Step 'Removing the group entry from A with Remove-EntraCloudAce (SMB), then reading A over REST'
    Remove-EntraCloudAce -Path $smb.A -Sid $GroupSid -Confirm:$false -Verbose
    $afterRemove = Get-AzFileAcl -Context $ctx -FileShareName $ShareName -FilePath $rel.A -OutputFormat Sddl
    Write-Host "  A after remove (REST): $afterRemove"
    $nAfter = ConvertTo-NormalizedDacl -Sddl $afterRemove
    $left = @($nAfter.Aces | Where-Object { $_.Sid -eq $GroupSid -and $_.Kind -eq 'Explicit' })
    $removeResult = if ($left.Count -eq 0) { @{ Status = 'PASS'; Detail = 'No explicit entry for the group SID remains' } }
                    else { @{ Status = 'DIFF'; Detail = "$($left.Count) explicit entr(ies) remain: $(($left | ForEach-Object Key) -join '; ')" } }
    Add-Result 'Remove-EntraCloudAce on A, read over REST' $removeResult
    Add-Result 'A after remove vs A baseline (REST)' (Compare-NormalizedDacl -Left (ConvertTo-NormalizedDacl -Sddl $baselineA) -Right $nAfter -LeftName 'A-baseline' -RightName 'A-after-remove')
    #endregion

    #region 8. Report ----------------------------------------------------------------
    Write-Step 'Results'
    $results | Format-Table -AutoSize -Wrap | Out-String -Width 200 | Write-Host
    $bad = @($results | Where-Object Result -eq 'DIFF')
    if ($bad.Count) { Write-Host "$($bad.Count) check(s) show differences. See the details above and the log: $LogPath" -ForegroundColor Yellow }
    else { Write-Host "All checks passed. Log: $LogPath" -ForegroundColor Green }

    if ($TestUserUpn) {
        Write-Step "Optional: access validation as $TestUserUpn"
        Write-Host @"
  Before -Cleanup, folder B still grants the group Modify. To compare effective access:
   1. Re-add the entry on A so both folders match:
        Add-EntraCloudAce -Path '$($smb.A)' -Sid '$GroupSid' -AccessRights Modify
   2. On an Entra-joined client, sign in as $TestUserUpn (a direct member of the group,
      with no individual entry on either folder), then run:
        klist purge
        dir '$($smb.A)'; New-Item -ItemType File -Path '$($smb.A)\from-test-user.txt'
        dir '$($smb.B)'; New-Item -ItemType File -Path '$($smb.B)\from-test-user.txt'
      Expected: both folders behave the same (list and create succeed).
   3. Remove the entry from both folders (Remove-EntraCloudAce on A, and on B for an SMB-side
      check), sign out and back in, run klist purge, and repeat step 2. Expected: denied on both.
"@
    }
    #endregion
}
finally {
    if ($Cleanup -and (Get-Variable -Name smb -ErrorAction SilentlyContinue)) {
        Write-Step 'Cleanup'
        foreach ($k in 'A', 'B') {
            if ((Test-Path -LiteralPath $smb[$k]) -and $PSCmdlet.ShouldProcess($smb[$k], 'Delete test folder')) {
                try { Remove-Item -LiteralPath $smb[$k] -Recurse -Force -ErrorAction Stop; Write-Host "  Deleted $($smb[$k])" }
                catch { Write-Warning "Could not delete $($smb[$k]): $($_.Exception.Message)" }
            }
        }
    } elseif (Get-Variable -Name smb -ErrorAction SilentlyContinue) {
        Write-Host ''
        Write-Host "Test folders kept (use -Cleanup to delete): $($smb.A), $($smb.B)"
    }
    if ($transcribing) { Stop-Transcript | Out-Null }
}
