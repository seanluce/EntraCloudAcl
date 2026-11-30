#Requires -Version 5.1
<#
    EntraCloudAcl
    Add, remove, and list NTFS access control entries (ACEs) for Microsoft Entra
    cloud-only users and groups by SID, without Windows ever translating the SID
    to a name. Optional display-name resolution through Microsoft Graph.

    How it works
      1. Read the item's DACL (Access section only; owner/group/SACL untouched).
      2. Load it into a .NET CommonSecurityDescriptor and add/remove ACEs with
         DiscretionaryAcl.AddAccess / RemoveAccessSpecific. These take a
         SecurityIdentifier, so no name lookup happens, and the ACL stays in
         canonical order.
      3. Write the result back with SetSecurityDescriptorSddlForm + SetAccessControl,
         the same write path as the manual SDDL procedure.
#>

Set-StrictMode -Version Latest

#region Module state --------------------------------------------------------------

$script:SidCache        = @{}       # SID (upper) -> identity object
$script:TokenCache      = @{}       # provider -> @{ Token; ExpiresOn }
$script:GroupSidFilterSupported = $null   # $null = unknown, $true/$false after first try
$script:UserSidFilterSupported  = $null   # $null = unknown, $true/$false after first try
$script:GraphBaseUri    = 'https://graph.microsoft.com'

$script:AppliesToMap = [ordered]@{
    # Name                          InheritanceFlags                  PropagationFlags
    'ThisFolderSubfoldersAndFiles' = @('ContainerInherit, ObjectInherit', 'None')
    'ThisFolderAndSubfolders'      = @('ContainerInherit',                'None')
    'ThisFolderAndFiles'           = @('ObjectInherit',                   'None')
    'ThisFolderOnly'               = @('None',                            'None')
    'SubfoldersAndFilesOnly'       = @('ContainerInherit, ObjectInherit', 'InheritOnly')
    'SubfoldersOnly'               = @('ContainerInherit',                'InheritOnly')
    'FilesOnly'                    = @('ObjectInherit',                   'InheritOnly')
}

$script:SynchronizeBit = 0x00100000
$script:FullControlMask = 0x001F01FF
$script:GenericBits = [ordered]@{
    'GenericRead'    = 0x80000000
    'GenericWrite'   = 0x40000000
    'GenericExecute' = 0x20000000
    'GenericAll'     = 0x10000000
}

#endregion

#region Pure helpers (no Windows APIs; unit-testable anywhere) ---------------------

function Test-EntraSidFormat {
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Sid)
    return [bool]($Sid -match '^S-1-\d+(-\d+)+$')
}

function Test-EntraCloudSid {
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][string]$Sid)
    return [bool]($Sid -match '^S-1-12-1-\d+-\d+-\d+-\d+$')
}

function ConvertTo-EntraObjectIdFromSid {
    <# Entra cloud SIDs (S-1-12-1-a-b-c-d) carry the object ID as four little-endian
       UInt32 values. Used ONLY as a display-name fallback, and the result is always
       verified against Graph's securityIdentifier before it is trusted. #>
    [CmdletBinding()]
    [OutputType([guid])]
    param([Parameter(Mandatory)][string]$Sid)
    if (-not (Test-EntraCloudSid -Sid $Sid)) { return $null }
    $parts = $Sid.Split('-')[4..7]
    $bytes = New-Object System.Collections.Generic.List[byte]
    foreach ($p in $parts) {
        $u = [uint32]::Parse($p, [System.Globalization.CultureInfo]::InvariantCulture)
        $b = [System.BitConverter]::GetBytes($u)
        if (-not [System.BitConverter]::IsLittleEndian) { [array]::Reverse($b) }
        $bytes.AddRange([byte[]]$b)
    }
    return [guid]::new([byte[]]$bytes.ToArray())
}

function Resolve-EntraInheritance {
    <# Returns @{ InheritanceFlags = <string>; PropagationFlags = <string> } from either an
       AppliesTo preset or explicit flags. Strings so this stays platform-neutral. #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [string]$AppliesTo,
        [string]$InheritanceFlags,
        [string]$PropagationFlags
    )
    if ($AppliesTo -and ($InheritanceFlags -or $PropagationFlags)) {
        throw "Specify either -AppliesTo or -InheritanceFlags/-PropagationFlags, not both."
    }
    if (-not $AppliesTo -and -not $InheritanceFlags -and -not $PropagationFlags) {
        $AppliesTo = 'ThisFolderSubfoldersAndFiles'
    }
    if ($AppliesTo) {
        if (-not $script:AppliesToMap.Contains($AppliesTo)) { throw "Unknown -AppliesTo value '$AppliesTo'." }
        $pair = $script:AppliesToMap[$AppliesTo]
        return @{ InheritanceFlags = $pair[0]; PropagationFlags = $pair[1] }
    }
    if (-not $InheritanceFlags) { $InheritanceFlags = 'None' }
    if (-not $PropagationFlags) { $PropagationFlags = 'None' }
    $inhNone  = ($InheritanceFlags -replace '\s', '') -eq 'None'
    $propNone = ($PropagationFlags -replace '\s', '') -eq 'None'
    if ($inhNone -and -not $propNone) {
        throw "-PropagationFlags '$PropagationFlags' has no effect without -InheritanceFlags (ContainerInherit and/or ObjectInherit). icacls equivalent: (IO)/(NP) require (OI) and/or (CI)."
    }
    return @{ InheritanceFlags = $InheritanceFlags; PropagationFlags = $PropagationFlags }
}

function Get-EntraAppliesToName {
    [CmdletBinding()]
    [OutputType([string])]
    param([string]$InheritanceFlags, [string]$PropagationFlags, [bool]$IsContainer = $true)
    $inh  = (($InheritanceFlags -replace '\s', '').Split(',') | Where-Object { $_ -and $_ -ne 'None' } | Sort-Object) -join ','
    $prop = (($PropagationFlags -replace '\s', '').Split(',') | Where-Object { $_ -and $_ -ne 'None' } | Sort-Object)
    $io = $prop -contains 'InheritOnly'
    $np = $prop -contains 'NoPropagateInherit'
    if (-not $IsContainer) { return 'ThisObjectOnly' }
    $name = switch ($inh) {
        ''                                { 'ThisFolderOnly' }
        'ContainerInherit,ObjectInherit'  { if ($io) { 'SubfoldersAndFilesOnly' } else { 'ThisFolderSubfoldersAndFiles' } }
        'ContainerInherit'                { if ($io) { 'SubfoldersOnly' } else { 'ThisFolderAndSubfolders' } }
        'ObjectInherit'                   { if ($io) { 'FilesOnly' } else { 'ThisFolderAndFiles' } }
        default                           { $inh }
    }
    if ($np) { $name += ' (NoPropagate)' }
    return $name
}

function ConvertTo-EntraAccessMask {
    <# Turns a FileSystemRights value / name list / integer into the ACE mask to write,
       applying the same Synchronize rule as FileSystemAccessRule and icacls:
       Allow -> add SYNCHRONIZE; Deny -> drop SYNCHRONIZE unless the mask is FullControl. #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory)]$Rights,
        [ValidateSet('Allow', 'Deny')][string]$Type = 'Allow'
    )
    [long]$mask = 0
    if ($Rights -is [int] -or $Rights -is [long] -or $Rights -is [uint32]) {
        $mask = [long]$Rights
    } elseif ($Rights -is [string] -and $Rights -match '^0x[0-9a-fA-F]+$') {
        $mask = [Convert]::ToInt64($Rights, 16)
    } else {
        $mask = [long][int][System.Security.AccessControl.FileSystemRights]$Rights
    }
    if ($mask -lt 0) { $mask = $mask -band 0xFFFFFFFFL }
    if ($mask -eq 0) { throw "Rights resolve to an empty access mask." }
    if ($Type -eq 'Allow') {
        $mask = $mask -bor $script:SynchronizeBit
    } elseif (($mask -band $script:FullControlMask) -ne $script:FullControlMask) {
        $mask = $mask -band (-bnot [long]$script:SynchronizeBit) -band 0xFFFFFFFFL
    }
    # Back to a signed Int32 (CommonAcl APIs take int)
    return [System.BitConverter]::ToInt32([System.BitConverter]::GetBytes([uint32]$mask), 0)
}

function ConvertTo-EntraRightsText {
    <# Human-readable rights. Synchronize is hidden when other rights are present (as in
       File Explorer); generic bits (common on inherit-only CREATOR OWNER ACEs) are named. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][long]$Mask)
    if ($Mask -lt 0) { $Mask = $Mask -band 0xFFFFFFFFL }
    $names = New-Object System.Collections.Generic.List[string]
    foreach ($g in $script:GenericBits.GetEnumerator()) {
        if (($Mask -band $g.Value) -ne 0) { $names.Add($g.Key); $Mask = $Mask -band (-bnot [long]$g.Value) }
    }
    $Mask = $Mask -band 0xFFFFFFFFL
    if ($Mask -ne 0) {
        $withSync = $Mask -bor $script:SynchronizeBit
        $text = $null
        foreach ($n in 'FullControl', 'Modify', 'ReadAndExecute', 'Read', 'Write') {
            $v = [long][int][System.Security.AccessControl.FileSystemRights]$n -bor $script:SynchronizeBit
            if ($withSync -eq $v) { $text = $n; break }
        }
        if (-not $text) {
            $parts = @(([System.Security.AccessControl.FileSystemRights][int]$Mask).ToString() -split ',\s*')
            if ($parts.Count -gt 1) { $parts = @($parts | Where-Object { $_ -ne 'Synchronize' }) }
            $text = $parts -join ', '
        }
        $names.Insert(0, $text)
    }
    return ($names -join ', ')
}

#endregion

#region Security-descriptor logic (needs System.Security.AccessControl; Windows) --

function Assert-EntraWindows {
    [CmdletBinding()] param()
    if ($PSVersionTable.PSEdition -eq 'Core' -and -not $IsWindows) {
        throw "EntraCloudAcl changes Windows NTFS/SMB ACLs and must run on Windows (Windows PowerShell 5.1 or PowerShell 7+)."
    }
}

function ConvertTo-EntraSecurityIdentifier {
    [CmdletBinding()]
    [OutputType([System.Security.Principal.SecurityIdentifier])]
    param([Parameter(Mandatory)][string]$Sid)
    if (-not (Test-EntraSidFormat -Sid $Sid)) {
        throw "'$Sid' is not a valid SID string. Expected a value like S-1-12-1-<n>-<n>-<n>-<n>."
    }
    try { return [System.Security.Principal.SecurityIdentifier]::new($Sid) }
    catch { throw "'$Sid' is not a valid SID: $($_.Exception.Message)" }
}

function ConvertTo-EntraSecurityDescriptor {
    [CmdletBinding()]
    [OutputType([System.Security.AccessControl.CommonSecurityDescriptor])]
    param([Parameter(Mandatory)][string]$Sddl, [bool]$IsContainer = $true)
    return [System.Security.AccessControl.CommonSecurityDescriptor]::new($IsContainer, $false, $Sddl)
}

function Get-EntraAceSddl {
    <# SDDL for a single ACE, e.g. (A;OICI;FA;;;S-1-12-1-...). #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][System.Security.AccessControl.GenericAce]$Ace)
    $raw = [System.Security.AccessControl.RawAcl]::new([System.Security.AccessControl.GenericAcl]::AclRevision, 1)
    $raw.InsertAce(0, $Ace.Copy())
    $sd = [System.Security.AccessControl.RawSecurityDescriptor]::new(
        [System.Security.AccessControl.ControlFlags]::DiscretionaryAclPresent, $null, $null, $null, $raw)
    return ($sd.GetSddlForm([System.Security.AccessControl.AccessControlSections]::Access) -replace '^D:', '')
}

function Get-EntraAceInheritance {
    <# InheritanceFlags/PropagationFlags enums from an ACE's flags. #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)][System.Security.AccessControl.GenericAce]$Ace)
    $inh  = [System.Security.AccessControl.InheritanceFlags]::None
    $prop = [System.Security.AccessControl.PropagationFlags]::None
    # AceFlags is a byte enum; -band of two AceFlags values can throw
    # "Specified cast is not valid" in Windows PowerShell 5.1. Compare as ints.
    $f = [int]$Ace.AceFlags
    if ($f -band [int][System.Security.AccessControl.AceFlags]::ObjectInherit)      { $inh  = $inh  -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit }
    if ($f -band [int][System.Security.AccessControl.AceFlags]::ContainerInherit)   { $inh  = $inh  -bor [System.Security.AccessControl.InheritanceFlags]::ContainerInherit }
    if ($f -band [int][System.Security.AccessControl.AceFlags]::InheritOnly)        { $prop = $prop -bor [System.Security.AccessControl.PropagationFlags]::InheritOnly }
    if ($f -band [int][System.Security.AccessControl.AceFlags]::NoPropagateInherit) { $prop = $prop -bor [System.Security.AccessControl.PropagationFlags]::NoPropagateInherit }
    return @{ InheritanceFlags = $inh; PropagationFlags = $prop }
}

function Get-EntraSddlWithAce {
    <# Core of Add-EntraCloudAce. Returns @{ Sddl; Changed; Reason }. #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$Sddl,
        [Parameter(Mandatory)][string]$Sid,
        [Parameter(Mandatory)][int]$AccessMask,
        [ValidateSet('Allow', 'Deny')][string]$Type = 'Allow',
        [string]$InheritanceFlags = 'None',
        [string]$PropagationFlags = 'None',
        [bool]$IsContainer = $true,
        [switch]$Replace
    )
    $sidObj = ConvertTo-EntraSecurityIdentifier -Sid $Sid
    $act  = [System.Security.AccessControl.AccessControlType]$Type
    $inh  = [System.Security.AccessControl.InheritanceFlags]$InheritanceFlags
    $prop = [System.Security.AccessControl.PropagationFlags]$PropagationFlags
    $sd = ConvertTo-EntraSecurityDescriptor -Sddl $Sddl -IsContainer $IsContainer
    $dacl = $sd.DiscretionaryAcl
    if ($null -eq $dacl) {
        throw "The item has a NULL DACL (everyone has full access). Set a DACL with icacls first; this module will not convert a NULL DACL."
    }
    if (-not $dacl.IsCanonical) {
        throw "The existing DACL is not in canonical order, so .NET refuses to modify it. Fix the order first (open Security in File Explorer and accept the reorder prompt, or rebuild the ACL with icacls), then retry."
    }
    $qual = if ($Type -eq 'Allow') { [System.Security.AccessControl.AceQualifier]::AccessAllowed } else { [System.Security.AccessControl.AceQualifier]::AccessDenied }
    # Keep AceFlags as ints so -bor / -band / -bnot stay valid in Windows PowerShell 5.1.
    $wantFlags = [int][System.Security.AccessControl.AceFlags]::None
    if ($inh -band [System.Security.AccessControl.InheritanceFlags]::ObjectInherit)    { $wantFlags = $wantFlags -bor [int][System.Security.AccessControl.AceFlags]::ObjectInherit }
    if ($inh -band [System.Security.AccessControl.InheritanceFlags]::ContainerInherit) { $wantFlags = $wantFlags -bor [int][System.Security.AccessControl.AceFlags]::ContainerInherit }
    if ($prop -band [System.Security.AccessControl.PropagationFlags]::InheritOnly)      { $wantFlags = $wantFlags -bor [int][System.Security.AccessControl.AceFlags]::InheritOnly }
    if ($prop -band [System.Security.AccessControl.PropagationFlags]::NoPropagateInherit) { $wantFlags = $wantFlags -bor [int][System.Security.AccessControl.AceFlags]::NoPropagateInherit }

    $explicitSame = @($dacl | Where-Object {
        $_ -is [System.Security.AccessControl.CommonAce] -and -not $_.IsInherited -and
        $_.AceQualifier -eq $qual -and $_.SecurityIdentifier -eq $sidObj })

    if (-not $Replace) {
        foreach ($a in $explicitSame) {
            $flags = [int]$a.AceFlags -band (-bnot [int][System.Security.AccessControl.AceFlags]::Inherited)
            if ($flags -eq $wantFlags -and (($a.AccessMask -band $AccessMask) -eq $AccessMask)) {
                return @{ Sddl = $Sddl; Changed = $false; Reason = 'An explicit ACE with these rights and inheritance already exists.' }
            }
        }
    } else {
        foreach ($a in $explicitSame) {
            $flags = Get-EntraAceInheritance -Ace $a
            [void]$dacl.RemoveAccessSpecific($act, $sidObj, $a.AccessMask, $flags.InheritanceFlags, $flags.PropagationFlags)
        }
    }
    $dacl.AddAccess($act, $sidObj, $AccessMask, $inh, $prop)
    $new = $sd.GetSddlForm([System.Security.AccessControl.AccessControlSections]::Access)
    return @{ Sddl = $new; Changed = ($new -ne $Sddl); Reason = $null }
}

function Get-EntraSddlWithoutAce {
    <# Core of Remove-EntraCloudAce. Returns @{ Sddl; Removed; InheritedRemaining }. #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$Sddl,
        [Parameter(Mandatory)][string]$Sid,
        [ValidateSet('All', 'Allow', 'Deny')][string]$Type = 'All',
        [bool]$IsContainer = $true
    )
    $sidObj = ConvertTo-EntraSecurityIdentifier -Sid $Sid
    $sd = ConvertTo-EntraSecurityDescriptor -Sddl $Sddl -IsContainer $IsContainer
    $dacl = $sd.DiscretionaryAcl
    if ($null -eq $dacl) { return @{ Sddl = $Sddl; Removed = 0; InheritedRemaining = 0 } }
    $removed = 0; $inherited = 0
    for ($i = $dacl.Count - 1; $i -ge 0; $i--) {
        $a = $dacl[$i]
        if ($a -isnot [System.Security.AccessControl.CommonAce]) { continue }
        if ($a.SecurityIdentifier -ne $sidObj) { continue }
        $isAllow = $a.AceQualifier -eq [System.Security.AccessControl.AceQualifier]::AccessAllowed
        $isDeny  = $a.AceQualifier -eq [System.Security.AccessControl.AceQualifier]::AccessDenied
        if (($Type -eq 'Allow' -and -not $isAllow) -or ($Type -eq 'Deny' -and -not $isDeny)) { continue }
        if ($a.IsInherited) { $inherited++; continue }
        $flags = Get-EntraAceInheritance -Ace $a
        $act = if ($isAllow) { [System.Security.AccessControl.AccessControlType]::Allow } else { [System.Security.AccessControl.AccessControlType]::Deny }
        [void]$dacl.RemoveAccessSpecific($act, $sidObj, $a.AccessMask, $flags.InheritanceFlags, $flags.PropagationFlags)
        $removed++
    }
    $new = if ($removed) { $sd.GetSddlForm([System.Security.AccessControl.AccessControlSections]::Access) } else { $Sddl }
    return @{ Sddl = $new; Removed = $removed; InheritedRemaining = $inherited }
}

function Test-EntraDaclProtected {
    <# True if the DACL has the protected flag (D:P...), i.e. inheritance from the parent is off. #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][string]$Sddl)
    return [bool]($Sddl -cmatch 'D:[A-Z]*P')
}

function ConvertTo-EntraDaclOnlySddl {
    <# Validates an SDDL string and returns only its DACL part ('D:...'). #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Sddl)
    try { $sd = [System.Security.AccessControl.RawSecurityDescriptor]::new($Sddl) }
    catch { throw "The SDDL string is not valid: $($_.Exception.Message)" }
    if ($null -eq $sd.DiscretionaryAcl) { throw "The SDDL has no DACL ('D:' part). Refusing to write a NULL DACL." }
    return $sd.GetSddlForm([System.Security.AccessControl.AccessControlSections]::Access)
}

function ConvertFrom-EntraSddl {
    <# Parses a DACL (via RawSecurityDescriptor, so nothing is reordered or dropped)
       into ACE objects. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Sddl,
        [string]$Path,
        [bool]$IsContainer = $true
    )
    $sd = [System.Security.AccessControl.RawSecurityDescriptor]::new($Sddl)
    if ($null -eq $sd.DiscretionaryAcl) { return }
    $index = 0
    foreach ($ace in $sd.DiscretionaryAcl) {
        $sidValue = $null; $mask = 0
        if ($ace -is [System.Security.AccessControl.KnownAce]) {
            $sidValue = $ace.SecurityIdentifier.Value
            $mask = $ace.AccessMask
        }
        $type = switch ($ace.AceType) {
            'AccessAllowed' { 'Allow' }
            'AccessDenied'  { 'Deny' }
            default         { [string]$ace.AceType }
        }
        # AceFlags is a byte enum; -band of two AceFlags values can throw
        # "Specified cast is not valid" in Windows PowerShell 5.1. Compare as ints.
        $f = [int]$ace.AceFlags
        $inh = @(); $prop = @()
        if ($f -band [int][System.Security.AccessControl.AceFlags]::ContainerInherit)   { $inh  += 'ContainerInherit' }
        if ($f -band [int][System.Security.AccessControl.AceFlags]::ObjectInherit)      { $inh  += 'ObjectInherit' }
        if ($f -band [int][System.Security.AccessControl.AceFlags]::NoPropagateInherit) { $prop += 'NoPropagateInherit' }
        if ($f -band [int][System.Security.AccessControl.AceFlags]::InheritOnly)        { $prop += 'InheritOnly' }
        $inhText  = if ($inh)  { $inh -join ', ' }  else { 'None' }
        $propText = if ($prop) { $prop -join ', ' } else { 'None' }
        $obj = [pscustomobject][ordered]@{
            PSTypeName       = 'EntraCloudAcl.Ace'
            Path             = $Path
            Index            = $index
            Sid              = $sidValue
            Type             = $type
            AccessRights     = (ConvertTo-EntraRightsText -Mask ([long]$mask))
            AccessMask       = ('0x{0:X8}' -f $mask)
            AppliesTo        = (Get-EntraAppliesToName -InheritanceFlags $inhText -PropagationFlags $propText -IsContainer $IsContainer)
            InheritanceFlags = $inhText
            PropagationFlags = $propText
            IsInherited      = [bool]($f -band [int][System.Security.AccessControl.AceFlags]::Inherited)
            IsEntraCloudSid  = [bool]($sidValue -and (Test-EntraCloudSid -Sid $sidValue))
            AceSddl          = (Get-EntraAceSddl -Ace $ace)
        }
        $obj
        $index++
    }
}

#endregion

#region File system I/O ------------------------------------------------------------

function Get-EntraFsItem {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    try {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    } catch {
        throw "Cannot find '$Path'. Check the path and that the share is reachable (for UNC paths, browse to it first). $($_.Exception.Message)"
    }
    if ($item -isnot [System.IO.FileSystemInfo]) {
        throw "'$Path' is not a file or folder on a file system drive or UNC path."
    }
    return $item
}

function Get-EntraFsSecurity {
    <# Reads ONLY the Access (DACL) section. Works on Windows PowerShell 5.1 (.NET Framework
       instance method) and PowerShell 7+ (System.IO.FileSystemAclExtensions). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][System.IO.FileSystemInfo]$Item)
    $sections = [System.Security.AccessControl.AccessControlSections]::Access
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        return $Item.GetAccessControl($sections)
    }
    if ($Item -is [System.IO.DirectoryInfo]) {
        return [System.IO.FileSystemAclExtensions]::GetAccessControl([System.IO.DirectoryInfo]$Item, $sections)
    }
    return [System.IO.FileSystemAclExtensions]::GetAccessControl([System.IO.FileInfo]$Item, $sections)
}

function Write-EntraFsSecurity {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.IO.FileSystemInfo]$Item,
        [Parameter(Mandatory)]$Security
    )
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        $Item.SetAccessControl($Security); return
    }
    if ($Item -is [System.IO.DirectoryInfo]) {
        [System.IO.FileSystemAclExtensions]::SetAccessControl([System.IO.DirectoryInfo]$Item, [System.Security.AccessControl.DirectorySecurity]$Security)
    } else {
        [System.IO.FileSystemAclExtensions]::SetAccessControl([System.IO.FileInfo]$Item, [System.Security.AccessControl.FileSecurity]$Security)
    }
}

function Get-EntraDaclSddl {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][System.IO.FileSystemInfo]$Item)
    try {
        $sec = Get-EntraFsSecurity -Item $Item
    } catch {
        throw (Get-EntraFriendlyIoError -ErrorRecord $_ -Path $Item.FullName -Operation 'read the ACL of')
    }
    return $sec.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access)
}

function Write-EntraDaclSddl {
    <# The validated write path: SetSecurityDescriptorSddlForm(Access) + SetAccessControl.
       Only the DACL is written; the owner, group and SACL are not touched. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.IO.FileSystemInfo]$Item,
        [Parameter(Mandatory)][string]$Sddl
    )
    try {
        $sec = Get-EntraFsSecurity -Item $Item
        $sec.SetSecurityDescriptorSddlForm($Sddl, [System.Security.AccessControl.AccessControlSections]::Access)
        Write-EntraFsSecurity -Item $Item -Security $sec
    } catch {
        throw (Get-EntraFriendlyIoError -ErrorRecord $_ -Path $Item.FullName -Operation 'change the ACL of')
    }
}

function Get-EntraFriendlyIoError {
    [CmdletBinding()]
    [OutputType([string])]
    param($ErrorRecord, [string]$Path, [string]$Operation)
    $ex = $ErrorRecord.Exception
    while ($ex.InnerException -and ($ex -is [System.Management.Automation.MethodInvocationException] -or $ex -is [System.Management.Automation.RuntimeException])) { $ex = $ex.InnerException }
    if ($ex -is [System.UnauthorizedAccessException]) {
        return "Access denied trying to $Operation '$Path'. The signed-in account needs 'Change permissions' (WRITE_DAC) or Full Control on this item, and must be connected to the share as that account. Detail: $($ex.Message)"
    }
    if ($ex -is [System.Security.AccessControl.PrivilegeNotHeldException]) {
        return "A required privilege is not held trying to $Operation '$Path'. This module writes only the DACL; if this persists, check the account's rights on the share. Detail: $($ex.Message)"
    }
    if ($ex -is [System.IO.IOException]) {
        return "I/O error trying to $Operation '$Path' (is the share reachable and the session authenticated?). Detail: $($ex.Message)"
    }
    return "Failed to $Operation '$Path': $($ex.Message)"
}

#endregion

#region Microsoft Graph (optional) -------------------------------------------------

function Get-EntraHttpStatus {
    [CmdletBinding()]
    [OutputType([int])]
    param($ErrorRecord)
    $ex = $ErrorRecord.Exception
    foreach ($e in @($ex, $ex.InnerException)) {
        if ($null -eq $e) { continue }
        $resp = $null
        if ($e.PSObject.Properties['Response']) { $resp = $e.Response }
        if ($resp -and $resp.PSObject.Properties['StatusCode']) { try { return [int]$resp.StatusCode } catch { Write-Debug "status parse failed" } }
    }
    $msg = "$($ex.Message) $($ErrorRecord.ErrorDetails)"
    if ($msg -match '\b(400|BadRequest|Bad Request)\b') { return 400 }
    if ($msg -match '\b(401|Unauthorized)\b')          { return 401 }
    if ($msg -match '\b(403|Forbidden|Authorization_RequestDenied)\b') { return 403 }
    if ($msg -match '\b(404|NotFound|Request_ResourceNotFound)\b')    { return 404 }
    return 0
}

function Get-EntraGraphToken {
    <# Returns @{ Provider; Token } for Az/az CLI, or @{ Provider = 'MgGraph' } when an
       existing Connect-MgGraph session is available (preferred). Throws if none. #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()
    # 1. Microsoft Graph PowerShell SDK session
    if (Get-Command -Name Get-MgContext -ErrorAction SilentlyContinue) {
        $ctx = $null
        try { $ctx = Get-MgContext -ErrorAction Stop } catch { Write-Debug "Get-MgContext failed: $_" }
        if ($ctx) { return @{ Provider = 'MgGraph' } }
    }
    $now = [DateTimeOffset]::UtcNow
    # 2. Az PowerShell
    if (Get-Command -Name Get-AzAccessToken -ErrorAction SilentlyContinue) {
        $cached = $script:TokenCache['Az']
        if ($cached -and $cached.ExpiresOn -gt $now.AddMinutes(5)) { return @{ Provider = 'Az'; Token = $cached.Token } }
        $azCtx = $null
        try { $azCtx = Get-AzContext -ErrorAction Stop } catch { Write-Debug "Get-AzContext failed: $_" }
        if ($azCtx) {
            try {
                $t = Get-AzAccessToken -ResourceTypeName MSGraph -ErrorAction Stop -WarningAction SilentlyContinue
                $tok = $t.Token
                if ($tok -is [System.Security.SecureString]) { $tok = [System.Net.NetworkCredential]::new('', $tok).Password }
                $exp = if ($t.ExpiresOn) { [DateTimeOffset]$t.ExpiresOn } else { $now.AddMinutes(30) }
                $script:TokenCache['Az'] = @{ Token = $tok; ExpiresOn = $exp }
                return @{ Provider = 'Az'; Token = $tok }
            } catch { Write-Verbose "Az PowerShell is signed in but could not get a Microsoft Graph token: $($_.Exception.Message)" }
        }
    }
    # 3. Azure CLI
    if (Get-Command -Name az -CommandType Application -ErrorAction SilentlyContinue) {
        $cached = $script:TokenCache['AzCli']
        if ($cached -and $cached.ExpiresOn -gt $now.AddMinutes(5)) { return @{ Provider = 'AzCli'; Token = $cached.Token } }
        try {
            $json = & az account get-access-token --resource-type ms-graph -o json 2>$null
            if ($LASTEXITCODE -eq 0 -and $json) {
                $t = ($json | Out-String) | ConvertFrom-Json
                $exp = $now.AddMinutes(30)
                if ($t.PSObject.Properties['expires_on'] -and $t.expires_on) { $exp = [DateTimeOffset]::FromUnixTimeSeconds([long]$t.expires_on) }
                $script:TokenCache['AzCli'] = @{ Token = $t.accessToken; ExpiresOn = $exp }
                return @{ Provider = 'AzCli'; Token = $t.accessToken }
            }
        } catch { Write-Verbose "Azure CLI could not get a Microsoft Graph token: $($_.Exception.Message)" }
    }
    throw [System.InvalidOperationException]::new(
        "No Microsoft Graph connection found. Name lookups are optional; to enable them, run one of: " +
        "Connect-MgGraph -Scopes 'Group.Read.All','User.Read.All'  |  Connect-AzAccount  |  az login. " +
        "Or pass -Sid directly.")
}

function Invoke-EntraGraphGet {
    <# GET against Microsoft Graph v1.0. $RelativeUri like 'groups?$filter=...'. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$RelativeUri,
        [switch]$Advanced
    )
    $conn = Get-EntraGraphToken
    $headers = @{}
    if ($Advanced) { $headers['ConsistencyLevel'] = 'eventual' }
    Write-Verbose "Graph ($($conn.Provider)): GET v1.0/$RelativeUri"
    if ($conn.Provider -eq 'MgGraph') {
        return Invoke-MgGraphRequest -Method GET -Uri "v1.0/$RelativeUri" -Headers $headers -OutputType PSObject -ErrorAction Stop
    }
    $headers['Authorization'] = "Bearer $($conn.Token)"
    return Invoke-RestMethod -Method Get -Uri "$script:GraphBaseUri/v1.0/$RelativeUri" -Headers $headers -ErrorAction Stop
}

function ConvertTo-EntraODataLiteral {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Value)
    return [uri]::EscapeDataString($Value.Replace("'", "''"))
}

function ConvertTo-EntraIdentity {
    [CmdletBinding()]
    param(
        [string]$Sid, [string]$Type, [string]$DisplayName, [string]$UserPrincipalName,
        [string]$Id, $OnPremisesSynced, [bool]$Found, [string]$Source
    )
    [pscustomobject][ordered]@{
        PSTypeName        = 'EntraCloudAcl.Identity'
        Sid               = $Sid
        Type              = $Type
        DisplayName       = $DisplayName
        UserPrincipalName = $UserPrincipalName
        Id                = $Id
        OnPremisesSynced  = $OnPremisesSynced
        Found             = $Found
        Source            = $Source
    }
}

function ConvertFrom-EntraGraphObject {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Object, [Parameter(Mandatory)][ValidateSet('User', 'Group')][string]$Type, [string]$Source = 'Graph')
    $upn = $null
    if ($Type -eq 'User' -and $Object.PSObject.Properties['userPrincipalName']) { $upn = $Object.userPrincipalName }
    $synced = $null
    if ($Object.PSObject.Properties['onPremisesSyncEnabled']) { $synced = [bool]$Object.onPremisesSyncEnabled }
    ConvertTo-EntraIdentity -Sid $Object.securityIdentifier -Type $Type -DisplayName $Object.displayName `
        -UserPrincipalName $upn -Id $Object.id -OnPremisesSynced $synced -Found $true -Source $Source
}

function Find-EntraObjectBySid {
    <# Graph lookup of a SID. Throws on connection/permission problems; returns $null if not found. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Sid)
    $lit = ConvertTo-EntraODataLiteral -Value $Sid
    $isCloud = Test-EntraCloudSid -Sid $Sid
    $groupSelect = 'id,displayName,securityIdentifier,onPremisesSyncEnabled,securityEnabled'
    $userSelect  = 'id,displayName,userPrincipalName,securityIdentifier,onPremisesSyncEnabled'

    if ($isCloud) {
        # Groups: $filter on securityIdentifier is not listed as supported in the Graph docs,
        # so try it (with advanced-query headers) once and fall back if Graph rejects it.
        if ($script:GroupSidFilterSupported -ne $false) {
            try {
                $r = Invoke-EntraGraphGet -Advanced -RelativeUri ('groups?$filter=securityIdentifier eq ''{0}''&$count=true&$select={1}' -f $lit, $groupSelect)
                $script:GroupSidFilterSupported = $true
                if ($r.value -and @($r.value).Count -ge 1) { return (ConvertFrom-EntraGraphObject -Object @($r.value)[0] -Type Group) }
            } catch {
                $code = Get-EntraHttpStatus -ErrorRecord $_
                if ($code -eq 400) {
                    Write-Verbose "Graph rejected `$filter on group securityIdentifier; using object-ID fallback for groups."
                    $script:GroupSidFilterSupported = $false
                } else { throw }
            }
        }
        # Users: $filter on securityIdentifier is documented (eq), but Graph may
        # still return 400. Try it once and fall back if it is rejected.
        if ($script:UserSidFilterSupported -ne $false) {
            try {
                $r = Invoke-EntraGraphGet -Advanced -RelativeUri ('users?$filter=securityIdentifier eq ''{0}''&$count=true&$select={1}' -f $lit, $userSelect)
                $script:UserSidFilterSupported = $true
                if ($r.value -and @($r.value).Count -ge 1) { return (ConvertFrom-EntraGraphObject -Object @($r.value)[0] -Type User) }
            } catch {
                if ((Get-EntraHttpStatus -ErrorRecord $_) -ne 400) { throw }
                Write-Verbose "Graph rejected `$filter on user securityIdentifier; using object-ID fallback."
                $script:UserSidFilterSupported = $false
            }
        }

        # Fallback (display only): derive the object ID from the cloud SID, fetch it, and
        # trust it only if Graph's securityIdentifier matches exactly.
        $oid = ConvertTo-EntraObjectIdFromSid -Sid $Sid
        if ($oid) {
            foreach ($kind in @(@('groups', 'Group', $groupSelect), @('users', 'User', $userSelect))) {
                if ($kind[1] -eq 'Group' -and $script:GroupSidFilterSupported -eq $true) { continue }
                if ($kind[1] -eq 'User'  -and $script:UserSidFilterSupported  -eq $true) { continue }
                try {
                    $o = Invoke-EntraGraphGet -RelativeUri ('{0}/{1}?$select={2}' -f $kind[0], $oid, $kind[2])
                    if ($o -and $o.securityIdentifier -eq $Sid) { return (ConvertFrom-EntraGraphObject -Object $o -Type $kind[1] -Source 'Graph (object ID)') }
                } catch {
                    if ((Get-EntraHttpStatus -ErrorRecord $_) -ne 404) { throw }
                }
            }
        }
        return $null
    }

    if ($Sid -match '^S-1-5-21-') {
        # Hybrid (synced) identities: onPremisesSecurityIdentifier supports eq by default.
        foreach ($kind in @(@('groups', 'Group', $groupSelect), @('users', 'User', $userSelect))) {
            $r = Invoke-EntraGraphGet -RelativeUri ('{0}?$filter=onPremisesSecurityIdentifier eq ''{1}''&$select={2},onPremisesSecurityIdentifier' -f $kind[0], $lit, $kind[2])
            if ($r.value -and @($r.value).Count -ge 1) {
                $id = ConvertFrom-EntraGraphObject -Object @($r.value)[0] -Type $kind[1]
                $id.Sid = $Sid
                return $id
            }
        }
    }
    return $null
}

function Resolve-EntraLocalSid {
    <# Well-known / local / domain SIDs that Windows itself can translate. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Sid)
    if (Test-EntraCloudSid -Sid $Sid) { return $null }   # Windows cannot translate these
    try {
        $acct = ([System.Security.Principal.SecurityIdentifier]::new($Sid)).Translate([System.Security.Principal.NTAccount]).Value
        return (ConvertTo-EntraIdentity -Sid $Sid -Type 'WellKnown' -DisplayName $acct -Found $true -Source 'Windows')
    } catch { return $null }
}

function Resolve-EntraIdentityInput {
    <# Turns -Sid / -GroupName / -UserPrincipalName into @{ Sid; Label }. #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([string]$Sid, [string]$GroupName, [string]$UserPrincipalName)
    if ($Sid) {
        [void](ConvertTo-EntraSecurityIdentifier -Sid $Sid)
        $label = $Sid
        if ($script:SidCache.ContainsKey($Sid.ToUpperInvariant())) {
            $c = $script:SidCache[$Sid.ToUpperInvariant()]
            if ($c.Found -and $c.DisplayName) { $label = "$($c.DisplayName) ($Sid)" }
        }
        return @{ Sid = $Sid.ToUpperInvariant(); Label = $label }
    }
    if ($GroupName) { $id = Resolve-EntraCloudSid -GroupName $GroupName -ErrorAction Stop }
    else            { $id = Resolve-EntraCloudSid -UserPrincipalName $UserPrincipalName -ErrorAction Stop }
    return @{ Sid = $id.Sid; Label = "$($id.DisplayName) ($($id.Sid))" }
}

#endregion

#region Public cmdlets ---------------------------------------------------------------

function Resolve-EntraCloudSid {
    <#
    .SYNOPSIS
        Resolves a SID to its Microsoft Entra user or group (or a group name / UPN to its SID)
        using Microsoft Graph.
    .DESCRIPTION
        Optional helper. Uses an existing Microsoft Graph PowerShell session (Connect-MgGraph),
        then Az PowerShell (Connect-AzAccount), then the Azure CLI (az login). Results are cached
        for the PowerShell session; use -Force to bypass the cache.

        -Sid lookups:
          * Entra cloud SIDs (S-1-12-1-...): Graph /groups and /users by securityIdentifier.
          * On-premises/hybrid SIDs (S-1-5-21-...): Graph onPremisesSecurityIdentifier, then Windows.
          * Well-known SIDs (S-1-1-0, S-1-3-0, S-1-5-32-544, ...): translated locally by Windows.
        Not-found SIDs return an object with Found = $false (no error).

        -GroupName looks up an exact displayName and fails if zero or several groups match.
        -UserPrincipalName looks up the user by UPN.
    .PARAMETER Sid
        One or more SIDs. Accepts pipeline input, including entries from (Get-EntraCloudAcl).Access.
    .PARAMETER GroupName
        Exact display name of an Entra group.
    .PARAMETER UserPrincipalName
        UPN of an Entra user (for example user@example.com).
    .PARAMETER Force
        Ignore the session cache and query again.
    .EXAMPLE
        Resolve-EntraCloudSid -Sid 'S-1-12-1-<n>-<n>-<n>-<n>'
    .EXAMPLE
        Resolve-EntraCloudSid -GroupName '<group-name>' | Select-Object DisplayName, Sid
    .EXAMPLE
        (Get-EntraCloudAcl -Path '\\<smb-server-fqdn>\<share>\<folder>').Access | Resolve-EntraCloudSid
    #>
    [CmdletBinding(DefaultParameterSetName = 'BySid')]
    [OutputType('EntraCloudAcl.Identity')]
    param(
        [Parameter(Mandatory, Position = 0, ParameterSetName = 'BySid', ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [string[]]$Sid,
        [Parameter(Mandatory, ParameterSetName = 'ByGroupName')]
        [ValidateNotNullOrEmpty()][string]$GroupName,
        [Parameter(Mandatory, ParameterSetName = 'ByUpn')]
        [Alias('UPN')][ValidateNotNullOrEmpty()][string]$UserPrincipalName,
        [switch]$Force
    )
    process {
        if ($PSCmdlet.ParameterSetName -eq 'ByGroupName') {
            $lit = ConvertTo-EntraODataLiteral -Value $GroupName
            try {
                $r = Invoke-EntraGraphGet -RelativeUri ('groups?$filter=displayName eq ''{0}''&$select=id,displayName,securityIdentifier,onPremisesSyncEnabled,securityEnabled,onPremisesSecurityIdentifier' -f $lit)
            } catch { throw (Get-EntraGraphErrorText -ErrorRecord $_ -What "group '$GroupName'") }
            $matches_ = @($r.value)
            if ($matches_.Count -eq 0) { throw "No Entra group has the display name '$GroupName'. Check the spelling (the match is exact) or pass -Sid." }
            if ($matches_.Count -gt 1) {
                $list = ($matches_ | ForEach-Object { "  $($_.displayName)  id=$($_.id)  sid=$($_.securityIdentifier)" }) -join [Environment]::NewLine
                throw "'$GroupName' matches $($matches_.Count) groups. Pass the intended SID with -Sid:$([Environment]::NewLine)$list"
            }
            $g = $matches_[0]
            if (-not $g.securityIdentifier) { throw "Group '$GroupName' has no securityIdentifier in Graph." }
            if ($g.PSObject.Properties['securityEnabled'] -and -not $g.securityEnabled) {
                Write-Warning "'$GroupName' is not a security group (securityEnabled = false). Kerberos group SID claims are documented for security groups; validate before relying on it."
            }
            if ($g.PSObject.Properties['onPremisesSyncEnabled'] -and $g.onPremisesSyncEnabled) {
                Write-Warning "'$GroupName' is synchronized from on-premises AD. Using its cloud SID ($($g.securityIdentifier)); if your Kerberos tickets carry the on-premises SID instead, pass -Sid '$($g.onPremisesSecurityIdentifier)'."
            }
            $id = ConvertFrom-EntraGraphObject -Object $g -Type Group
            $script:SidCache[$id.Sid.ToUpperInvariant()] = $id
            return $id
        }
        if ($PSCmdlet.ParameterSetName -eq 'ByUpn') {
            $enc = [uri]::EscapeDataString($UserPrincipalName)
            try {
                $u = Invoke-EntraGraphGet -RelativeUri ('users/{0}?$select=id,displayName,userPrincipalName,securityIdentifier,onPremisesSyncEnabled,onPremisesSecurityIdentifier' -f $enc)
            } catch {
                if ((Get-EntraHttpStatus -ErrorRecord $_) -eq 404) { throw "No Entra user has the UPN '$UserPrincipalName'." }
                throw (Get-EntraGraphErrorText -ErrorRecord $_ -What "user '$UserPrincipalName'")
            }
            if (-not $u.securityIdentifier) { throw "User '$UserPrincipalName' has no securityIdentifier in Graph (User.Read.All is required to read it)." }
            if ($u.PSObject.Properties['onPremisesSyncEnabled'] -and $u.onPremisesSyncEnabled) {
                Write-Warning "'$UserPrincipalName' is synchronized from on-premises AD. Using its cloud SID ($($u.securityIdentifier)); if the server sees the on-premises SID, pass -Sid '$($u.onPremisesSecurityIdentifier)'."
            }
            $id = ConvertFrom-EntraGraphObject -Object $u -Type User
            $script:SidCache[$id.Sid.ToUpperInvariant()] = $id
            return $id
        }
        foreach ($s in $Sid) {
            if (-not $s) { continue }
            if (-not (Test-EntraSidFormat -Sid $s)) {
                Write-Error -Message "'$s' is not a valid SID string." -Category InvalidArgument -TargetObject $s
                continue
            }
            $key = $s.ToUpperInvariant()
            if (-not $Force -and $script:SidCache.ContainsKey($key)) {
                Write-Verbose "Cache hit for $s"
                $script:SidCache[$key]; continue
            }
            $result = $null
            if (-not (Test-EntraCloudSid -Sid $s) -and $s -notmatch '^S-1-5-21-') {
                $result = Resolve-EntraLocalSid -Sid $s
            }
            if (-not $result -and ((Test-EntraCloudSid -Sid $s) -or $s -match '^S-1-5-21-')) {
                try { $result = Find-EntraObjectBySid -Sid $s }
                catch { throw (Get-EntraGraphErrorText -ErrorRecord $_ -What $s) }
                if (-not $result -and $s -match '^S-1-5-21-') { $result = Resolve-EntraLocalSid -Sid $s }
            }
            if (-not $result) {
                Write-Verbose "No Entra user or group found for $s"
                $result = ConvertTo-EntraIdentity -Sid $s -Type 'Unknown' -Found $false -Source 'Graph'
            }
            $script:SidCache[$key] = $result
            $result
        }
    }
}

function Get-EntraGraphErrorText {
    [CmdletBinding()]
    [OutputType([string])]
    param($ErrorRecord, [string]$What)
    if ($ErrorRecord.Exception -is [System.InvalidOperationException] -and $ErrorRecord.Exception.Message -like 'No Microsoft Graph connection*') {
        return $ErrorRecord.Exception.Message
    }
    switch (Get-EntraHttpStatus -ErrorRecord $ErrorRecord) {
        401 { return "Microsoft Graph rejected the token while looking up $What (401). Sign in again (Connect-MgGraph / Connect-AzAccount / az login)." }
        403 { return "Not authorized to read $What in Microsoft Graph (403). Required delegated permissions: Group.Read.All (groups) and User.Read.All (users), or Directory.Read.All." }
        default { return "Microsoft Graph lookup of $What failed: $($ErrorRecord.Exception.Message)" }
    }
}

function Get-EntraCloudAcl {
    <#
    .SYNOPSIS
        Gets the access control list (DACL) of a file or folder, including Microsoft Entra
        cloud-only SIDs that Windows cannot translate.
    .DESCRIPTION
        The Entra-friendly counterpart of Get-Acl. Reads only the DACL as SDDL and parses it with
        .NET's RawSecurityDescriptor, so no SID is translated to a name (Get-Acl's Access property
        fails or shows nothing useful for cloud-only SIDs) and nothing is reordered.

        Returns one EntraCloudAcl.Acl object per path:
          Path, ItemType, AreAccessRulesProtected, Sddl (the full DACL), Access (entries),
          AccessToString (one line per entry, for display).
        Each entry in Access has Sid, Type, AccessRights, AccessMask, AppliesTo, InheritanceFlags,
        PropagationFlags, IsInherited, IsEntraCloudSid and AceSddl.

        -Sid and -ExplicitOnly filter the Access list only; Sddl always holds the complete DACL, so
        piping the object to Set-EntraCloudAcl never drops entries.

        -ResolveNames adds IdentityType, DisplayName and UserPrincipalName to each entry via
        Microsoft Graph (Entra users and groups) or Windows (well-known SIDs). It is optional and
        best-effort: without a Graph connection, one warning is written and the ACL is still returned.
    .PARAMETER Path
        File or folder (local or UNC). Accepts pipeline input (for example Get-ChildItem output).
    .PARAMETER Sid
        Only include entries for these SIDs in Access.
    .PARAMETER ExplicitOnly
        Only include explicit (non-inherited) entries in Access.
    .PARAMETER ResolveNames
        Add IdentityType, DisplayName and UserPrincipalName to each entry.
    .EXAMPLE
        Get-EntraCloudAcl -Path '\\<smb-server-fqdn>\<share>\<folder>'
    .EXAMPLE
        (Get-EntraCloudAcl -Path '\\<smb-server-fqdn>\<share>\<folder>' -ResolveNames).Access |
            Format-Table DisplayName, IdentityType, Type, AccessRights, AppliesTo, IsInherited
    .EXAMPLE
        (Get-EntraCloudAcl -Path '\\<smb-server-fqdn>\<share>\<folder>').Sddl
    #>
    [CmdletBinding()]
    [OutputType('EntraCloudAcl.Acl')]
    param(
        [Parameter(Mandatory, Position = 0, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [Alias('FullName', 'LiteralPath')][string[]]$Path,
        [string[]]$Sid,
        [switch]$ExplicitOnly,
        [switch]$ResolveNames
    )
    begin {
        Assert-EntraWindows
        $graphWarned = $false
        $sidFilter = @($Sid | Where-Object { $_ } | ForEach-Object { $_.ToUpperInvariant() })
    }
    process {
        foreach ($p in $Path) {
            try {
                $item = Get-EntraFsItem -Path $p
                $sddl = Get-EntraDaclSddl -Item $item
            } catch {
                Write-Error -Message $_.Exception.Message -Category ReadError -TargetObject $p
                continue
            }
            Write-Verbose "DACL of '$($item.FullName)': $sddl"
            $isDir = $item -is [System.IO.DirectoryInfo]
            $entries = New-Object System.Collections.Generic.List[object]
            foreach ($ace in (ConvertFrom-EntraSddl -Sddl $sddl -Path $item.FullName -IsContainer $isDir)) {
                if ($ExplicitOnly -and $ace.IsInherited) { continue }
                if ($sidFilter.Count -and ($sidFilter -notcontains ([string]$ace.Sid).ToUpperInvariant())) { continue }
                if ($ResolveNames) {
                    $idType = $null; $name = $null; $upn = $null
                    if ($ace.Sid) {
                        try {
                            $r = Resolve-EntraCloudSid -Sid $ace.Sid -ErrorAction Stop
                            if ($r.Found) { $idType = $r.Type; $name = $r.DisplayName; $upn = $r.UserPrincipalName }
                            else { $idType = 'NotFound' }
                        } catch {
                            if (-not $graphWarned) {
                                Write-Warning "Name resolution unavailable: $($_.Exception.Message)"
                                $graphWarned = $true
                            }
                            $local = Resolve-EntraLocalSid -Sid $ace.Sid
                            if ($local) { $idType = $local.Type; $name = $local.DisplayName }
                        }
                    }
                    $ace.PSObject.TypeNames.Insert(0, 'EntraCloudAcl.AceResolved')
                    $ace | Add-Member -NotePropertyName IdentityType -NotePropertyValue $idType
                    $ace | Add-Member -NotePropertyName DisplayName -NotePropertyValue $name
                    $ace | Add-Member -NotePropertyName UserPrincipalName -NotePropertyValue $upn
                }
                $entries.Add($ace)
            }
            $lines = foreach ($e in $entries) {
                $who = $e.Sid
                if ($e.PSObject.Properties['DisplayName'] -and $e.DisplayName) { $who = "$($e.DisplayName) ($($e.Sid))" }
                $inh = if ($e.IsInherited) { ' [inherited]' } else { '' }
                "$who $($e.Type) $($e.AccessRights) ($($e.AppliesTo))$inh"
            }
            [pscustomobject][ordered]@{
                PSTypeName              = 'EntraCloudAcl.Acl'
                Path                    = $item.FullName
                ItemType                = $(if ($isDir) { 'Directory' } else { 'File' })
                AreAccessRulesProtected = (Test-EntraDaclProtected -Sddl $sddl)
                Sddl                    = $sddl
                Access                  = $entries.ToArray()
                AccessToString          = ($lines -join [Environment]::NewLine)
            }
        }
    }
}

function Set-EntraCloudAcl {
    <#
    .SYNOPSIS
        Writes a complete DACL to a file or folder from a Get-EntraCloudAcl object or an SDDL string.
    .DESCRIPTION
        The Entra-friendly counterpart of Set-Acl. Writes ONLY the DACL with
        SetSecurityDescriptorSddlForm + SetAccessControl; the owner, group and SACL are never
        written, and no SID is translated to a name.

        This REPLACES the item's explicit entries with the ones in the SDDL. The DACL's protection
        flag ('P' in D:P / D:PAI) is applied as given, so it can turn inheritance from the parent on
        or off; when that would change, the -WhatIf / confirmation message says so. Inherited
        entries in the SDDL are ignored by Windows and recalculated from the parent.

        Typical uses: copy an ACL between folders, restore a saved SDDL, or apply a reviewed SDDL.
        For single entries use Add-EntraCloudAce / Remove-EntraCloudAce instead.
    .PARAMETER Path
        Target file or folder. Defaults to the Path of the -AclObject.
    .PARAMETER AclObject
        An EntraCloudAcl.Acl object from Get-EntraCloudAcl (pipeline input). Its Sddl property (always
        the full DACL, even if Access was filtered) is written.
    .PARAMETER Sddl
        A DACL in SDDL form, e.g. 'D:PAI(A;OICI;FA;;;S-1-12-1-...)'. If owner/group/SACL parts are
        included they are ignored.
    .PARAMETER PassThru
        Output the resulting EntraCloudAcl.Acl.
    .EXAMPLE
        Get-EntraCloudAcl -Path '\\<smb-server-fqdn>\<share>\<template-folder>' | Set-EntraCloudAcl -Path '\\<smb-server-fqdn>\<share>\<new-folder>'
    .EXAMPLE
        $saved = (Get-EntraCloudAcl -Path '\\<smb-server-fqdn>\<share>\<folder>').Sddl
        # ...later...
        Set-EntraCloudAcl -Path '\\<smb-server-fqdn>\<share>\<folder>' -Sddl $saved
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High', DefaultParameterSetName = 'ByAclObject')]
    [OutputType('EntraCloudAcl.Acl')]
    param(
        [Parameter(Position = 0, ParameterSetName = 'ByAclObject')]
        [Parameter(Mandatory, Position = 0, ParameterSetName = 'BySddl')]
        [Alias('FullName', 'LiteralPath')][string[]]$Path,
        [Parameter(Mandatory, ValueFromPipeline, ParameterSetName = 'ByAclObject')]
        [PSTypeName('EntraCloudAcl.Acl')][object]$AclObject,
        [Parameter(Mandatory, ParameterSetName = 'BySddl')]
        [ValidateNotNullOrEmpty()][string]$Sddl,
        [switch]$PassThru
    )
    begin { Assert-EntraWindows }
    process {
        $newSddl = if ($PSCmdlet.ParameterSetName -eq 'BySddl') { $Sddl } else { $AclObject.Sddl }
        $targets = if ($Path) { $Path } elseif ($AclObject) { @($AclObject.Path) } else { @() }
        try {
            $newSddl = ConvertTo-EntraDaclOnlySddl -Sddl $newSddl
        } catch {
            Write-Error -Message $_.Exception.Message -Category InvalidArgument -TargetObject $newSddl
            return
        }
        foreach ($p in $targets) {
            try {
                $item = Get-EntraFsItem -Path $p
                $before = Get-EntraDaclSddl -Item $item
                Write-Verbose "Current DACL: $before"
                Write-Verbose "New DACL:     $newSddl"
                if ($before -eq $newSddl) {
                    Write-Verbose "'$($item.FullName)' already has this DACL; nothing to do."
                } else {
                    $wasProt = Test-EntraDaclProtected -Sddl $before
                    $nowProt = Test-EntraDaclProtected -Sddl $newSddl
                    $explicitCount = @(ConvertFrom-EntraSddl -Sddl $newSddl | Where-Object { -not $_.IsInherited }).Count
                    $action = "Replace the DACL with $explicitCount explicit entr$(if ($explicitCount -eq 1) { 'y' } else { 'ies' })"
                    if ($wasProt -ne $nowProt) {
                        $action += if ($nowProt) { ' and DISABLE inheritance from the parent' } else { ' and ENABLE inheritance from the parent' }
                    }
                    Write-Verbose "Planned change: $action"
                    if ($PSCmdlet.ShouldProcess($item.FullName, $action)) {
                        Write-EntraDaclSddl -Item $item -Sddl $newSddl
                        $after = Get-EntraDaclSddl -Item $item
                        $want = @(ConvertFrom-EntraSddl -Sddl $newSddl | Where-Object { -not $_.IsInherited } | ForEach-Object AceSddl)
                        $got  = @(ConvertFrom-EntraSddl -Sddl $after  | Where-Object { -not $_.IsInherited } | ForEach-Object AceSddl)
                        if (Compare-Object -ReferenceObject $want -DifferenceObject $got) {
                            Write-Warning "The DACL was written, but the explicit entries read back from '$($item.FullName)' differ from what was requested. Review with Get-EntraCloudAcl."
                        }
                    }
                }
                if ($PassThru) { Get-EntraCloudAcl -Path $item.FullName }
            } catch {
                Write-Error -Message $_.Exception.Message -Category WriteError -TargetObject $p
            }
        }
    }
}

function Add-EntraCloudAce {
    <#
    .SYNOPSIS
        Adds an NTFS ACE for a SID (Entra cloud-only user or group, or any other SID) without
        name translation.
    .DESCRIPTION
        Windows can't translate Entra cloud-only SIDs (S-1-12-1-...) to names, so File Explorer,
        icacls /grant <name> and Set-Acl with an NTAccount fail for them. Add-EntraCloudAce takes the
        SID (or looks it up from -GroupName / -UserPrincipalName through Microsoft Graph), adds the
        ACE with .NET's CommonSecurityDescriptor (canonical order, existing ACEs preserved, no
        duplicates), and writes the DACL back with SetSecurityDescriptorSddlForm.

        Only the DACL is written. Inheritance protection, owner and SACL are not changed.

        AccessRights: any FileSystemRights value or combination ('Modify', 'ReadAndExecute, Write',
        'ReadData, ReadAttributes, Synchronize'), or a hex mask ('0x1301BF'). Allow ACEs get
        SYNCHRONIZE added, as icacls and FileSystemAccessRule do.

        Inheritance: use -AppliesTo (the File Explorer "Applies to" choices), or the icacls-style
        -InheritanceFlags / -PropagationFlags pair for full control:
          (OI) ObjectInherit   (CI) ContainerInherit   (IO) InheritOnly   (NP) NoPropagateInherit
        Default: ThisFolderSubfoldersAndFiles = (OI)(CI). On files, inheritance flags are ignored.

        If an explicit ACE for the same SID, type and inheritance already grants the rights,
        nothing is written. Otherwise the rights are merged into it (use -Replace to overwrite
        all explicit ACEs of that type for the SID instead).
    .PARAMETER Path
        File or folder (local or UNC). Accepts pipeline input.
    .PARAMETER Sid
        Any valid SID: Entra cloud user/group (S-1-12-1-...), well-known (S-1-3-0 CREATOR OWNER,
        S-1-5-32-544 Administrators, ...) or domain SIDs.
    .PARAMETER GroupName
        Entra group display name, resolved to its SID through Microsoft Graph (exact match; error
        if ambiguous).
    .PARAMETER UserPrincipalName
        Entra user UPN, resolved to its SID through Microsoft Graph.
    .PARAMETER AccessRights
        FileSystemRights name(s), enum value, integer, or hex string.
    .PARAMETER Type
        Allow (default) or Deny.
    .PARAMETER AppliesTo
        ThisFolderSubfoldersAndFiles (default), ThisFolderAndSubfolders, ThisFolderAndFiles,
        ThisFolderOnly, SubfoldersAndFilesOnly, SubfoldersOnly, FilesOnly.
    .PARAMETER InheritanceFlags
        None, ContainerInherit, ObjectInherit, or 'ContainerInherit, ObjectInherit'.
    .PARAMETER PropagationFlags
        None, NoPropagateInherit, InheritOnly, or 'NoPropagateInherit, InheritOnly'.
    .PARAMETER Replace
        Remove the SID's existing explicit ACEs of the same Type before adding.
    .PARAMETER PassThru
        Output the resulting ACE objects for the SID.
    .EXAMPLE
        Add-EntraCloudAce -Path '\\<smb-server-fqdn>\<share>\<folder>' -Sid '<group-SID>' -AccessRights FullControl
        Same as the guide's (A;OICI;FA;;;<group-SID>).
    .EXAMPLE
        Add-EntraCloudAce -Path '\\<smb-server-fqdn>\<share>\<folder>' -GroupName '<group-name>' -AccessRights Modify -WhatIf
    .EXAMPLE
        Add-EntraCloudAce -Path '\\<smb-server-fqdn>\<share>\<folder>' -Sid 'S-1-3-0' -AccessRights FullControl -AppliesTo SubfoldersAndFilesOnly
        CREATOR OWNER, inherit-only: icacls "<path>" /grant *S-1-3-0:(OI)(CI)(IO)F
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium', DefaultParameterSetName = 'BySid')]
    [OutputType('EntraCloudAcl.Ace')]
    param(
        [Parameter(Mandatory, Position = 0, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [Alias('FullName', 'LiteralPath')][string[]]$Path,
        [Parameter(Mandatory, ParameterSetName = 'BySid')]
        [Alias('GroupSid', 'UserSid')][ValidateNotNullOrEmpty()][string]$Sid,
        [Parameter(Mandatory, ParameterSetName = 'ByGroupName')]
        [ValidateNotNullOrEmpty()][string]$GroupName,
        [Parameter(Mandatory, ParameterSetName = 'ByUpn')]
        [Alias('UPN')][ValidateNotNullOrEmpty()][string]$UserPrincipalName,
        [Parameter(Mandatory)]
        [Alias('Rights')][ValidateNotNull()]$AccessRights,
        [ValidateSet('Allow', 'Deny')][Alias('AccessType')][string]$Type = 'Allow',
        [ValidateSet('ThisFolderSubfoldersAndFiles', 'ThisFolderAndSubfolders', 'ThisFolderAndFiles', 'ThisFolderOnly', 'SubfoldersAndFilesOnly', 'SubfoldersOnly', 'FilesOnly')]
        [string]$AppliesTo,
        [System.Security.AccessControl.InheritanceFlags]$InheritanceFlags,
        [System.Security.AccessControl.PropagationFlags]$PropagationFlags,
        [switch]$Replace,
        [switch]$PassThru
    )
    begin {
        Assert-EntraWindows
        $ident = Resolve-EntraIdentityInput -Sid $Sid -GroupName $GroupName -UserPrincipalName $UserPrincipalName
        $mask = ConvertTo-EntraAccessMask -Rights $AccessRights -Type $Type
        $inhArgs = @{}
        if ($PSBoundParameters.ContainsKey('AppliesTo'))        { $inhArgs.AppliesTo = $AppliesTo }
        if ($PSBoundParameters.ContainsKey('InheritanceFlags')) { $inhArgs.InheritanceFlags = $InheritanceFlags.ToString() }
        if ($PSBoundParameters.ContainsKey('PropagationFlags')) { $inhArgs.PropagationFlags = $PropagationFlags.ToString() }
        $inh = Resolve-EntraInheritance @inhArgs
        $rightsText = ConvertTo-EntraRightsText -Mask $mask
        Write-Verbose ("Identity {0}; {1} {2} (mask 0x{3:X8}); InheritanceFlags={4}; PropagationFlags={5}" -f $ident.Label, $Type, $rightsText, $mask, $inh.InheritanceFlags, $inh.PropagationFlags)
    }
    process {
        foreach ($p in $Path) {
            try {
                $item = Get-EntraFsItem -Path $p
                $isDir = $item -is [System.IO.DirectoryInfo]
                $iFlags = $inh.InheritanceFlags; $pFlags = $inh.PropagationFlags
                if (-not $isDir -and ($iFlags -ne 'None' -or $pFlags -ne 'None')) {
                    Write-Verbose "'$($item.FullName)' is a file; inheritance flags don't apply and are ignored."
                    $iFlags = 'None'; $pFlags = 'None'
                }
                $before = Get-EntraDaclSddl -Item $item
                Write-Verbose "Current DACL: $before"
                $result = Get-EntraSddlWithAce -Sddl $before -Sid $ident.Sid -AccessMask $mask -Type $Type `
                    -InheritanceFlags $iFlags -PropagationFlags $pFlags -IsContainer $isDir -Replace:$Replace
                if (-not $result.Changed) {
                    Write-Verbose "No change for '$($item.FullName)': $($result.Reason)"
                } else {
                    Write-Verbose "New DACL: $($result.Sddl)"
                    $applies = Get-EntraAppliesToName -InheritanceFlags $iFlags -PropagationFlags $pFlags -IsContainer $isDir
                    $action = "Add $Type '$rightsText' ($applies) for $($ident.Label)"
                    if ($Replace) { $action = "Replace explicit $Type ACEs with '$rightsText' ($applies) for $($ident.Label)" }
                    if ($PSCmdlet.ShouldProcess($item.FullName, $action)) {
                        Write-EntraDaclSddl -Item $item -Sddl $result.Sddl
                        $after = Get-EntraDaclSddl -Item $item
                        $check = @(ConvertFrom-EntraSddl -Sddl $after -Path $item.FullName -IsContainer $isDir |
                            Where-Object { $_.Sid -eq $ident.Sid -and -not $_.IsInherited -and $_.Type -eq $Type })
                        if (-not $check) {
                            Write-Warning "The ACL was written but no explicit $Type ACE for $($ident.Sid) was found when re-reading '$($item.FullName)'. The server may not have accepted the entry."
                        } else {
                            Write-Verbose "Verified: $(($check | ForEach-Object AceSddl) -join ' ')"
                        }
                    }
                }
                if ($PassThru) {
                    (Get-EntraCloudAcl -Path $item.FullName -Sid $ident.Sid -ExplicitOnly).Access
                }
            } catch {
                Write-Error -Message $_.Exception.Message -Category WriteError -TargetObject $p
            }
        }
    }
}

function Remove-EntraCloudAce {
    <#
    .SYNOPSIS
        Removes the explicit ACEs for a SID from a file or folder, without name translation.
    .DESCRIPTION
        Removes every explicit (non-inherited) ACE for the SID, optionally only Allow or only Deny.
        Inherited ACEs can't be removed here; they come from a parent folder. Only the DACL is
        written.
    .PARAMETER Path
        File or folder (local or UNC). Accepts pipeline input.
    .PARAMETER Sid
        Any valid SID.
    .PARAMETER GroupName
        Entra group display name (resolved through Microsoft Graph).
    .PARAMETER UserPrincipalName
        Entra user UPN (resolved through Microsoft Graph).
    .PARAMETER Type
        All (default), Allow or Deny.
    .EXAMPLE
        Remove-EntraCloudAce -Path '\\<smb-server-fqdn>\<share>\<folder>' -Sid '<user-SID>'
    .EXAMPLE
        Remove-EntraCloudAce -Path '\\<smb-server-fqdn>\<share>\<folder>' -GroupName '<group-name>' -Type Deny -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium', DefaultParameterSetName = 'BySid')]
    param(
        [Parameter(Mandatory, Position = 0, ValueFromPipeline, ValueFromPipelineByPropertyName)]
        [Alias('FullName', 'LiteralPath')][string[]]$Path,
        [Parameter(Mandatory, ParameterSetName = 'BySid')]
        [Alias('GroupSid', 'UserSid')][ValidateNotNullOrEmpty()][string]$Sid,
        [Parameter(Mandatory, ParameterSetName = 'ByGroupName')]
        [ValidateNotNullOrEmpty()][string]$GroupName,
        [Parameter(Mandatory, ParameterSetName = 'ByUpn')]
        [Alias('UPN')][ValidateNotNullOrEmpty()][string]$UserPrincipalName,
        [ValidateSet('All', 'Allow', 'Deny')][Alias('AccessType')][string]$Type = 'All'
    )
    begin {
        Assert-EntraWindows
        $ident = Resolve-EntraIdentityInput -Sid $Sid -GroupName $GroupName -UserPrincipalName $UserPrincipalName
    }
    process {
        foreach ($p in $Path) {
            try {
                $item = Get-EntraFsItem -Path $p
                $isDir = $item -is [System.IO.DirectoryInfo]
                $before = Get-EntraDaclSddl -Item $item
                Write-Verbose "Current DACL: $before"
                $result = Get-EntraSddlWithoutAce -Sddl $before -Sid $ident.Sid -Type $Type -IsContainer $isDir
                if ($result.InheritedRemaining) {
                    Write-Warning "$($result.InheritedRemaining) inherited ACE(s) for $($ident.Label) on '$($item.FullName)' come from a parent folder and were not removed. Remove them on the parent."
                }
                if (-not $result.Removed) {
                    Write-Verbose "No explicit $Type ACE for $($ident.Label) on '$($item.FullName)'; nothing to remove."
                    continue
                }
                Write-Verbose "New DACL: $($result.Sddl)"
                $what = if ($Type -eq 'All') { 'explicit' } else { "explicit $Type" }
                if ($PSCmdlet.ShouldProcess($item.FullName, "Remove $($result.Removed) $what ACE(s) for $($ident.Label)")) {
                    Write-EntraDaclSddl -Item $item -Sddl $result.Sddl
                    Write-Verbose "Removed $($result.Removed) ACE(s) for $($ident.Sid) from '$($item.FullName)'."
                }
            } catch {
                Write-Error -Message $_.Exception.Message -Category WriteError -TargetObject $p
            }
        }
    }
}

#endregion

#region Formatting -----------------------------------------------------------------

Update-TypeData -TypeName 'EntraCloudAcl.Ace' -DefaultDisplayPropertySet Sid, Type, AccessRights, AppliesTo, IsInherited -Force
Update-TypeData -TypeName 'EntraCloudAcl.AceResolved' -DefaultDisplayPropertySet DisplayName, IdentityType, Sid, Type, AccessRights, AppliesTo, IsInherited -Force
Update-TypeData -TypeName 'EntraCloudAcl.Acl' -DefaultDisplayPropertySet Path, ItemType, AreAccessRulesProtected, Sddl, AccessToString -Force
Update-TypeData -TypeName 'EntraCloudAcl.Identity' -DefaultDisplayPropertySet Type, DisplayName, UserPrincipalName, Sid, Found -Force

#endregion

Export-ModuleMember -Function Get-EntraCloudAcl, Set-EntraCloudAcl, Add-EntraCloudAce, Remove-EntraCloudAce, Resolve-EntraCloudSid
