# EntraCloudAcl

> **Community module.** EntraCloudAcl is an independent community project. It isn't affiliated with or part of Microsoft's `Microsoft.Entra` PowerShell module.

PowerShell cmdlets for granting NTFS permissions to **Microsoft Entra cloud-only users and groups** on SMB shares, by SID, without Windows having to translate the SID to a name.

Windows can't translate Entra cloud-only SIDs (`S-1-12-1-…`) to names. So File Explorer's **Add** button, `icacls /grant <name>` and `Set-Acl` with an `NTAccount` all fail for these identities ("No mapping between account names and security IDs was done"). EntraCloudAcl writes the SID directly into the folder's DACL, the same way as the manual SDDL procedure, and adds friendly names from Microsoft Graph when you want them.

The method works on any SMB/NTFS path where the file server honors Entra cloud-only SIDs. The primary, tested scenario is **Azure NetApp Files SMB volumes with Microsoft Entra Kerberos**, used from an Entra-joined Windows 11 client.

> **Status: preview (0.1.1).** Tested end to end from a Windows 11 client against a real Azure NetApp Files SMB volume with Microsoft Entra Kerberos, including live Microsoft Graph name lookups. Validate in your own environment before production use. See [Tested on](#tested-on).

## Cmdlets

| Cmdlet | What it does |
|---|---|
| `Get-EntraCloudAcl` | Gets a file's or folder's DACL as an object, with every entry's SID, rights, inheritance and inherited flag. `-ResolveNames` adds display names. |
| `Set-EntraCloudAcl` | Writes a complete DACL from a `Get-EntraCloudAcl` object or an SDDL string. It writes only the DACL, never the owner. |
| `Add-EntraCloudAce` | Adds one access control entry (ACE) for a SID, Entra group name or user UPN. |
| `Remove-EntraCloudAce` | Removes the explicit ACEs for a SID, Entra group name or user UPN. |
| `Resolve-EntraCloudSid` | Resolves a SID to its Entra user or group, or a group name or UPN to its SID, through Microsoft Graph. This is optional. |

Every cmdlet that makes changes supports `-WhatIf`, `-Confirm` and `-Verbose`. See [Usage](#usage) for examples and sample output.

## Requirements

This is the complete list. Items marked **name lookups only** aren't needed if you always pass `-Sid`.

**Client and PowerShell**

- **Windows.** The cmdlets use Windows ACL APIs and refuse to run on Linux or macOS. Tested end to end on Windows 11.
- **PowerShell 7.2 or later (recommended),** or Windows PowerShell 5.1 (supported as of 0.1.1).
- **Script execution allowed** for the module, for example `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`. If you downloaded the files, run `Unblock-File` on them (see [Install](#install)).

**Access to the share**

- Run the cmdlets **as an account that has Change permissions (WRITE_DAC) or Full Control** on the target file or folder.
- Reach the share by the **SMB server FQDN** (for example `\\anf-smb.contoso.com\share`), not by IP address, so Windows requests a Kerberos ticket for it.

**Azure NetApp Files with Microsoft Entra Kerberos** (configured by an administrator; see the [ANF Entra Kerberos guide](https://learn.microsoft.com/azure/azure-netapp-files/configure-entra-kerberos-authentication-for-hybrid-cloud-identities))

- An SMB volume created with a Microsoft Entra ID connection on the NetApp account. While the feature is in preview, the subscription must have the `ANFEntraID` feature registered (`Register-AzProviderFeature -ProviderNamespace Microsoft.NetApp -FeatureName ANFEntraID`).
- Admin consent granted for the Entra application that ANF created for the volume.
- An **Entra-joined Windows client**, signed in interactively with the Entra account (`AzureAD\user@contoso.com`), configured as the guide describes:
  - Group Policy **Allow retrieving the cloud kerberos ticket during the logon** enabled.
  - **Define host name-to-Kerberos realm mappings** with `KERBEROS.MICROSOFTONLINE.COM` mapped to the SMB server FQDN.
  - **Network security: Allow PKU2U authentication requests to this computer to use online identities** enabled.
  - The SMB server FQDN resolving to the volume's IP address (DNS or a hosts-file entry).
- For **group** entries to take effect: the volume's application must have the `kerberosTicket` optional claim with `cloud_only_group_sids` (see [Configure optional group SID claims](https://learn.microsoft.com/entra/identity/authentication/configure-optional-group-claims-kerberos)). With `groupMembershipClaims` set to `ApplicationGroup`, assign the groups to the enterprise application, and make users direct members. User entries don't need this.

**Name lookups only** (`-ResolveNames`, `-GroupName`, `-UserPrincipalName`, `Resolve-EntraCloudSid`)

- **Az PowerShell: `Az.Accounts` 2.5.4 or later.** This is the tested path. `Get-AzAccessToken -ResourceTypeName MSGraph` was added in 2.5.4; current versions return the token as a `SecureString`, which the module handles.
- **Sign in with `Connect-AzAccount` before running the cmdlets,** to the tenant that owns the users and groups (`-TenantId` if your account has access to several tenants).
- **Read access to users and groups in Microsoft Graph.** The Az PowerShell token is a delegated token for the signed-in user, so lookups can read only what that user can read in the directory. See [Name resolution](#name-resolution-optional) for details.
- **Network access** from the client to `login.microsoftonline.com` (sign-in) and `graph.microsoft.com` (lookups).
- Alternatives to Az PowerShell, if you prefer: the Microsoft Graph PowerShell SDK (`Connect-MgGraph -Scopes 'Group.Read.All','User.Read.All'`) or the Azure CLI (`az login`). These haven't been tested end to end.

## Install

The module isn't published to the PowerShell Gallery yet. Copy the `EntraCloudAcl` folder into one of the folders in `$env:PSModulePath` (for example `Documents\PowerShell\Modules`), then run:

```powershell
Import-Module EntraCloudAcl
Get-Command -Module EntraCloudAcl
```

Or import it straight from where you saved it:

```powershell
Import-Module <path>\EntraCloudAcl\EntraCloudAcl.psd1
```

If the files were downloaded, you may need `Unblock-File -Path <path>\EntraCloudAcl\*` first. The PowerShell execution policy must allow the module to run (for example `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`).

For name lookups, also install `Az.Accounts` and sign in; see [Before you start](#before-you-start).

## Before you start

Checklist for each session, after the [Requirements](#requirements) are in place:

1. **Open PowerShell 7** (`pwsh`), or Windows PowerShell 5.1, on the Entra-joined client, signed in as the account that will change the ACLs.
2. **Connect to the share by its FQDN first** so Windows has an SMB session and a Kerberos ticket. For example, run `Get-ChildItem '\\anf-smb.contoso.com\share'` or open the path in File Explorer.
3. **For name lookups, sign in with Az PowerShell:**

```powershell
Install-Module Az.Accounts -MinimumVersion 2.5.4 -Scope CurrentUser   # once
Connect-AzAccount -TenantId '<tenant-id>'                            # each session; -TenantId is optional with one tenant
```

4. **Import the module:** `Import-Module EntraCloudAcl`.

If a `Connect-MgGraph` session is already open in the same PowerShell window, the module uses it before Az PowerShell (see [Name resolution](#name-resolution-optional)). ACL changes that use `-Sid` work without any Graph sign-in.

The examples below use obvious placeholders (`contoso.com`, `\\anf-smb.contoso.com\share\folder`, `Finance-Editors`, `user@contoso.com`, and sample `S-1-12-1-…` SIDs). They show the shape of the output, not data from a real tenant. A script with the same placeholders is in [`examples/Examples.ps1`](examples/Examples.ps1).

## Usage

### Get-EntraCloudAcl

Gets the item's DACL as an `EntraCloudAcl.Acl` object. The default view shows `Path`, `ItemType`, `AreAccessRulesProtected`, `Sddl` and `AccessToString`. The `Access` property holds the individual entries; `Sddl` is always the complete DACL, even if you filter `Access`.

```powershell
$folder = '\\anf-smb.contoso.com\share\folder'
Get-EntraCloudAcl -Path $folder
```

Example output:

```
Path                    : \\anf-smb.contoso.com\share\folder
ItemType                : Directory
AreAccessRulesProtected : True
Sddl                    : D:PAI(A;OICI;FA;;;S-1-12-1-1111111111-2222222222-3333333333-4444444444)
AccessToString          : S-1-12-1-1111111111-2222222222-3333333333-4444444444 Allow FullControl
                          (ThisFolderSubfoldersAndFiles)
```

Pipe `.Access` to `Format-Table` to list the entries. The default columns are `Sid`, `Type`, `AccessRights`, `AppliesTo` and `IsInherited`:

```powershell
(Get-EntraCloudAcl -Path $folder).Access | Format-Table Sid, Type, AccessRights, AppliesTo, IsInherited
```

Example output:

```
Sid                                                  Type  AccessRights AppliesTo                    IsInherited
---                                                  ----  ------------ ---------                    -----------
S-1-12-1-1111111111-2222222222-3333333333-4444444444 Allow FullControl  ThisFolderSubfoldersAndFiles       False
```

`-ResolveNames` adds `DisplayName`, `IdentityType` and `UserPrincipalName` to each entry, and `AccessToString` includes the name. This needs a Graph sign-in (see [Before you start](#before-you-start)). Without one, the cmdlet writes a single warning and still returns the ACL.

```powershell
Get-EntraCloudAcl -Path $folder -ResolveNames
```

Example output:

```
Path                    : \\anf-smb.contoso.com\share\folder
ItemType                : Directory
AreAccessRulesProtected : True
Sddl                    : D:PAI(A;OICI;FA;;;S-1-12-1-1111111111-2222222222-3333333333-4444444444)(A;OICI;0x1200a9;;;S-1-12-1-5555555555-6666666666-7777777777-8888888888)
AccessToString          : Finance-Editors (S-1-12-1-1111111111-2222222222-3333333333-4444444444) Allow FullControl
                          (ThisFolderSubfoldersAndFiles)
                          Alex Contoso (S-1-12-1-5555555555-6666666666-7777777777-8888888888) Allow ReadAndExecute
                          (ThisFolderSubfoldersAndFiles)
```

```powershell
(Get-EntraCloudAcl -Path $folder -ResolveNames).Access |
    Format-Table DisplayName, IdentityType, Type, AccessRights, AppliesTo, IsInherited
```

Example output:

```
DisplayName     IdentityType Type  AccessRights   AppliesTo                    IsInherited
-----------     ------------ ----  ------------   ---------                    -----------
Finance-Editors Group        Allow FullControl    ThisFolderSubfoldersAndFiles       False
Alex Contoso    User         Allow ReadAndExecute ThisFolderSubfoldersAndFiles       False
```

`-Verbose` prints the raw DACL and each Graph request. The provider name is `MgGraph`, `Az` or `AzCli`, depending on how you signed in. For a cloud SID the module tries the group filter first; a user SID continues on to the user filter.

```powershell
Get-EntraCloudAcl -Path $folder -ResolveNames -Verbose
```

Example output (verbose lines, then the same object as above):

```
VERBOSE: DACL of '\\anf-smb.contoso.com\share\folder': D:PAI(A;OICI;FA;;;S-1-12-1-1111111111-2222222222-3333333333-4444444444)(A;OICI;0x1200a9;;;S-1-12-1-5555555555-6666666666-7777777777-8888888888)
VERBOSE: Graph (Az): GET v1.0/groups?$filter=securityIdentifier eq 'S-1-12-1-1111111111-2222222222-3333333333-4444444444'&$count=true&$select=id,displayName,securityIdentifier,onPremisesSyncEnabled,securityEnabled
VERBOSE: Graph (Az): GET v1.0/groups?$filter=securityIdentifier eq 'S-1-12-1-5555555555-6666666666-7777777777-8888888888'&$count=true&$select=id,displayName,securityIdentifier,onPremisesSyncEnabled,securityEnabled
VERBOSE: Graph (Az): GET v1.0/users?$filter=securityIdentifier eq 'S-1-12-1-5555555555-6666666666-7777777777-8888888888'&$count=true&$select=id,displayName,userPrincipalName,securityIdentifier,onPremisesSyncEnabled
```

`-Sid` filters only the `Access` list (and therefore `AccessToString`). `Sddl` is unchanged. `-ExplicitOnly` hides inherited entries in `Access` the same way.

```powershell
Get-EntraCloudAcl -Path $folder -ResolveNames -Sid 'S-1-12-1-5555555555-6666666666-7777777777-8888888888'
```

Example output:

```
Path                    : \\anf-smb.contoso.com\share\folder
ItemType                : Directory
AreAccessRulesProtected : True
Sddl                    : D:PAI(A;OICI;FA;;;S-1-12-1-1111111111-2222222222-3333333333-4444444444)(A;OICI;0x1200a9;;;S-1-12-1-5555555555-6666666666-7777777777-8888888888)
AccessToString          : Alex Contoso (S-1-12-1-5555555555-6666666666-7777777777-8888888888) Allow ReadAndExecute
                          (ThisFolderSubfoldersAndFiles)
```

### Resolve-EntraCloudSid

Looks up a SID, an Entra group display name, or a user UPN in Microsoft Graph (or, for well-known SIDs, locally in Windows). The default view is `Type`, `DisplayName`, `UserPrincipalName`, `Sid` and `Found`. Results are cached for the session; use `-Force` to query again. Not-found SIDs return an object with `Found = $false` rather than an error.

```powershell
Resolve-EntraCloudSid -Sid 'S-1-12-1-1111111111-2222222222-3333333333-4444444444'
```

Example output:

```
Type              : Group
DisplayName       : Finance-Editors
UserPrincipalName :
Sid               : S-1-12-1-1111111111-2222222222-3333333333-4444444444
Found             : True
```

```powershell
Resolve-EntraCloudSid -GroupName 'Finance-Editors'
Resolve-EntraCloudSid -UserPrincipalName 'user@contoso.com'
```

Example output (`-UserPrincipalName`):

```
Type              : User
DisplayName       : Alex Contoso
UserPrincipalName : user@contoso.com
Sid               : S-1-12-1-5555555555-6666666666-7777777777-8888888888
Found             : True
```

You can also pipe entries from `Get-EntraCloudAcl`:

```powershell
(Get-EntraCloudAcl -Path $folder).Access | Where-Object IsEntraCloudSid | Resolve-EntraCloudSid
```

### Add-EntraCloudAce

Adds one access control entry. Identify the principal with `-Sid` (no Graph needed), or with `-GroupName` / `-UserPrincipalName` (Graph required). `-AccessRights` accepts names such as `FullControl`, `Modify` and `ReadAndExecute`; `-AppliesTo` defaults to `ThisFolderSubfoldersAndFiles` (the same as icacls `(OI)(CI)`). See [Rights and inheritance](#rights-and-inheritance) for the full lists.

The cmdlet writes nothing if an explicit ACE with the same SID, type and inheritance already grants those rights. Use `-Replace` to overwrite that SID's explicit ACEs of the same type (for example, to downgrade FullControl to Modify). Add `-PassThru` to output the resulting ACE objects.

Always start with `-WhatIf`:

```powershell
Add-EntraCloudAce -Path $folder -Sid 'S-1-12-1-1111111111-2222222222-3333333333-4444444444' -AccessRights FullControl -WhatIf
```

Example output:

```
What if: Performing the operation "Add Allow 'FullControl' (ThisFolderSubfoldersAndFiles) for S-1-12-1-1111111111-2222222222-3333333333-4444444444" on target "\\anf-smb.contoso.com\share\folder".
```

```powershell
Add-EntraCloudAce -Path $folder -Sid 'S-1-12-1-1111111111-2222222222-3333333333-4444444444' -AccessRights FullControl
Add-EntraCloudAce -Path $folder -GroupName 'Finance-Editors' -AccessRights Modify -WhatIf
Add-EntraCloudAce -Path $folder -UserPrincipalName 'user@contoso.com' -AccessRights ReadAndExecute -AppliesTo ThisFolderSubfoldersAndFiles
```

Example output (`-GroupName` with `-WhatIf`; the label includes the name after Graph resolves it):

```
What if: Performing the operation "Add Allow 'Modify' (ThisFolderSubfoldersAndFiles) for Finance-Editors (S-1-12-1-1111111111-2222222222-3333333333-4444444444)" on target "\\anf-smb.contoso.com\share\folder".
```

`-Verbose` shows the identity, the current and new DACL, and a verification line after a successful write:

```
VERBOSE: Identity S-1-12-1-1111111111-2222222222-3333333333-4444444444; Allow FullControl (mask 0x001F01FF); InheritanceFlags=ContainerInherit, ObjectInherit; PropagationFlags=None
VERBOSE: Current DACL: D:PAI(A;OICI;FA;;;BA)
VERBOSE: New DACL: D:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;S-1-12-1-1111111111-2222222222-3333333333-4444444444)
VERBOSE: Verified: (A;OICI;FA;;;S-1-12-1-1111111111-2222222222-3333333333-4444444444)
```

### Set-EntraCloudAcl

Replaces the item's DACL from a `Get-EntraCloudAcl` object or an SDDL string. It writes only the DACL, never the owner. Inherited entries in the input are ignored by Windows and recalculated from the parent. The protection flag in the SDDL (`D:P…`) is applied as given, so this can turn inheritance from the parent on or off; the `-WhatIf` message says so when that would happen. ConfirmImpact is High, so PowerShell prompts unless you also pass `-Confirm:$false` (or `-WhatIf`).

```powershell
Get-EntraCloudAcl -Path '\\anf-smb.contoso.com\share\template' |
    Set-EntraCloudAcl -Path '\\anf-smb.contoso.com\share\folder' -WhatIf
```

Example output:

```
What if: Performing the operation "Replace the DACL with 2 explicit entries" on target "\\anf-smb.contoso.com\share\folder".
```

If the source DACL is protected and the target currently inherits from its parent, the action text becomes `Replace the DACL with 2 explicit entries and DISABLE inheritance from the parent`.

To save and restore a DACL:

```powershell
(Get-EntraCloudAcl -Path $folder).Sddl | Set-Content -Path .\folder-dacl-backup.txt
Set-EntraCloudAcl -Path $folder -Sddl (Get-Content -Path .\folder-dacl-backup.txt -Raw).Trim() -WhatIf
```

Add `-PassThru` to return the resulting `EntraCloudAcl.Acl`. For a single entry, prefer `Add-EntraCloudAce` or `Remove-EntraCloudAce`.

### Remove-EntraCloudAce

Removes the explicit (non-inherited) ACEs for a SID, group name or UPN. Inherited entries come from a parent folder and are left in place, with a warning. `-Type` can be `All` (the default), `Allow` or `Deny`. There is no output unless you use `-Verbose` or a warning is written.

```powershell
Remove-EntraCloudAce -Path $folder -Sid 'S-1-12-1-5555555555-6666666666-7777777777-8888888888' -WhatIf
Remove-EntraCloudAce -Path $folder -GroupName 'Finance-Editors' -Type Allow -WhatIf
Remove-EntraCloudAce -Path $folder -UserPrincipalName 'user@contoso.com'
```

Example output:

```
What if: Performing the operation "Remove 1 explicit ACE(s) for S-1-12-1-5555555555-6666666666-7777777777-8888888888" on target "\\anf-smb.contoso.com\share\folder".
```

## Quick start: Azure NetApp Files

```powershell
$folder = '\\<smb-server-fqdn>\<volume-share>\<folder>'

# 1. Keep an administrator Full Control entry on the folder throughout (your recovery path).
#    icacls handles this step, because your admin account resolves normally:
icacls --% "\\<smb-server-fqdn>\<volume-share>\<folder>" /inheritance:r /grant AzureAD\<admin-username>:(OI)(CI)F

# 2. Grant the cloud-only group Full Control on this folder, its subfolders and files.
Add-EntraCloudAce -Path $folder -Sid '<group-SID>' -AccessRights FullControl -WhatIf
Add-EntraCloudAce -Path $folder -Sid '<group-SID>' -AccessRights FullControl

# 3. Check the result.
(Get-EntraCloudAcl -Path $folder).Access | Format-Table Sid, Type, AccessRights, AppliesTo, IsInherited
```

To find the group SID (Graph `securityIdentifier`), sign in with `Connect-AzAccount` and run `Resolve-EntraCloudSid -GroupName '<group-name>'`, or pass `-GroupName '<group-name>'` directly instead of `-Sid`. With the Azure CLI: `az ad group show --group "<group-name>" --query securityIdentifier -o tsv`.

Then **validate with a second, cloud-only test user** who is a member of the group and has no individual entry on the folder. That user signs in on an Entra-joined client, runs `klist purge`, and lists the folder and creates a file. Keep your administrator entry in place while you test. Don't test by removing your own access, and try the procedure on a non-production folder first.

## Identities: users, groups and other SIDs

Pick the identity with one of these parameters:

| Parameter | Use |
|---|---|
| `-Sid` | Any valid SID: Entra cloud users or groups (`S-1-12-1-…`), well-known SIDs (`S-1-3-0` CREATOR OWNER, `S-1-5-32-544` Administrators, `S-1-1-0` Everyone, …) or domain SIDs. No Graph needed. |
| `-GroupName` | An Entra group's exact display name, looked up in Graph. It fails if no group or more than one group matches; the error lists the matching SIDs so you can pass `-Sid`. |
| `-UserPrincipalName` | An Entra user's UPN, looked up in Graph. |

**Groups are recommended** because you can manage access by changing group membership instead of editing ACLs. **User entries work too.** For a cloud-only user, the server matches the user SID from the Kerberos ticket.

Which group types reach the Kerberos ticket, and how nested groups behave, depends on your Entra configuration, not on this module. With the recommended `ApplicationGroup` scope, nested groups are not included, so make users **direct members** of the group you grant. See the Entra group-claims references below.

## Rights and inheritance

`-AccessRights` accepts any [`FileSystemRights`](https://learn.microsoft.com/dotnet/api/system.security.accesscontrol.filesystemrights) value or combination (`FullControl`, `Modify`, `'ReadAndExecute, Write'`, `'ReadData, ReadAttributes'`, `'Delete, DeleteSubdirectoriesAndFiles'`, …), an integer, or a hex mask such as `'0x1301BF'`. As with icacls and `FileSystemAccessRule`, Allow entries include SYNCHRONIZE, and Deny entries leave it out unless the mask is FullControl.

You can set inheritance in either of two ways:

- `-AppliesTo` uses File Explorer's "Applies to" choices: `ThisFolderSubfoldersAndFiles` (the default), `ThisFolderAndSubfolders`, `ThisFolderAndFiles`, `ThisFolderOnly`, `SubfoldersAndFilesOnly`, `SubfoldersOnly` and `FilesOnly`.
- `-InheritanceFlags` and `-PropagationFlags` give full icacls-equivalent control.

On files, inheritance flags don't apply and are ignored.

### icacls → EntraCloudAcl mapping

| icacls | EntraCloudAcl |
|---|---|
| `(OI)` | `-InheritanceFlags ObjectInherit` |
| `(CI)` | `-InheritanceFlags ContainerInherit` |
| `(OI)(CI)` | `-InheritanceFlags 'ContainerInherit, ObjectInherit'` (default; `-AppliesTo ThisFolderSubfoldersAndFiles`) |
| `(IO)` | `-PropagationFlags InheritOnly` |
| `(NP)` | `-PropagationFlags NoPropagateInherit` |
| `(OI)(CI)(IO)` | `-AppliesTo SubfoldersAndFilesOnly` |
| `F` | `-AccessRights FullControl` (SDDL `FA`, `0x1F01FF`) |
| `M` | `-AccessRights Modify` (`0x1301BF`) |
| `RX` | `-AccessRights ReadAndExecute` (`0x1200A9`) |
| `R` | `-AccessRights Read` (SDDL `FR`, `0x120089`) |
| `W` | `-AccessRights Write` (`0x100116`) |
| `(D)`, `(WDAC)`, `(DE)` … special rights | `-AccessRights 'Delete'`, `'ChangePermissions'`, … (any `FileSystemRights` names) |
| `/deny` | `-Type Deny` |

Example: `icacls "<path>" /grant *S-1-3-0:(OI)(CI)(IO)F` becomes

```powershell
Add-EntraCloudAce -Path '<path>' -Sid 'S-1-3-0' -AccessRights FullControl -InheritanceFlags 'ContainerInherit, ObjectInherit' -PropagationFlags InheritOnly
```

## What this module does vs. native tools

EntraCloudAcl covers only what native tools can't do for Entra cloud-only SIDs. Keep using the native tools for everything else.

| Task | Use |
|---|---|
| Grant or deny an Entra cloud-only user or group | `Add-EntraCloudAce` |
| Remove an Entra cloud-only user's or group's entries | `Remove-EntraCloudAce` (icacls `/remove *<SID>` also works) |
| List entries with SIDs, rights and inheritance (plus names via Graph) | `Get-EntraCloudAcl` (`-ResolveNames`) |
| Copy or restore a whole DACL that contains cloud-only SIDs | `Get-EntraCloudAcl` \| `Set-EntraCloudAcl`, or `Set-EntraCloudAcl -Sddl` |
| Grant built-in or resolvable principals (Administrators, SYSTEM, your admin account) | icacls is fine (`Add-EntraCloudAce -Sid` also works) |
| Disable inheritance and copy inherited entries | `icacls "<path>" /inheritance:d` |
| Disable inheritance and drop inherited entries | `icacls "<path>" /inheritance:r` |
| Re-enable inheritance | `icacls "<path>" /inheritance:e` |
| Reset to inherited permissions | `icacls "<path>" /reset` (add `/t` for the tree) |
| Change the owner | `icacls "<path>" /setowner …` (not in scope for this module) |
| Apply recursively to existing children | Not needed for new files, which inherit. For existing items with explicit entries, pipe `Get-ChildItem -Recurse` into `Add-EntraCloudAce` |

`Set-EntraCloudAcl` applies the DACL's protection flag exactly as given in the SDDL (`D:P…`), so it can turn inheritance on or off as a side effect of writing a whole ACL. The `-WhatIf` and confirmation message tells you when that would happen. Otherwise the module never changes inheritance protection or the owner, and never resets permissions.

## Output objects

`Get-EntraCloudAcl` returns one **`EntraCloudAcl.Acl`** per path:

| Property | Meaning |
|---|---|
| `Path`, `ItemType` | Full path; `Directory` or `File` |
| `AreAccessRulesProtected` | `$true` when inheritance from the parent is disabled (`D:P…`) |
| `Sddl` | The complete DACL in SDDL form. It is never filtered. |
| `Access` | The entries (below), filtered by `-Sid` / `-ExplicitOnly` if you use them |
| `AccessToString` | One readable line per entry (shown by default) |

Each **`EntraCloudAcl.Ace`** in `Access` has:

- `Sid`, `Type` (Allow/Deny), `AccessRights`, `AccessMask`
- `AppliesTo`, `InheritanceFlags`, `PropagationFlags`
- `IsInherited`, `IsEntraCloudSid`, `AceSddl` (for example `(A;OICI;FA;;;S-1-12-1-…)`)

With `-ResolveNames`, each entry also gets `IdentityType` (User/Group/WellKnown/NotFound), `DisplayName` and `UserPrincipalName`.

```powershell
(Get-EntraCloudAcl -Path $folder -ResolveNames).Access |
    Format-Table DisplayName, IdentityType, Type, AccessRights, AppliesTo, IsInherited
```

`Add-EntraCloudAce -PassThru` returns the resulting `EntraCloudAcl.Ace` entries for the SID, and `Set-EntraCloudAcl -PassThru` returns the new `EntraCloudAcl.Acl`.

## How changes are written

1. The cmdlet reads **only the DACL** of the item (`GetAccessControl('Access')`). The owner, group and SACL are never read or written.
2. It loads the DACL into .NET's `CommonSecurityDescriptor` and adds or removes the entry with `DiscretionaryAcl.AddAccess` / `RemoveAccessSpecific`. These methods take a `SecurityIdentifier`, so **no SID is ever translated to a name**. Existing entries are preserved, and the ACL stays in **canonical order**: explicit Deny, then explicit Allow, then inherited.
3. It writes the result with `SetSecurityDescriptorSddlForm(…, 'Access')` + `SetAccessControl`. This is the same write path as the manual SDDL method, so the DACL you get is identical to appending `(A;OICI;FA;;;<group-SID>)` by hand. A unit test checks this.
4. It reads the DACL back and warns if the expected entry isn't there.

Duplicate handling: if an explicit entry with the same SID, type and inheritance already grants the requested rights, nothing is written. Otherwise the rights are merged into that entry. Use `-Replace` to swap a SID's explicit entries of that type for the new rights, for example to downgrade FullControl to Read.

If the existing DACL isn't in canonical order, the cmdlet stops and explains how to fix it rather than guessing.

Windows PowerShell 5.1 uses the `DirectoryInfo` / `FileInfo` `GetAccessControl` and `SetAccessControl` methods. PowerShell 7 uses `System.IO.FileSystemAclExtensions`. Files and folders are both supported.

## Name resolution (optional)

Name lookups never block ACL changes. Without a Graph connection, `-Sid` works as usual, `Get-EntraCloudAcl -ResolveNames` writes one warning and still returns the ACL, and `Resolve-EntraCloudSid` gives a clear "not connected" error.

**Connection order:** the module tries these in turn and uses the first one that works.

1. An existing Microsoft Graph PowerShell SDK session (`Connect-MgGraph`), used through `Invoke-MgGraphRequest`.
2. Az PowerShell (`Connect-AzAccount`), using `Get-AzAccessToken -ResourceTypeName MSGraph`.
3. The Azure CLI (`az login`), using `az account get-access-token --resource-type ms-graph`.

No Graph or Az module is required to install or use the ACL cmdlets. For name lookups, Az PowerShell (`Az.Accounts` 2.5.4 or later, then `Connect-AzAccount`) is the tested path; the other two are alternatives. A `Connect-MgGraph` session wins if one is open, because it is checked first.

**What the Az PowerShell token can read.** `Get-AzAccessToken` doesn't let you choose Graph scopes. The token is delegated: it can do only what the signed-in user can do, within the permissions Microsoft has authorized for the Azure PowerShell application. By default, [member users](https://learn.microsoft.com/entra/fundamentals/users-default-permissions) can enumerate users and groups and read all public user properties and all group properties, unless an administrator has restricted those defaults. Guest users generally can't enumerate the directory. If lookups return 403, or `securityIdentifier` comes back empty, sign in with an account that has directory read access, or use `Connect-MgGraph` with the scopes below (`User.Read.All` is required to read `securityIdentifier` when you request scopes yourself).

**Permissions (delegated), when you choose the scopes yourself** (`Connect-MgGraph`):

| Lookup | Least-privileged permission |
|---|---|
| Groups (SID → name, `-GroupName`) | `Group.Read.All` (`GroupMember.Read.All` may be enough, but this hasn't been verified) |
| Users (SID → name, `-UserPrincipalName`) | `User.Read.All`. `User.ReadBasic.All` isn't enough because `securityIdentifier` isn't part of the basic profile. |
| Both | `Directory.Read.All` covers both |

```powershell
Connect-MgGraph -Scopes 'Group.Read.All', 'User.Read.All'
```

**How SIDs are looked up:**

- **Users:** `GET /users?$filter=securityIdentifier eq '<SID>'`. Filtering users on this property is documented. If Graph rejects the filter (HTTP 400), the module uses the same object-ID fallback as for groups, and **uses the result only if the returned `securityIdentifier` matches exactly**.
- **Groups:** `GET /groups?$filter=securityIdentifier eq '<SID>'`, sent with `ConsistencyLevel: eventual` and `$count=true`. Microsoft's docs don't list `securityIdentifier` as filterable on groups. If Graph rejects the filter, the module falls back for display purposes only. It derives the object ID that an Entra cloud SID encodes, reads `/groups/{id}`, and **uses the result only if the returned `securityIdentifier` matches exactly**. You never need to convert IDs yourself.
- **Hybrid (synced) SIDs** (`S-1-5-21-…`): looked up through `onPremisesSecurityIdentifier`, which supports filtering.
- **Well-known SIDs:** translated locally by Windows.

Results, including "not found", are cached for the PowerShell session. Use `Resolve-EntraCloudSid -Force` to refresh.

## Troubleshooting

| Symptom | What to do |
|---|---|
| "Access denied trying to change the ACL" | The signed-in account needs Change permissions or Full Control on the item. Check that you're connected to the share as that account. |
| "The existing DACL is not in canonical order" | Open **Security** in File Explorer and accept the reorder prompt, or rebuild the ACL with icacls, then retry. |
| Warning: "no explicit … ACE was found when re-reading" | The server didn't keep the entry. Check that the share is configured for Entra Kerberos, and review the result with `Get-EntraCloudAcl`. |
| Entry is present, but the user is still denied | Check the Entra configuration: the `kerberosTicket` optional claim with `cloud_only_group_sids`, `groupMembershipClaims`, group assignment to the enterprise app for `ApplicationGroup`, and direct membership. Confirm the SID matches the group's `securityIdentifier`. Then have the user sign out and back in and run `klist purge`. |
| `-GroupName` matches several groups | Pass `-Sid` with the SID from the error message. |
| "No Microsoft Graph connection found" | Run `Connect-AzAccount` (install `Az.Accounts` first if needed), or `Connect-MgGraph -Scopes 'Group.Read.All','User.Read.All'` or `az login`. Or use `-Sid`. |
| `-Verbose` shows "Az PowerShell is signed in but could not get a Microsoft Graph token" | Update Az PowerShell: `Update-Module Az.Accounts` (2.5.4 or later is needed for `-ResourceTypeName MSGraph`). Check `Get-AzContext` shows the right tenant; if not, run `Connect-AzAccount -TenantId '<tenant-id>'`. |
| Names don't resolve, or lookups return 403 | The signed-in account can't read users or groups in the tenant. See [Name resolution](#name-resolution-optional). |
| Access to the share fails, or Windows prompts for credentials | Use the SMB server FQDN, not an IP address. Check the Entra-joined client settings in [Requirements](#requirements), sign out and back in, and run `klist purge`. |
| File Explorer shows the group as a raw SID with a question mark | This is expected for cloud-only SIDs. Make further changes with these cmdlets rather than the Security dialog. |

## Tested on

- **Unit tests (Pester 5, 51 tests):** the ACL logic, cmdlet behavior with mocked file I/O, and Graph lookups with mocked responses. They ran in PowerShell 7.4.6 using the Windows implementation of `System.Security.AccessControl`, under a Windows-compatibility layer on Linux. The platform-neutral subset also passes on PowerShell 7.4 for Linux.
- **PSScriptAnalyzer:** no findings in the module.
- **End to end:** a Windows 11 client in PowerShell 7 against a real Azure NetApp Files SMB volume with Microsoft Entra Kerberos, reading and changing ACLs for Entra cloud-only identities, with `-ResolveNames` using live Microsoft Graph lookups (signed in with Az PowerShell).
- **Not yet verified end to end:** the Windows PowerShell 5.1 fix in 0.1.1, and Graph sign-in through `Connect-MgGraph` or the Azure CLI. Validate in your environment before production use.

## References

- [Configure Microsoft Entra Kerberos authentication with Azure NetApp Files](https://learn.microsoft.com/azure/azure-netapp-files/configure-entra-kerberos-authentication-for-hybrid-cloud-identities)
- [Configure optional group SID claims for Microsoft Entra Kerberos tickets](https://learn.microsoft.com/entra/identity/authentication/configure-optional-group-claims-kerberos)
- [Configure group claims for applications by using Microsoft Entra ID](https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-fed-group-claims)
- [Security Descriptor String Format](https://learn.microsoft.com/windows/win32/secauthz/security-descriptor-string-format)
- [ACE Strings](https://learn.microsoft.com/windows/win32/secauthz/ace-strings)
- [ObjectSecurity.SetSecurityDescriptorSddlForm](https://learn.microsoft.com/dotnet/api/system.security.accesscontrol.objectsecurity.setsecuritydescriptorsddlform)
- [CommonSecurityDescriptor](https://learn.microsoft.com/dotnet/api/system.security.accesscontrol.commonsecuritydescriptor)
- [Microsoft Graph: user resource (`securityIdentifier`)](https://learn.microsoft.com/graph/api/resources/user) · [group resource](https://learn.microsoft.com/graph/api/resources/group) · [Advanced query capabilities](https://learn.microsoft.com/graph/aad-advanced-queries)

## Changelog

### 0.1.1

- Windows PowerShell 5.1: compare ACE flags as integers so `Get-EntraCloudAcl` no longer throws "Specified cast is not valid".
- `-ResolveNames`: if Graph returns 400 for `users?$filter=securityIdentifier`, fall back to the object-ID lookup (the same approach already used for groups).

### 0.1.0

- Initial preview release.

## License

MIT. See [LICENSE](LICENSE).
