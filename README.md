# EntraCloudAcl

> **Community module.** EntraCloudAcl is an independent community project. It isn't affiliated with or part of Microsoft's `Microsoft.Entra` PowerShell module.

PowerShell cmdlets for granting NTFS permissions to **Microsoft Entra cloud-only users and groups** on SMB shares, by SID, without Windows having to translate the SID to a name.

Windows can't translate Entra cloud-only SIDs (`S-1-12-1-…`) to names. So File Explorer's **Add** button, `icacls /grant <name>` and `Set-Acl` with an `NTAccount` all fail for these identities ("No mapping between account names and security IDs was done"). EntraCloudAcl writes the SID directly into the folder's DACL, the same way as the manual SDDL procedure, and adds friendly names from Microsoft Graph when you want them.

The method works on any SMB/NTFS path where the file server honors Entra cloud-only SIDs. The primary, tested scenario is **Azure NetApp Files SMB volumes with Microsoft Entra Kerberos**, used from an Entra-joined Windows 11 client.

> **Status: preview (0.1.1).** The ACL logic was unit-tested against the Windows implementation of .NET's security classes. It has **not yet been tested end to end on a Windows client against an Azure NetApp Files volume**. See [Tested on](#tested-on).

## Cmdlets

| Cmdlet | What it does |
|---|---|
| `Get-EntraCloudAcl` | Gets a file's or folder's DACL as an object, with every entry's SID, rights, inheritance and inherited flag. `-ResolveNames` adds display names. |
| `Set-EntraCloudAcl` | Writes a complete DACL from a `Get-EntraCloudAcl` object or an SDDL string. It writes only the DACL, never the owner. |
| `Add-EntraCloudAce` | Adds one access control entry (ACE) for a SID, Entra group name or user UPN. |
| `Remove-EntraCloudAce` | Removes the explicit ACEs for a SID, Entra group name or user UPN. |
| `Resolve-EntraCloudSid` | Resolves a SID to its Entra user or group, or a group name or UPN to its SID, through Microsoft Graph. This is optional. |

Every cmdlet that makes changes supports `-WhatIf`, `-Confirm` and `-Verbose`.

## Requirements

- Windows, with Windows PowerShell 5.1 or PowerShell 7.2 or later. The cmdlets use Windows ACL APIs.
- The signed-in account needs **Change permissions** (WRITE_DAC) or Full Control on the target item.
- For Azure NetApp Files: an SMB volume configured for Entra Kerberos, with cloud-only group SIDs included in the Kerberos service ticket (the `kerberosTicket` optional claim with `cloud_only_group_sids`). Follow the ANF Entra Kerberos documentation.
- **Optional**, only for name lookups: a Microsoft Graph connection through the Microsoft Graph PowerShell SDK, Az PowerShell or the Azure CLI. See [Name resolution](#name-resolution-optional).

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

If the files were downloaded, you may need `Unblock-File -Path <path>\EntraCloudAcl\*` first.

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

To find the group SID (Graph `securityIdentifier`): `az ad group show --group "<group-name>" --query securityIdentifier -o tsv`. If you're connected to Graph, you can also pass `-GroupName '<group-name>'` instead of `-Sid`.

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

No Graph or Az module is required to install or use the ACL cmdlets.

**Permissions (delegated):**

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
| "No Microsoft Graph connection found" | Run `Connect-MgGraph -Scopes 'Group.Read.All','User.Read.All'`, `Connect-AzAccount` or `az login`, or use `-Sid`. |
| File Explorer shows the group as a raw SID with a question mark | This is expected for cloud-only SIDs. Make further changes with these cmdlets rather than the Security dialog. |

## Tested on

- **Unit tests (Pester 5, 51 tests):** the ACL logic, cmdlet behavior with mocked file I/O, and Graph lookups with mocked responses. They ran in PowerShell 7.4.6 using the Windows implementation of `System.Security.AccessControl`, under a Windows-compatibility layer on Linux. The platform-neutral subset also passes on PowerShell 7.4 for Linux.
- **PSScriptAnalyzer:** no findings in the module.
- **Not yet tested:** Windows PowerShell 5.1, a real Windows client, Azure NetApp Files end to end, and live Microsoft Graph calls. Validate in your environment before production use.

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
