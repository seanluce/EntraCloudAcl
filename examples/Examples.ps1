<#
    EntraCloudAcl examples. The names, paths and SIDs below are placeholders
    (contoso.com / Finance-Editors / sample S-1-12-1-… values). Replace them
    with yours before running. Sample output for these commands is in the README
    (Before you start and Usage).

    Primary scenario: Azure NetApp Files (ANF) SMB volume with Microsoft Entra Kerberos,
    from an Entra-joined Windows 11 client, signed in as an account with Full Control on the folder.
    Every changing command supports -WhatIf; run it with -WhatIf first.

    PowerShell 7 is recommended (Windows PowerShell 5.1 is supported as of 0.1.1).
    Connect to the share first so Windows has an SMB session. Graph sign-in is
    needed only for name lookups.
#>

Import-Module EntraCloudAcl     # or: Import-Module <path>\EntraCloudAcl\EntraCloudAcl.psd1

# Optional, only for -ResolveNames, -GroupName, -UserPrincipalName, and Resolve-EntraCloudSid:
# Connect-MgGraph -Scopes 'Group.Read.All', 'User.Read.All'
# Connect-AzAccount
# az login

$folder   = '\\anf-smb.contoso.com\share\folder'
$template = '\\anf-smb.contoso.com\share\template'
$groupSid = 'S-1-12-1-1111111111-2222222222-3333333333-4444444444'
$userSid  = 'S-1-12-1-5555555555-6666666666-7777777777-8888888888'

# Browse or list the share first so the SMB session exists:
# Get-ChildItem '\\anf-smb.contoso.com\share'

# --- 1. Grant an Entra cloud-only group Full Control (same as SDDL (A;OICI;FA;;;<group-SID>)) ---
Add-EntraCloudAce -Path $folder -Sid $groupSid -AccessRights FullControl -WhatIf
Add-EntraCloudAce -Path $folder -Sid $groupSid -AccessRights FullControl

# --- 2. Same thing by group name (needs a Microsoft Graph connection; see README) ---
Add-EntraCloudAce -Path $folder -GroupName 'Finance-Editors' -AccessRights Modify -WhatIf
Add-EntraCloudAce -Path $folder -GroupName 'Finance-Editors' -AccessRights Modify

# --- 3. Read-only for a single cloud-only user (groups are easier to manage, but users work) ---
Add-EntraCloudAce -Path $folder -UserPrincipalName 'user@contoso.com' -AccessRights ReadAndExecute -AppliesTo ThisFolderSubfoldersAndFiles

# --- 4. See who has access, with names when Graph is available ---
Get-EntraCloudAcl -Path $folder
Get-EntraCloudAcl -Path $folder -ResolveNames -Verbose
(Get-EntraCloudAcl -Path $folder -ResolveNames).Access |
    Format-Table DisplayName, IdentityType, Type, AccessRights, AppliesTo, IsInherited -AutoSize
Get-EntraCloudAcl -Path $folder -ResolveNames -Sid $userSid

# The raw DACL, for support cases or to save a backup
(Get-EntraCloudAcl -Path $folder).Sddl | Set-Content -Path .\folder-dacl-backup.txt

# --- 5. Change a group's rights from FullControl down to Modify ---
Add-EntraCloudAce -Path $folder -Sid $groupSid -AccessRights Modify -Replace

# --- 6. icacls-style inheritance: subfolders only, not this folder, one level  (CI)(IO)(NP) ---
Add-EntraCloudAce -Path $folder -Sid $groupSid -AccessRights ReadAndExecute `
    -InheritanceFlags ContainerInherit -PropagationFlags 'InheritOnly, NoPropagateInherit'

# --- 7. Explicit deny of delete for a group (deny entries are placed first automatically) ---
Add-EntraCloudAce -Path $folder -Sid $groupSid -AccessRights 'Delete, DeleteSubdirectoriesAndFiles' -Type Deny

# --- 8. Remove a group's or user's explicit entries ---
Remove-EntraCloudAce -Path $folder -Sid $userSid -WhatIf
Remove-EntraCloudAce -Path $folder -GroupName 'Finance-Editors' -Type Allow -WhatIf
Remove-EntraCloudAce -Path $folder -UserPrincipalName 'user@contoso.com'
Remove-EntraCloudAce -Path $folder -Sid $groupSid -Type Deny

# --- 9. Copy a folder's complete DACL to another folder (only the DACL; owner untouched) ---
Get-EntraCloudAcl -Path $template | Set-EntraCloudAcl -Path $folder -WhatIf

# --- 10. Restore the DACL saved in step 4 ---
Set-EntraCloudAcl -Path $folder -Sddl (Get-Content -Path .\folder-dacl-backup.txt -Raw).Trim()

# --- 11. Look up SIDs and names ---
Resolve-EntraCloudSid -Sid $groupSid
Resolve-EntraCloudSid -GroupName 'Finance-Editors'
Resolve-EntraCloudSid -UserPrincipalName 'user@contoso.com'
(Get-EntraCloudAcl -Path $folder).Access | Where-Object IsEntraCloudSid | Resolve-EntraCloudSid

# --- 12. Add the same group to several folders ---
Get-ChildItem -Path '\\anf-smb.contoso.com\share' -Directory |
    Add-EntraCloudAce -Sid $groupSid -AccessRights Modify -WhatIf
