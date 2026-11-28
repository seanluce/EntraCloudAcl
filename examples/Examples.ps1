<#
    EntraCloudAcl examples. Replace the <placeholders> before running.
    Primary scenario: Azure NetApp Files (ANF) SMB volume with Microsoft Entra Kerberos,
    from an Entra-joined Windows 11 client, signed in as an account with Full Control on the folder.
    Every changing command supports -WhatIf; run it with -WhatIf first.
#>

Import-Module EntraCloudAcl     # or: Import-Module <path>\EntraCloudAcl\EntraCloudAcl.psd1

$folder = '\\<smb-server-fqdn>\<volume-share>\<folder>'

# --- 1. Grant an Entra cloud-only group Full Control (same as SDDL (A;OICI;FA;;;<group-SID>)) ---
Add-EntraCloudAce -Path $folder -Sid '<group-SID>' -AccessRights FullControl -WhatIf
Add-EntraCloudAce -Path $folder -Sid '<group-SID>' -AccessRights FullControl

# --- 2. Same thing by group name (needs a Microsoft Graph connection; see README) ---
Connect-MgGraph -Scopes 'Group.Read.All', 'User.Read.All'
Add-EntraCloudAce -Path $folder -GroupName '<group-name>' -AccessRights Modify

# --- 3. Read-only for a single cloud-only user (groups are easier to manage, but users work) ---
Add-EntraCloudAce -Path $folder -UserPrincipalName '<user>@<domain>' -AccessRights ReadAndExecute

# --- 4. See who has access, with names when Graph is available ---
(Get-EntraCloudAcl -Path $folder -ResolveNames).Access |
    Format-Table DisplayName, IdentityType, Type, AccessRights, AppliesTo, IsInherited -AutoSize

# The raw DACL, for support cases or to save a backup
(Get-EntraCloudAcl -Path $folder).Sddl | Set-Content -Path .\folder-dacl-backup.txt

# --- 5. Change a group's rights from FullControl down to Modify ---
Add-EntraCloudAce -Path $folder -Sid '<group-SID>' -AccessRights Modify -Replace

# --- 6. icacls-style inheritance: subfolders only, not this folder, one level  (CI)(IO)(NP) ---
Add-EntraCloudAce -Path $folder -Sid '<group-SID>' -AccessRights ReadAndExecute `
    -InheritanceFlags ContainerInherit -PropagationFlags 'InheritOnly, NoPropagateInherit'

# --- 7. Explicit deny of delete for a group (deny entries are placed first automatically) ---
Add-EntraCloudAce -Path $folder -Sid '<group-SID>' -AccessRights 'Delete, DeleteSubdirectoriesAndFiles' -Type Deny

# --- 8. Remove a group's or user's explicit entries ---
Remove-EntraCloudAce -Path $folder -Sid '<user-SID>' -WhatIf
Remove-EntraCloudAce -Path $folder -Sid '<group-SID>' -Type Deny

# --- 9. Copy a folder's complete DACL to another folder (only the DACL; owner untouched) ---
Get-EntraCloudAcl -Path '\\<smb-server-fqdn>\<volume-share>\<template-folder>' |
    Set-EntraCloudAcl -Path '\\<smb-server-fqdn>\<volume-share>\<new-folder>' -WhatIf

# --- 10. Restore the DACL saved in step 4 ---
Set-EntraCloudAcl -Path $folder -Sddl (Get-Content -Path .\folder-dacl-backup.txt -Raw).Trim()

# --- 11. Look up SIDs and names ---
Resolve-EntraCloudSid -Sid '<group-SID>'
Resolve-EntraCloudSid -GroupName '<group-name>'
Resolve-EntraCloudSid -UserPrincipalName '<user>@<domain>'
(Get-EntraCloudAcl -Path $folder).Access | Where-Object IsEntraCloudSid | Resolve-EntraCloudSid

# --- 12. Add the same group to several folders ---
Get-ChildItem -Path '\\<smb-server-fqdn>\<volume-share>' -Directory |
    Add-EntraCloudAce -Sid '<group-SID>' -AccessRights Modify -WhatIf
