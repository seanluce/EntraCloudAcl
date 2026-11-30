#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
<#
    Unit tests for EntraCloudAcl. No file share or Graph tenant is needed:
    file-system and Graph calls are mocked. Tests tagged 'WindowsApi' need the
    Windows implementation of System.Security.AccessControl (Windows, PowerShell 5.1 or 7+).
    Run:  Invoke-Pester -Path ./tests -Output Detailed
#>

BeforeAll {
    $modulePath = Join-Path $PSScriptRoot '..\EntraCloudAcl\EntraCloudAcl.psd1'
    Import-Module $modulePath -Force
}

AfterAll { Remove-Module EntraCloudAcl -ErrorAction SilentlyContinue }

Describe 'Pure helpers' {
    It 'validates SID strings' {
        InModuleScope EntraCloudAcl {
            Test-EntraSidFormat -Sid 'S-1-12-1-1-2-3-4' | Should -BeTrue
            Test-EntraSidFormat -Sid 'S-1-3-0'          | Should -BeTrue
            Test-EntraSidFormat -Sid 'S-1-5-32-544'     | Should -BeTrue
            Test-EntraSidFormat -Sid 'not-a-sid'        | Should -BeFalse
            Test-EntraSidFormat -Sid 'S-1-'             | Should -BeFalse
            Test-EntraSidFormat -Sid ''                 | Should -BeFalse
        }
    }
    It 'recognizes Entra cloud SIDs' {
        InModuleScope EntraCloudAcl {
            Test-EntraCloudSid -Sid 'S-1-12-1-1-2-3-4'      | Should -BeTrue
            Test-EntraCloudSid -Sid 'S-1-5-21-1-2-3-500'    | Should -BeFalse
            Test-EntraCloudSid -Sid 'S-1-12-1-1-2-3'        | Should -BeFalse
        }
    }
    It 'derives the object ID from a cloud SID (display fallback only)' {
        InModuleScope EntraCloudAcl {
            $g = [guid]'0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9'
            $b = $g.ToByteArray()
            $rids = 0, 4, 8, 12 | ForEach-Object { [BitConverter]::ToUInt32($b, $_) }
            $sid = 'S-1-12-1-' + ($rids -join '-')
            ConvertTo-EntraObjectIdFromSid -Sid $sid | Should -Be $g
            ConvertTo-EntraObjectIdFromSid -Sid 'S-1-5-32-544' | Should -BeNullOrEmpty
        }
    }
    It 'maps AppliesTo presets to icacls-equivalent flags' -TestCases @(
        @{ A = 'ThisFolderSubfoldersAndFiles'; I = 'ContainerInherit, ObjectInherit'; P = 'None' }        # (OI)(CI)
        @{ A = 'ThisFolderAndSubfolders';      I = 'ContainerInherit';                P = 'None' }        # (CI)
        @{ A = 'ThisFolderAndFiles';           I = 'ObjectInherit';                   P = 'None' }        # (OI)
        @{ A = 'ThisFolderOnly';               I = 'None';                            P = 'None' }
        @{ A = 'SubfoldersAndFilesOnly';       I = 'ContainerInherit, ObjectInherit'; P = 'InheritOnly' } # (OI)(CI)(IO)
        @{ A = 'SubfoldersOnly';               I = 'ContainerInherit';                P = 'InheritOnly' } # (CI)(IO)
        @{ A = 'FilesOnly';                    I = 'ObjectInherit';                   P = 'InheritOnly' } # (OI)(IO)
    ) {
        param($A, $I, $P)
        InModuleScope EntraCloudAcl -Parameters @{ A = $A; I = $I; P = $P } {
            param($A, $I, $P)
            $r = Resolve-EntraInheritance -AppliesTo $A
            $r.InheritanceFlags | Should -Be $I
            $r.PropagationFlags | Should -Be $P
            Get-EntraAppliesToName -InheritanceFlags $I -PropagationFlags $P | Should -Be $A
        }
    }
    It 'defaults to (OI)(CI) and rejects conflicting or meaningless input' {
        InModuleScope EntraCloudAcl {
            (Resolve-EntraInheritance).InheritanceFlags | Should -Be 'ContainerInherit, ObjectInherit'
            { Resolve-EntraInheritance -AppliesTo ThisFolderOnly -InheritanceFlags ObjectInherit } | Should -Throw '*not both*'
            { Resolve-EntraInheritance -PropagationFlags InheritOnly } | Should -Throw '*no effect*'
            $np = Resolve-EntraInheritance -InheritanceFlags 'ContainerInherit, ObjectInherit' -PropagationFlags NoPropagateInherit
            $np.PropagationFlags | Should -Be 'NoPropagateInherit'
            Get-EntraAppliesToName -InheritanceFlags $np.InheritanceFlags -PropagationFlags $np.PropagationFlags | Should -Be 'ThisFolderSubfoldersAndFiles (NoPropagate)'
        }
    }
    It 'builds the same masks as icacls F/M/RX/R/W' -TestCases @(
        @{ R = 'FullControl';    M = 0x001F01FF }  # F  = FA
        @{ R = 'Modify';         M = 0x001301BF }  # M
        @{ R = 'ReadAndExecute'; M = 0x001200A9 }  # RX
        @{ R = 'Read';           M = 0x00120089 }  # R  = FR
        @{ R = 'Write';          M = 0x00100116 }  # W
    ) {
        param($R, $M)
        InModuleScope EntraCloudAcl -Parameters @{ R = $R; M = $M } {
            param($R, $M)
            ConvertTo-EntraAccessMask -Rights $R | Should -Be $M
        }
    }
    It 'accepts combinations, special rights, integers and hex' {
        InModuleScope EntraCloudAcl {
            ConvertTo-EntraAccessMask -Rights 'ReadAndExecute, Write' | Should -Be 0x001201BF
            ConvertTo-EntraAccessMask -Rights @('ReadData', 'ReadAttributes') | Should -Be 0x00100081
            ConvertTo-EntraAccessMask -Rights 'DeleteSubdirectoriesAndFiles' | Should -Be 0x00100040
            ConvertTo-EntraAccessMask -Rights 0x1301BF | Should -Be 0x001301BF
            ConvertTo-EntraAccessMask -Rights '0x1200a9' | Should -Be 0x001200A9
        }
    }
    It 'drops SYNCHRONIZE on Deny unless FullControl (matches FileSystemAccessRule)' {
        InModuleScope EntraCloudAcl {
            ConvertTo-EntraAccessMask -Rights Write -Type Deny       | Should -Be 0x00000116
            ConvertTo-EntraAccessMask -Rights FullControl -Type Deny | Should -Be 0x001F01FF
        }
    }
    It 'renders rights text' {
        InModuleScope EntraCloudAcl {
            ConvertTo-EntraRightsText -Mask 0x001F01FF | Should -Be 'FullControl'
            ConvertTo-EntraRightsText -Mask 0x001301BF | Should -Be 'Modify'
            ConvertTo-EntraRightsText -Mask 0x10000000 | Should -Be 'GenericAll'
            ConvertTo-EntraRightsText -Mask 0x00100000 | Should -Be 'Synchronize'
        }
    }
}

Describe 'Security descriptor logic' -Tag 'WindowsApi' {
    BeforeAll {
        $script:admin = 'S-1-12-1-1111111111-2222222222-3333333333-4444444444'.Replace('4444444444', '444444444')
        $script:grp   = 'S-1-12-1-100-200-300-400'
        $script:start = "D:PAI(A;OICI;FA;;;$admin)"
    }
    It 'produces the same DACL as the manual SDDL append for an (A;OICI;FA) group entry' {
        InModuleScope EntraCloudAcl -Parameters @{ start = $start; grp = $grp } {
            param($start, $grp)
            $manual = [System.Security.AccessControl.CommonSecurityDescriptor]::new($true, $false, $start + "(A;OICI;FA;;;$grp)").GetSddlForm('Access')
            $mask = ConvertTo-EntraAccessMask -Rights FullControl
            $r = Get-EntraSddlWithAce -Sddl $start -Sid $grp -AccessMask $mask -InheritanceFlags 'ContainerInherit, ObjectInherit'
            $r.Changed | Should -BeTrue
            $r.Sddl | Should -Be $manual
            $r.Sddl | Should -Match ([regex]::Escape("(A;OICI;FA;;;$grp)"))
            $r.Sddl | Should -BeLike 'D:PAI*'
        }
    }
    It 'does not add a duplicate when the ACE already exists' {
        InModuleScope EntraCloudAcl -Parameters @{ start = $start; grp = $grp } {
            param($start, $grp)
            $mask = ConvertTo-EntraAccessMask -Rights FullControl
            $once = (Get-EntraSddlWithAce -Sddl $start -Sid $grp -AccessMask $mask -InheritanceFlags 'ContainerInherit, ObjectInherit').Sddl
            $twice = Get-EntraSddlWithAce -Sddl $once -Sid $grp -AccessMask $mask -InheritanceFlags 'ContainerInherit, ObjectInherit'
            $twice.Changed | Should -BeFalse
            $twice.Sddl | Should -Be $once
            # A narrower right is already covered by FullControl
            $read = ConvertTo-EntraAccessMask -Rights Read
            (Get-EntraSddlWithAce -Sddl $once -Sid $grp -AccessMask $read -InheritanceFlags 'ContainerInherit, ObjectInherit').Changed | Should -BeFalse
        }
    }
    It 'merges rights into the existing ACE, and -Replace downgrades instead' {
        InModuleScope EntraCloudAcl -Parameters @{ start = $start; grp = $grp } {
            param($start, $grp)
            $oici = 'ContainerInherit, ObjectInherit'
            $r1 = (Get-EntraSddlWithAce -Sddl $start -Sid $grp -AccessMask (ConvertTo-EntraAccessMask -Rights Read) -InheritanceFlags $oici).Sddl
            $r2 = (Get-EntraSddlWithAce -Sddl $r1 -Sid $grp -AccessMask (ConvertTo-EntraAccessMask -Rights Write) -InheritanceFlags $oici).Sddl
            ([regex]::Matches($r2, [regex]::Escape(";;;$grp)"))).Count | Should -Be 1
            $r3 = (Get-EntraSddlWithAce -Sddl "D:PAI(A;OICI;FA;;;$grp)" -Sid $grp -AccessMask (ConvertTo-EntraAccessMask -Rights Read) -InheritanceFlags $oici -Replace).Sddl
            $r3 | Should -Be "D:PAI(A;OICI;FR;;;$grp)"
        }
    }
    It 'keeps canonical order: explicit Deny is placed before Allow' {
        InModuleScope EntraCloudAcl -Parameters @{ start = $start; grp = $grp } {
            param($start, $grp)
            $r = Get-EntraSddlWithAce -Sddl $start -Sid $grp -AccessMask (ConvertTo-EntraAccessMask -Rights Write -Type Deny) -Type Deny -InheritanceFlags 'ContainerInherit, ObjectInherit'
            $r.Sddl | Should -Match ('^D:PAI\(D;OICI;[^;]+;;;' + [regex]::Escape($grp) + '\)\(A;OICI;FA;;;')
            $deny = @(ConvertFrom-EntraSddl -Sddl $r.Sddl)[0]
            $deny.AccessMask | Should -Be '0x00000116'
        }
    }
    It 'supports well-known SIDs and icacls (OI)(CI)(IO) / (NP)' {
        InModuleScope EntraCloudAcl -Parameters @{ start = $start } {
            param($start)
            $r = Get-EntraSddlWithAce -Sddl $start -Sid 'S-1-3-0' -AccessMask (ConvertTo-EntraAccessMask -Rights FullControl) -InheritanceFlags 'ContainerInherit, ObjectInherit' -PropagationFlags InheritOnly
            $r.Sddl | Should -Match '\(A;OICIIO;FA;;;CO\)'
            $r = Get-EntraSddlWithAce -Sddl $start -Sid 'S-1-5-32-544' -AccessMask (ConvertTo-EntraAccessMask -Rights Modify) -InheritanceFlags 'ContainerInherit' -PropagationFlags NoPropagateInherit
            $r.Sddl | Should -Match '\(A;CINP;0x1301bf;;;BA\)'
        }
    }
    It 'refuses a non-canonical DACL with a helpful message' {
        InModuleScope EntraCloudAcl -Parameters @{ grp = $grp } {
            param($grp)
            { Get-EntraSddlWithAce -Sddl 'D:P(A;;FA;;;SY)(D;;FA;;;WD)' -Sid $grp -AccessMask 0x1F01FF } | Should -Throw '*canonical*'
        }
    }
    It 'rejects invalid SIDs before touching anything' {
        InModuleScope EntraCloudAcl -Parameters @{ start = $start } {
            param($start)
            { Get-EntraSddlWithAce -Sddl $start -Sid 'DOMAIN\user' -AccessMask 0x1F01FF } | Should -Throw '*not a valid SID*'
        }
    }
    It 'removes only explicit ACEs for the SID and reports inherited ones' {
        InModuleScope EntraCloudAcl -Parameters @{ admin = $admin; grp = $grp } {
            param($admin, $grp)
            $sddl = "D:AI(D;OICI;0x116;;;$grp)(A;OICI;FA;;;$admin)(A;OICI;FR;;;$grp)(A;OICIID;FR;;;$grp)"
            $r = Get-EntraSddlWithoutAce -Sddl $sddl -Sid $grp
            $r.Removed | Should -Be 2
            $r.InheritedRemaining | Should -Be 1
            $r.Sddl | Should -Be "D:AI(A;OICI;FA;;;$admin)(A;OICIID;FR;;;$grp)"
            $d = Get-EntraSddlWithoutAce -Sddl $sddl -Sid $grp -Type Deny
            $d.Removed | Should -Be 1
            $d.Sddl | Should -Not -Match '\(D;'
        }
    }
    It 'parses a DACL into entries without translating names' {
        InModuleScope EntraCloudAcl -Parameters @{ admin = $admin; grp = $grp } {
            param($admin, $grp)
            $aces = @(ConvertFrom-EntraSddl -Sddl "D:PAI(A;OICI;FA;;;$admin)(A;OICIIO;GA;;;CO)(A;CI;0x1301bf;;;$grp)(A;OICIID;FR;;;WD)" -Path 'X')
            $aces.Count | Should -Be 4
            $aces[0].AccessRights | Should -Be 'FullControl'
            $aces[0].AppliesTo | Should -Be 'ThisFolderSubfoldersAndFiles'
            $aces[0].IsEntraCloudSid | Should -BeTrue
            $aces[1].Sid | Should -Be 'S-1-3-0'
            $aces[1].AccessRights | Should -Be 'GenericAll'
            $aces[1].AppliesTo | Should -Be 'SubfoldersAndFilesOnly'
            $aces[2].AccessRights | Should -Be 'Modify'
            $aces[2].AppliesTo | Should -Be 'ThisFolderAndSubfolders'
            $aces[2].AceSddl | Should -Be "(A;CI;0x1301bf;;;$grp)"
            $aces[3].IsInherited | Should -BeTrue
            $aces[3].Sid | Should -Be 'S-1-1-0'
        }
    }
}

Describe 'Cmdlets (file system mocked)' -Tag 'WindowsApi' {
    BeforeAll {
        $script:dir = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ("eca-" + [guid]::NewGuid())) -Force
        $script:grp = 'S-1-12-1-100-200-300-400'
    }
    AfterAll { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }

    BeforeEach {
        InModuleScope EntraCloudAcl -Parameters @{ dir = $dir } {
            param($dir)
            $script:FakeSddl = 'D:PAI(A;OICI;FA;;;S-1-12-1-9-9-9-9)'
            $script:Writes = 0
            $script:TestDir = $dir.FullName
            Mock Get-EntraFsItem { Get-Item -LiteralPath $script:TestDir }
            Mock Get-EntraDaclSddl { $script:FakeSddl }
            Mock Write-EntraDaclSddl { $script:FakeSddl = $Sddl; $script:Writes++ }
        }
    }
    It 'Add-EntraCloudAce writes the ACE and is idempotent' {
        Add-EntraCloudAce -Path 'X:\share\folder' -Sid $grp -AccessRights FullControl -Confirm:$false
        InModuleScope EntraCloudAcl -Parameters @{ grp = $grp } {
            param($grp)
            $script:Writes | Should -Be 1
            $script:FakeSddl | Should -Be "D:PAI(A;OICI;FA;;;S-1-12-1-9-9-9-9)(A;OICI;FA;;;$grp)"
        }
        Add-EntraCloudAce -Path 'X:\share\folder' -Sid $grp -AccessRights FullControl -Confirm:$false
        InModuleScope EntraCloudAcl { $script:Writes | Should -Be 1 }
    }
    It 'Add-EntraCloudAce -WhatIf writes nothing' {
        Add-EntraCloudAce -Path 'X:\share\folder' -Sid $grp -AccessRights Modify -WhatIf
        InModuleScope EntraCloudAcl { $script:Writes | Should -Be 0 }
    }
    It 'Add-EntraCloudAce -PassThru returns the access entry' {
        $r = Add-EntraCloudAce -Path 'X:\share\folder' -Sid $grp -AccessRights Read -AppliesTo ThisFolderOnly -PassThru -Confirm:$false
        $r.Sid | Should -Be $grp
        $r.AccessRights | Should -Be 'Read'
        $r.AppliesTo | Should -Be 'ThisFolderOnly'
    }
    It 'Add-EntraCloudAce accepts explicit -InheritanceFlags/-PropagationFlags' {
        Add-EntraCloudAce -Path 'X:\share\folder' -Sid 'S-1-3-0' -AccessRights FullControl -InheritanceFlags 'ContainerInherit, ObjectInherit' -PropagationFlags InheritOnly -Confirm:$false
        InModuleScope EntraCloudAcl { $script:FakeSddl | Should -Match '\(A;OICIIO;FA;;;CO\)' }
    }
    It 'Remove-EntraCloudAce removes explicit entries' {
        InModuleScope EntraCloudAcl -Parameters @{ grp = $grp } { param($grp); $script:FakeSddl = "D:PAI(A;OICI;FA;;;S-1-12-1-9-9-9-9)(A;OICI;FA;;;$grp)" }
        Remove-EntraCloudAce -Path 'X:\share\folder' -Sid $grp -Confirm:$false
        InModuleScope EntraCloudAcl {
            $script:Writes | Should -Be 1
            $script:FakeSddl | Should -Be 'D:PAI(A;OICI;FA;;;S-1-12-1-9-9-9-9)'
        }
    }
    It 'Remove-EntraCloudAce with nothing to remove does not write' {
        Remove-EntraCloudAce -Path 'X:\share\folder' -Sid $grp -Confirm:$false
        InModuleScope EntraCloudAcl { $script:Writes | Should -Be 0 }
    }
    It 'Set-EntraCloudAcl writes the full DACL from a Get-EntraCloudAcl object' {
        $acl = Get-EntraCloudAcl -Path 'X:\share\template'
        InModuleScope EntraCloudAcl { $script:FakeSddl = 'D:AI(A;OICI;FR;;;S-1-12-1-5-5-5-5)' }
        $acl | Set-EntraCloudAcl -Path 'X:\share\folder' -Confirm:$false
        InModuleScope EntraCloudAcl {
            $script:Writes | Should -Be 1
            $script:FakeSddl | Should -Be 'D:PAI(A;OICI;FA;;;S-1-12-1-9-9-9-9)'
        }
    }
    It 'Set-EntraCloudAcl -Sddl strips owner/group and is a no-op when unchanged' {
        Set-EntraCloudAcl -Path 'X:\share\folder' -Sddl 'O:BAG:SYD:PAI(A;OICI;FA;;;S-1-12-1-9-9-9-9)' -Confirm:$false
        InModuleScope EntraCloudAcl { $script:Writes | Should -Be 0 }
    }
    It 'Set-EntraCloudAcl -WhatIf writes nothing and rejects invalid SDDL' {
        Set-EntraCloudAcl -Path 'X:\share\folder' -Sddl 'D:AI(A;OICI;FR;;;S-1-12-1-5-5-5-5)' -WhatIf
        InModuleScope EntraCloudAcl { $script:Writes | Should -Be 0 }
        { Set-EntraCloudAcl -Path 'X:\share\folder' -Sddl 'garbage' -Confirm:$false -ErrorAction Stop } | Should -Throw '*not valid*'
    }
    It 'Set-EntraCloudAcl reports when inheritance protection would change' {
        InModuleScope EntraCloudAcl { Mock Write-EntraDaclSddl { } }
        $out = Set-EntraCloudAcl -Path 'X:\share\folder' -Sddl 'D:AI(A;OICI;FR;;;S-1-12-1-5-5-5-5)' -WhatIf -Verbose 4>&1 6>&1 | Out-String
        $out | Should -Match 'ENABLE inheritance'
    }
    It 'Get-EntraCloudAcl returns the ACL object and filters Access by SID' {
        InModuleScope EntraCloudAcl -Parameters @{ grp = $grp } { param($grp); $script:FakeSddl = "D:PAI(A;OICI;FA;;;S-1-12-1-9-9-9-9)(A;OICI;FR;;;$grp)" }
        $acl = Get-EntraCloudAcl -Path 'X:\share\folder' -Sid $grp
        $acl.PSObject.TypeNames | Should -Contain 'EntraCloudAcl.Acl'
        $acl.AreAccessRulesProtected | Should -BeTrue
        $acl.Sddl | Should -Be "D:PAI(A;OICI;FA;;;S-1-12-1-9-9-9-9)(A;OICI;FR;;;$grp)"   # Sddl is never filtered
        $r = @($acl.Access)
        $r.Count | Should -Be 1
        $r[0].AccessRights | Should -Be 'Read'
    }
    It 'Get-EntraCloudAcl -ResolveNames degrades gracefully without Graph' {
        InModuleScope EntraCloudAcl { Mock Get-EntraGraphToken { throw [System.InvalidOperationException]::new('No Microsoft Graph connection found. test') } }
        $r = @((Get-EntraCloudAcl -Path 'X:\share\folder' -ResolveNames -WarningVariable w -WarningAction SilentlyContinue).Access)
        $r.Count | Should -Be 1
        $r[0].PSObject.Properties.Name | Should -Contain 'DisplayName'
        @($w).Count | Should -Be 1
    }
}

Describe 'Graph name resolution (Graph mocked)' -Tag 'WindowsApi' {
    BeforeEach {
        InModuleScope EntraCloudAcl {
            $script:SidCache = @{}
            $script:GroupSidFilterSupported = $null
            $script:UserSidFilterSupported = $null
        }
    }
    It 'resolves a group by securityIdentifier filter and caches it' {
        InModuleScope EntraCloudAcl {
            Mock Invoke-EntraGraphGet {
                if ($RelativeUri -match '^groups\?.*securityIdentifier') {
                    [pscustomobject]@{ value = @([pscustomobject]@{ id = 'g1'; displayName = 'Finance Team'; securityIdentifier = 'S-1-12-1-1-2-3-4'; onPremisesSyncEnabled = $null }) }
                } else { [pscustomobject]@{ value = @() } }
            }
            $r = Resolve-EntraCloudSid -Sid 'S-1-12-1-1-2-3-4'
            $r.Type | Should -Be 'Group'
            $r.DisplayName | Should -Be 'Finance Team'
            $null = Resolve-EntraCloudSid -Sid 'S-1-12-1-1-2-3-4'
            Should -Invoke Invoke-EntraGraphGet -Times 1 -Exactly
        }
    }
    It 'resolves a user (with UPN) when no group matches' {
        InModuleScope EntraCloudAcl {
            Mock Invoke-EntraGraphGet {
                if ($RelativeUri -match '^users\?.*securityIdentifier') {
                    [pscustomobject]@{ value = @([pscustomobject]@{ id = 'u1'; displayName = 'Test User'; userPrincipalName = 'user@example.com'; securityIdentifier = 'S-1-12-1-5-6-7-8' }) }
                } else { [pscustomobject]@{ value = @() } }
            }
            $r = Resolve-EntraCloudSid -Sid 'S-1-12-1-5-6-7-8'
            $r.Type | Should -Be 'User'
            $r.UserPrincipalName | Should -Be 'user@example.com'
        }
    }
    It 'falls back to the object ID when Graph rejects the group filter, and verifies the SID' {
        InModuleScope EntraCloudAcl {
            $script:TG = [guid]'0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9'
            $b = $script:TG.ToByteArray()
            $script:TSid = 'S-1-12-1-' + ((0, 4, 8, 12 | ForEach-Object { [BitConverter]::ToUInt32($b, $_) }) -join '-')
            $sid = $script:TSid
            Mock Invoke-EntraGraphGet {
                if ($RelativeUri -match '^groups\?') { throw 'Response status code does not indicate success: BadRequest (Bad Request).' }
                if ($RelativeUri -match '^users\?')  { return [pscustomobject]@{ value = @() } }
                if ($RelativeUri -like "groups/$($script:TG)*") { return [pscustomobject]@{ id = "$($script:TG)"; displayName = 'Derived Group'; securityIdentifier = $script:TSid } }
                throw '404 NotFound'
            }
            $r = Resolve-EntraCloudSid -Sid $sid
            $r.DisplayName | Should -Be 'Derived Group'
            $r.Source | Should -Be 'Graph (object ID)'
            $script:GroupSidFilterSupported | Should -BeFalse
        }
    }
    It 'falls back to the object ID when Graph rejects the user filter, and verifies the SID' {
        InModuleScope EntraCloudAcl {
            $script:TG = [guid]'0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9'
            $b = $script:TG.ToByteArray()
            $script:TSid = 'S-1-12-1-' + ((0, 4, 8, 12 | ForEach-Object { [BitConverter]::ToUInt32($b, $_) }) -join '-')
            $sid = $script:TSid
            Mock Invoke-EntraGraphGet {
                if ($RelativeUri -match '^groups\?') { return [pscustomobject]@{ value = @() } }
                if ($RelativeUri -match '^users\?')  { throw 'Response status code does not indicate success: BadRequest (Bad Request).' }
                if ($RelativeUri -like "users/$($script:TG)*") { return [pscustomobject]@{ id = "$($script:TG)"; displayName = 'Derived User'; userPrincipalName = 'user@example.com'; securityIdentifier = $script:TSid } }
                throw '404 NotFound'
            }
            $r = Resolve-EntraCloudSid -Sid $sid
            $r.DisplayName | Should -Be 'Derived User'
            $r.Type | Should -Be 'User'
            $r.UserPrincipalName | Should -Be 'user@example.com'
            $r.Source | Should -Be 'Graph (object ID)'
            $script:UserSidFilterSupported | Should -BeFalse
        }
    }
    It 'returns Found = $false for an unknown SID' {
        InModuleScope EntraCloudAcl {
            Mock Invoke-EntraGraphGet {
                if ($RelativeUri -match '\?\$filter') { return [pscustomobject]@{ value = @() } }
                throw 'Response status code does not indicate success: NotFound (Not Found).'
            }
            $r = Resolve-EntraCloudSid -Sid 'S-1-12-1-11-22-33-44'
            $r.Found | Should -BeFalse
            $r.Type | Should -Be 'Unknown'
        }
    }
    It 'gives a clear error when not connected' {
        InModuleScope EntraCloudAcl {
            Mock Get-EntraGraphToken { throw [System.InvalidOperationException]::new('No Microsoft Graph connection found. Connect-MgGraph ...') }
            { Resolve-EntraCloudSid -Sid 'S-1-12-1-11-22-33-44' -ErrorAction Stop } | Should -Throw '*No Microsoft Graph connection*'
        }
    }
    It 'gives a clear error for missing permissions' {
        InModuleScope EntraCloudAcl {
            Mock Invoke-EntraGraphGet { throw 'Response status code does not indicate success: Forbidden (Forbidden).' }
            { Resolve-EntraCloudSid -Sid 'S-1-12-1-11-22-33-44' } | Should -Throw '*Group.Read.All*User.Read.All*'
        }
    }
    It 'resolves -GroupName and errors when ambiguous' {
        InModuleScope EntraCloudAcl {
            Mock Invoke-EntraGraphGet { [pscustomobject]@{ value = @([pscustomobject]@{ id = 'g1'; displayName = 'Engineering'; securityIdentifier = 'S-1-12-1-1-1-1-1'; securityEnabled = $true; onPremisesSyncEnabled = $null }) } }
            (Resolve-EntraCloudSid -GroupName 'Engineering').Sid | Should -Be 'S-1-12-1-1-1-1-1'
            Mock Invoke-EntraGraphGet { [pscustomobject]@{ value = @(
                [pscustomobject]@{ id = 'g1'; displayName = 'Engineering'; securityIdentifier = 'S-1-12-1-1-1-1-1' },
                [pscustomobject]@{ id = 'g2'; displayName = 'Engineering'; securityIdentifier = 'S-1-12-1-2-2-2-2' }) } }
            { Resolve-EntraCloudSid -GroupName 'Engineering' } | Should -Throw '*matches 2 groups*'
            Mock Invoke-EntraGraphGet { [pscustomobject]@{ value = @() } }
            { Resolve-EntraCloudSid -GroupName 'Nope' } | Should -Throw '*No Entra group*'
        }
    }
    It 'detects DACL protection and strips non-DACL parts' {
        InModuleScope EntraCloudAcl {
            Test-EntraDaclProtected -Sddl 'D:PAI(A;;FA;;;SY)' | Should -BeTrue
            Test-EntraDaclProtected -Sddl 'D:AI(A;;FA;;;SY)'  | Should -BeFalse
            ConvertTo-EntraDaclOnlySddl -Sddl 'O:BAG:SYD:PAI(A;OICI;FA;;;SY)' | Should -Be 'D:PAI(A;OICI;FA;;;SY)'
            { ConvertTo-EntraDaclOnlySddl -Sddl 'O:BA' } | Should -Throw '*NULL DACL*'
        }
    }
    It 'escapes single quotes in OData filters' {
        InModuleScope EntraCloudAcl {
            ConvertTo-EntraODataLiteral -Value "O'Brien Team" | Should -Be 'O%27%27Brien%20Team'
        }
    }
    It 'resolves -UserPrincipalName' {
        InModuleScope EntraCloudAcl {
            Mock Invoke-EntraGraphGet { [pscustomobject]@{ id = 'u1'; displayName = 'Test User'; userPrincipalName = 'user@example.com'; securityIdentifier = 'S-1-12-1-5-6-7-8'; onPremisesSyncEnabled = $null } }
            $r = Resolve-EntraCloudSid -UserPrincipalName 'user@example.com'
            $r.Type | Should -Be 'User'
            $r.Sid | Should -Be 'S-1-12-1-5-6-7-8'
        }
    }
}
