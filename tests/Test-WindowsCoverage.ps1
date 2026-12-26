$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$scriptPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'windows\lpe-scope.ps1'
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw 'Script parse failed' }
foreach ($definition in $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
    . ([scriptblock]::Create($definition.Extent.Text))
}
function Assert-True { param([bool]$Condition, [string]$Message) if (-not $Condition) { throw $Message } }
function Reset-Findings {
    $script:Findings = New-Object 'System.Collections.Generic.List[object]'
    $script:Sections = New-Object 'System.Collections.Generic.List[object]'
    $script:Errors = New-Object 'System.Collections.Generic.List[object]'
    $script:FindingKeys = @{}; $script:FindingGroups = @{}; $script:AclCache = @{}
    $script:SuppressedFindings = 0; $script:Stats = @{ ChecksRun=0 }
}
Reset-Findings
$script:CurrentSidSet = @{ 'S-1-5-32-545'=$true; 'S-1-1-0'=$true }
$script:DenySidSet = @{ 'S-1-5-32-545'=$true; 'S-1-5-32-544'=$true; 'S-1-1-0'=$true }
$script:IdentityNames = @('LAB\student', '.\student', 'S-1-5-21-1-2-3-1000')
$MaxItems = 80; $Details = $false; $Quiet = $true

$signal = ConvertFrom-ServiceSddl 'D:(A;;DC;;;BU)'
Assert-True (@($signal.Allow).Count -eq 1) 'SERVICE_CHANGE_CONFIG was missed'
foreach ($sddl in @('D:(A;;CCLCSWRPLOCRRC;;;BU)', 'D:(A;;DC;;;BA)', 'D:(A;IO;DC;;;BU)')) {
    $signal = ConvertFrom-ServiceSddl $sddl
    Assert-True (@($signal.Allow).Count -eq 0) "Service read/start, admin or inherit-only access treated as configuration: $sddl"
}
$signal = ConvertFrom-ServiceSddl 'D:(D;;DC;;;BA)(A;;DC;;;BU)'
Assert-True (@($signal.Allow).Count -eq 1 -and @($signal.Deny).Count -eq 1) 'Service deny-only group was lost'
$signal = ConvertFrom-ServiceSddl 'D:NO_ACCESS_CONTROL'
Assert-True (@($signal.Allow).Count -eq 1) 'Null service DACL was missed'

# Mock only local metadata/ACL reads; use real .NET rights and SDDL parsers.
function Test-SafeLocalPath { param([string]$Path) return $Path -match '^[A-Za-z]:\\' }
function Get-Item { param([string]$LiteralPath, [switch]$Force) return [pscustomobject]@{ Attributes=[IO.FileAttributes]::Normal; PSIsContainer=$false } }
function Get-Acl { param([string]$LiteralPath) return $script:TestAcl }
function New-TestAce {
    param([long]$Rights, [string]$Type='Allow')
    [pscustomobject]@{
        IdentityReference = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
        FileSystemRights = [Security.AccessControl.FileSystemRights]$Rights
        RegistryRights = $Rights
        AccessControlType = [Security.AccessControl.AccessControlType]$Type
        PropagationFlags = [Security.AccessControl.PropagationFlags]::None
        IsInherited = $false
    }
}
foreach ($rights in @(16, 256, 65536)) {
    $script:TestAcl = [pscustomobject]@{ Owner='SYSTEM'; Access=@(New-TestAce $rights) }
    $signal = Get-AclSignal -Path "C:\Synthetic\rights-$rights.exe"
    Assert-True (@($signal.Allow).Count -eq 0) "Attribute-only or delete-only ACL generated a code-change candidate: $rights"
}
$script:TestAcl = [pscustomobject]@{ Owner='SYSTEM'; Access=@(New-TestAce 4) }
$signal = Get-AclSignal -Kind Registry -Path 'Registry::synthetic-create-subkey-only'
Assert-True (@($signal.Allow).Count -eq 0) 'CreateSubKey alone treated as service value modification'
$script:TestAcl = [pscustomobject]@{ Owner='SYSTEM'; Access=@(New-TestAce 197055) }
$signal = Get-AclSignal -Path 'C:\Synthetic\modifiable.exe'
Assert-True (@($signal.Allow).Count -eq 1 -and ($signal.AllowMask -band 2) -eq 2) 'File Modify rights were missed'

$paths = @(Get-TaskPaths -Execute 'C:\Windows\System32\cmd.exe' -Arguments '/c "C:\Lab Scripts\backup.cmd"')
Assert-True ($paths -contains 'C:\Lab Scripts\backup.cmd') 'Wrapper script path with spaces missed'
$paths = @(Get-TaskPaths -Execute 'powershell.exe' -Arguments '-File "backup job.ps1"' -WorkingDirectory 'C:\Lab Scripts')
Assert-True ($paths -contains 'C:\Lab Scripts\backup job.ps1') 'Relative script was not resolved using explicit WorkingDirectory'
Assert-True (@(Get-TaskPaths -Execute helper.exe -Arguments '').Count -eq 0) 'Unresolved relative executable assumed controllable'

# End-to-end collectors run against synthetic CIM/task/ACL objects only.
$script:PathKinds = @{}
$script:PathSignals = @{}
$script:RequestedArtifacts = New-Object 'System.Collections.Generic.List[string]'
function Test-Path {
    param([string]$LiteralPath, [string]$PathType='Any')
    if (-not $script:PathKinds.ContainsKey($LiteralPath)) { return $false }
    return $PathType -eq 'Any' -or $PathType -eq $script:PathKinds[$LiteralPath]
}
function Get-AclSignal {
    param([string]$Path, [string]$Kind='FileSystem')
    if ($script:PathSignals.ContainsKey($Path)) { return $script:PathSignals[$Path] }
    return [pscustomobject]@{ Path=$Path; Owner='SYSTEM'; Allow=@(); Deny=@(); AllowMask=0; DenyMask=0; State='synthetic' }
}
function Set-PathSignal {
    param([string]$Path, [int]$Mask, [string]$Kind='Leaf')
    $script:PathKinds[$Path]=$Kind
    $script:PathSignals[$Path]=[pscustomobject]@{ Path=$Path; Owner='SYSTEM'; Allow=@("Synthetic mask=$Mask"); Deny=@(); AllowMask=$Mask; DenyMask=0; State='synthetic' }
}
# Keep the real artifact ACL logic, while recording what the collector follows.
$script:ArtifactImplementation = ${function:Add-ArtifactFindings}
function Add-ArtifactFindings {
    param([string]$Path, [string]$Category, [string]$Title, [string]$Context,
          [string[]]$Commands, [string]$GroupKey, [string]$Severity='HIGH')
    [void]$script:RequestedArtifacts.Add($Path)
    & $script:ArtifactImplementation @PSBoundParameters
}
function Get-CimInstance { param([string]$ClassName, [string[]]$Property) return $script:TestServices }
function Get-ServiceDaclSignal {
    param([string]$Name)
    return ConvertFrom-ServiceSddl $(if ($Name -eq 'StoppedJob') { 'D:(A;;DC;;;BU)' } else { 'D:(A;;CCLCRP;;;BU)' })
}
function Get-RegistryDword {
    param([string]$Path, [string]$Name)
    if ($Path -like '*\StoppedJob\Parameters' -and $Name -eq 'ServiceDll') { return 'C:\Lab\plugin.dll' }
    return $null
}
$script:TestServices = @(
    [pscustomobject]@{ Name='StoppedJob'; DisplayName='Stopped job'; StartName='LocalSystem'; StartMode='Manual'; State='Stopped'; PathName='C:\Windows\System32\cmd.exe /c "C:\Lab\backup.cmd"' },
    [pscustomobject]@{ Name='OwnJob'; DisplayName='Own job'; StartName='LAB\student'; StartMode='Auto'; State='Running'; PathName='C:\Lab\own.exe' },
    [pscustomobject]@{ Name='CustomJob'; DisplayName='Custom job'; StartName='LAB\backup'; StartMode='Auto'; State='Running'; PathName='C:\Lab\custom.exe' }
)
Set-PathSignal 'C:\Lab\backup.cmd' 2
Set-PathSignal 'C:\Lab\plugin.dll' 2
Set-PathSignal 'C:\Lab\own.exe' 2
Set-PathSignal 'C:\Lab\custom.exe' 2
Collect-Services
Assert-True ($script:Findings.Count -eq 2) 'Service grouping or own-identity filtering failed'
$stopped = @($script:Findings | Where-Object Title -eq 'Service candidate: StoppedJob')[0]
Assert-True ($stopped.Severity -eq 'HIGH' -and $stopped.Evidence -match 'Service object:' -and $stopped.Evidence -match 'plugin.dll' -and $stopped.Evidence -match 'backup.cmd') 'Stopped/manual service lost DACL, DLL or wrapper script evidence'
$custom = @($script:Findings | Where-Object Title -eq 'Service candidate: CustomJob')[0]
Assert-True ($custom.Severity -eq 'MED') 'Custom service identity was assumed SYSTEM'
Assert-True (-not $script:RequestedArtifacts.Contains('C:\Lab\own.exe')) 'Own-identity service was analyzed as a privilege boundary'

Reset-Findings
$script:TestServices = @([pscustomobject]@{ Name='Unquoted'; DisplayName='Unquoted'; StartName='LocalSystem'; StartMode='Auto'; State='Running'; PathName='C:\Program Files\Lab Suite\service.exe' })
$script:PathKinds['C:\Program.exe'] = 'Leaf'
Set-PathSignal 'C:\Program Files\Lab.exe' 2
Collect-Services
Assert-True ($script:Findings.Count -eq 0) 'Unquoted path search did not stop at a protected existing executable'
[void]$script:PathKinds.Remove('C:\Program.exe')
Collect-Services
Assert-True ($script:Findings.Count -eq 1 -and $script:Findings[0].Evidence.Contains('UnquotedCandidate=C:\Program Files\Lab.exe')) 'Controllable unquoted executable candidate was missed'

Reset-Findings
Set-PathSignal 'C:\SyntheticParent' 4 Container
Add-ArtifactFindings -Path 'C:\SyntheticParent\missing.dll' -Category service -Title Parent -Context synthetic -Commands @('whoami') -GroupKey service:parent
Assert-True ($script:Findings.Count -eq 0) 'CreateDirectories-only access treated as CreateFiles'
Set-PathSignal 'C:\SyntheticParent' 2 Container
Add-ArtifactFindings -Path 'C:\SyntheticParent\missing.dll' -Category service -Title Parent -Context synthetic -Commands @('whoami') -GroupKey service:parent
Assert-True ($script:Findings.Count -eq 1 -and $script:Findings[0].Severity -eq 'MED') 'Conditional parent creation signal missed'

Reset-Findings
function Get-ScheduledTask { return $script:TestTasks }
$script:TestTasks = @(
    [pscustomobject]@{ TaskName='Backup'; TaskPath='\Lab\'; State='Ready'; Principal=[pscustomobject]@{ UserId='SYSTEM'; RunLevel='Highest' }; Actions=@([pscustomobject]@{ Execute='powershell.exe'; Arguments='-File "backup job.ps1"'; WorkingDirectory='C:\Lab Scripts' }) },
    [pscustomobject]@{ TaskName='Own'; TaskPath='\Lab\'; State='Ready'; Principal=[pscustomobject]@{ UserId='LAB\student'; RunLevel='Highest' }; Actions=@([pscustomobject]@{ Execute='C:\Lab\own.exe'; Arguments=''; WorkingDirectory='' }) },
    [pscustomobject]@{ TaskName='Unresolved'; TaskPath='\Lab\'; State='Ready'; Principal=[pscustomobject]@{ UserId='SYSTEM'; RunLevel='Highest' }; Actions=@([pscustomobject]@{ Execute='helper.exe'; Arguments=''; WorkingDirectory='' }) }
)
Set-PathSignal 'C:\Lab Scripts\backup job.ps1' 2
Collect-ScheduledTasks
Assert-True ($script:Findings.Count -eq 1 -and $script:Findings[0].Title -eq 'Scheduled task candidate: Backup') 'Task working-directory, current-user or unresolved-path filtering failed'
foreach ($finding in $script:Findings) {
    foreach ($command in $finding.Commands) {
        [void][System.Management.Automation.Language.Parser]::ParseInput($command, [ref]$tokens, [ref]$errors)
        Assert-True ($errors.Count -eq 0) "Generated command does not parse: $command"
    }
}
Reset-Findings
function Get-RegistryDword {
    param([string]$Path, [string]$Name)
    if ($Name -eq 'AlwaysInstallElevated') {
        if ($Path -like 'HKLM:*') { return 1 }
        return $script:UserInstallerPolicy
    }
    return $null
}
$script:UserInstallerPolicy = 0
Collect-Policies
Assert-True ($script:Findings.Count -eq 0) 'One-sided AlwaysInstallElevated produced a candidate'
$script:UserInstallerPolicy = 1
Collect-Policies
Assert-True ($script:Findings.Count -eq 1 -and $script:Findings[0].Severity -eq 'CRIT') 'Both installer policies were not detected'
Write-Host 'Windows service DACL, data rights, stopped services, DLL, script and task regressions: PASS' -ForegroundColor Green
