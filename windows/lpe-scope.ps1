#requires -Version 5.1
<#
.SYNOPSIS
  OSCP-focused Windows local privilege-escalation reconnaissance.

.DESCRIPTION
  A single-file, read-only PowerShell enumerator. It prioritizes common OSCP
  privilege-escalation paths and generates terminal, text, JSON, and HTML output.
  It does not start services/tasks, execute installers, create writable-test files,
  exploit vulnerabilities, dump credentials, or make network requests.

.EXAMPLE
  .\lpe-scope.ps1

.EXAMPLE
  .\lpe-scope.ps1 -Mode Full -TextReport .\lpe.txt -HtmlReport .\lpe.html

.EXAMPLE
  .\lpe-scope.ps1 -Demo -HtmlReport .\demo.html -JsonReport .\demo.json
#>

[CmdletBinding()]
param(
    [ValidateSet('Quick', 'Full')]
    [string]$Mode = 'Quick',

    [string]$TextReport,
    [string]$HtmlReport,
    [string]$JsonReport,

    [ValidateRange(10, 1000)]
    [int]$MaxItems = 80,

    [switch]$NoColor,
    [switch]$Quiet,
    [switch]$Demo,
    [switch]$Version
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:ToolVersion = '1.0.0'
if ($Version) {
    Write-Output "LPE-Scope Windows $($script:ToolVersion)"
    return
}

function Test-IsWindowsHost {
    if (Get-Variable -Name IsWindows -ErrorAction SilentlyContinue) {
        return [bool]$IsWindows
    }
    return ($env:OS -eq 'Windows_NT')
}

if (-not $Demo -and -not (Test-IsWindowsHost)) {
    throw 'Live mode requires Windows. Use -Demo for offline report testing.'
}

$script:StartedAt = [DateTimeOffset]::Now
$script:Sections = New-Object 'System.Collections.Generic.List[object]'
$script:Findings = New-Object 'System.Collections.Generic.List[object]'
$script:Errors = New-Object 'System.Collections.Generic.List[object]'
$script:FindingKeys = @{}
$script:AclCache = @{}
$script:CurrentSidSet = @{}
$script:Stats = [ordered]@{
    ChecksRun          = 0
    NetworkRequests    = 0
    TargetMutations    = 0
    ServicesChanged    = 0
    TasksTriggered     = 0
    InstallersExecuted = 0
    ExploitsExecuted   = 0
    SecretsRetained    = 0
    OutputFilesWritten = 0
}

function Write-Ui {
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text,
        [ValidateSet('Normal', 'Header', 'Critical', 'High', 'Medium', 'Low', 'Muted')]
        [string]$Level = 'Normal'
    )
    if ($NoColor) {
        Write-Host $Text
        return
    }
    $color = switch ($Level) {
        'Header'   { 'Cyan' }
        'Critical' { 'Red' }
        'High'     { 'DarkYellow' }
        'Medium'   { 'Yellow' }
        'Low'      { 'Green' }
        'Muted'    { 'DarkGray' }
        default    { 'Gray' }
    }
    Write-Host $Text -ForegroundColor $color
}

function Sanitize-Text {
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    $text = [string]$Value
    $text = [regex]::Replace(
        $text,
        '(?i)(password|passwd|secret|token|api[-_]?key|client[-_]?secret|authorization)(\s*[:=]\s*)(?:"[^"]*"|''[^'']*''|[^\s,;]+)',
        '$1$2<redacted>'
    )
    $text = [regex]::Replace(
        $text,
        '(?i)((?:--?|/)(?:password|passwd|secret|token|api[-_]?key))(?:[:=\s]+)(?:"[^"]*"|''[^'']*''|[^\s,;]+)',
        '$1 <redacted>'
    )
    $text = [regex]::Replace($text, '(?i)(://[^:/\s]+:)[^@/\s]+@', '$1<redacted>@')
    $text = [regex]::Replace($text, '[\x00-\x08\x0B\x0C\x0E-\x1F]', '?')
    return $text
}

function Limit-Lines {
    param([string[]]$Lines)
    $all = @($Lines)
    if ($all.Count -le $MaxItems) { return $all }
    $result = @($all | Select-Object -First $MaxItems)
    $result += "... [$($all.Count - $MaxItems) additional lines omitted]"
    return $result
}

function Add-Section {
    param(
        [Parameter(Mandatory = $true)][string]$Title,
        [AllowEmptyCollection()][object[]]$Lines
    )
    $flat = New-Object 'System.Collections.Generic.List[string]'
    foreach ($item in @($Lines)) {
        if ($null -eq $item) { continue }
        foreach ($line in ((Sanitize-Text $item) -split "`r?`n")) {
            [void]$flat.Add($line)
        }
    }
    if ($flat.Count -eq 0) { [void]$flat.Add('No data returned.') }
    $limited = @(Limit-Lines -Lines $flat.ToArray())
    [void]$script:Sections.Add([pscustomobject][ordered]@{
        Title = $Title
        Lines = $limited
    })
    if (-not $Quiet) {
        Write-Ui -Text ''
        Write-Ui -Text ("[{0:D2}] {1}" -f $script:Sections.Count, $Title) -Level Header
        foreach ($line in $limited) { Write-Ui -Text ("  {0}" -f $line) }
    }
}

function Add-Finding {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('CRIT', 'HIGH', 'MED', 'LOW')]
        [string]$Severity,
        [Parameter(Mandatory = $true)][string]$Category,
        [Parameter(Mandatory = $true)][string]$Title,
        [Parameter(Mandatory = $true)][string]$Evidence,
        [Parameter(Mandatory = $true)][string]$NextCheck
    )
    $safeEvidence = Sanitize-Text $Evidence
    $key = "$Severity|$Category|$Title|$safeEvidence"
    if ($script:FindingKeys.ContainsKey($key)) { return }
    $script:FindingKeys[$key] = $true
    [void]$script:Findings.Add([pscustomobject][ordered]@{
        Severity  = $Severity
        Category  = Sanitize-Text $Category
        Title     = Sanitize-Text $Title
        Evidence  = $safeEvidence
        NextCheck = Sanitize-Text $NextCheck
    })
}

function Invoke-Check {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][scriptblock]$ScriptBlock
    )
    $script:Stats.ChecksRun++
    try {
        return & $ScriptBlock
    }
    catch {
        [void]$script:Errors.Add([pscustomobject]@{
            Check = Sanitize-Text $Name
            Error = Sanitize-Text $_.Exception.Message
        })
        return $null
    }
}

function Get-IntegrityLabel {
    param([string[]]$Sids)
    $integrity = @($Sids | Where-Object { $_ -like 'S-1-16-*' } | Select-Object -First 1)
    if ($integrity.Count -eq 0) { return 'Unknown' }
    switch ($integrity[0]) {
        'S-1-16-0'     { return 'Untrusted' }
        'S-1-16-4096'  { return 'Low' }
        'S-1-16-8192'  { return 'Medium' }
        'S-1-16-8448'  { return 'Medium Plus' }
        'S-1-16-12288' { return 'High' }
        'S-1-16-16384' { return 'System' }
        default        { return $integrity[0] }
    }
}

function Collect-SystemAndToken {
    $os = Invoke-Check -Name 'Win32_OperatingSystem' -ScriptBlock {
        Get-CimInstance -ClassName Win32_OperatingSystem -Property Caption, Version, BuildNumber, OSArchitecture, LastBootUpTime
    }
    $versionInfo = Invoke-Check -Name 'Windows version registry' -ScriptBlock {
        Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' `
            -Name ProductName, DisplayVersion, CurrentBuildNumber, UBR, EditionID, InstallationType
    }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    $sids = New-Object 'System.Collections.Generic.List[string]'
    if ($identity.User) {
        [void]$sids.Add($identity.User.Value)
        $script:CurrentSidSet[$identity.User.Value] = $true
    }
    foreach ($group in @($identity.Groups)) {
        try {
            [void]$sids.Add($group.Value)
            $script:CurrentSidSet[$group.Value] = $true
        }
        catch { }
    }

    $privileges = @()
    if (Get-Command whoami.exe -ErrorAction SilentlyContinue) {
        $raw = Invoke-Check -Name 'whoami privileges' -ScriptBlock { & whoami.exe /priv /fo csv /nh 2>$null }
        foreach ($line in @($raw)) {
            try {
                $row = $line | ConvertFrom-Csv -Header Name, Description, State
                if ($row.Name -match '^Se[A-Za-z0-9]+Privilege$') {
                    $privileges += [pscustomobject]@{ Name = $row.Name; State = $row.State }
                }
            }
            catch { }
        }
    }
    $integrity = Get-IntegrityLabel -Sids $sids.ToArray()
    $isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $build = "$($versionInfo.CurrentBuildNumber).$($versionInfo.UBR)"
    $lines = @(
        "ComputerName=$env:COMPUTERNAME",
        "OS=$($os.Caption)",
        "Version=$($os.Version)",
        "Build=$build",
        "DisplayVersion=$($versionInfo.DisplayVersion)",
        "Edition=$($versionInfo.EditionID)",
        "Architecture=$($os.OSArchitecture)",
        "Identity=$($identity.Name)",
        "UserSid=$($identity.User.Value)",
        "Integrity=$integrity",
        "AdministratorToken=$isAdmin",
        "GroupSidCount=$($sids.Count)"
    )
    foreach ($privilege in $privileges) {
        $lines += "Privilege=$($privilege.Name) State=$($privilege.State)"
    }
    Add-Section -Title 'System, user, token, and privileges' -Lines $lines

    $interesting = @{
        SeImpersonatePrivilege        = 'HIGH'
        SeAssignPrimaryTokenPrivilege = 'HIGH'
        SeBackupPrivilege             = 'MED'
        SeRestorePrivilege            = 'MED'
        SeTakeOwnershipPrivilege      = 'MED'
        SeDebugPrivilege              = 'MED'
        SeLoadDriverPrivilege         = 'MED'
    }
    foreach ($privilege in $privileges) {
        if (-not $interesting.ContainsKey($privilege.Name)) { continue }
        Add-Finding -Severity $interesting[$privilege.Name] -Category 'token' `
            -Title "High-value token privilege present: $($privilege.Name)" `
            -Evidence "Identity=$($identity.Name); Integrity=$integrity; State=$($privilege.State)" `
            -NextCheck 'Correlate this privilege with an installed, reachable service or protected object; privilege presence alone is not an escalation path.'
    }
    return [pscustomobject][ordered]@{
        ComputerName = $env:COMPUTERNAME
        OS           = $os.Caption
        Version      = $os.Version
        Build        = $build
        Architecture = $os.OSArchitecture
        Identity     = $identity.Name
        Integrity    = $integrity
        IsAdmin      = $isAdmin
    }
}

function Test-SafeLocalPath {
    param([AllowNull()][string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    if ($Path -match '^(\\\\|\\\\\?\\|\\\\\.\\|\\Device\\|\\\?\?\\)') { return $false }
    if ($Path -notmatch '^[A-Za-z]:\\') { return $false }
    try {
        $drive = New-Object IO.DriveInfo([IO.Path]::GetPathRoot($Path))
        return ($drive.DriveType -eq [IO.DriveType]::Fixed)
    }
    catch { return $false }
}

function Get-AclSignal {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [ValidateSet('FileSystem', 'Registry')][string]$Kind = 'FileSystem'
    )
    $key = "$Kind|$Path"
    if ($script:AclCache.ContainsKey($key)) { return $script:AclCache[$key] }
    if ($Kind -eq 'FileSystem' -and -not (Test-SafeLocalPath -Path $Path)) {
        $empty = [pscustomobject]@{ Path=$Path; Owner=''; Allow=@(); Deny=@(); State='nonlocal_or_device_path_skipped' }
        $script:AclCache[$key] = $empty
        return $empty
    }
    if ($Kind -eq 'FileSystem') {
        $item = Invoke-Check -Name "Object metadata: $Path" -ScriptBlock { Get-Item -LiteralPath $Path -Force }
        if ($null -eq $item) {
            $empty = [pscustomobject]@{ Path=$Path; Owner=''; Allow=@(); Deny=@(); State='object_unavailable' }
            $script:AclCache[$key] = $empty
            return $empty
        }
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            $empty = [pscustomobject]@{ Path=$Path; Owner=''; Allow=@(); Deny=@(); State='reparse_point_not_followed' }
            $script:AclCache[$key] = $empty
            return $empty
        }
    }
    $acl = Invoke-Check -Name "ACL: $Path" -ScriptBlock { Get-Acl -LiteralPath $Path }
    if ($null -eq $acl) {
        $empty = [pscustomobject]@{ Path=$Path; Owner=''; Allow=@(); Deny=@(); State='acl_unavailable' }
        $script:AclCache[$key] = $empty
        return $empty
    }
    $broad = @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-32-546')
    $allow = New-Object 'System.Collections.Generic.List[string]'
    $deny = New-Object 'System.Collections.Generic.List[string]'
    foreach ($rule in @($acl.Access)) {
        try { $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }
        catch { $sid = [string]$rule.IdentityReference }
        if (-not (($broad -contains $sid) -or $script:CurrentSidSet.ContainsKey($sid))) { continue }
        $rights = if ($Kind -eq 'Registry') { [string]$rule.RegistryRights } else { [string]$rule.FileSystemRights }
        if ($rights -notmatch '(?i)Write|Modify|FullControl|Delete|Create|Append|ChangePermissions|TakeOwnership|SetValue') { continue }
        $line = "Sid=$sid Type=$($rule.AccessControlType) Rights=$rights Inherited=$($rule.IsInherited)"
        if ($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Deny) { [void]$deny.Add($line) }
        else { [void]$allow.Add($line) }
    }
    $signal = [pscustomobject][ordered]@{
        Path  = $Path
        Owner = [string]$acl.Owner
        Allow = $allow.ToArray()
        Deny  = $deny.ToArray()
        State = 'acl_signal_only_effective_access_not_proven'
    }
    $script:AclCache[$key] = $signal
    return $signal
}

function Format-AclSignal {
    param([Parameter(Mandatory = $true)][object]$Signal)
    $lines = @("Object=$($Signal.Path)", "Owner=$($Signal.Owner)", "State=$($Signal.State)")
    foreach ($line in @($Signal.Allow)) { $lines += "Allow=$line" }
    foreach ($line in @($Signal.Deny)) { $lines += "Deny=$line" }
    return ($lines -join "`n")
}

function Add-AclFinding {
    param(
        [Parameter(Mandatory = $true)][string]$Category,
        [Parameter(Mandatory = $true)][string]$Title,
        [Parameter(Mandatory = $true)][object]$Signal,
        [Parameter(Mandatory = $true)][string]$Context,
        [ValidateSet('CRIT', 'HIGH', 'MED', 'LOW')][string]$Severity = 'HIGH'
    )
    if (@($Signal.Allow).Count -eq 0) { return }
    Add-Finding -Severity $Severity -Category $Category -Title $Title `
        -Evidence ((Format-AclSignal -Signal $Signal) + "`nContext=$Context") `
        -NextCheck 'Verify exact effective access, deny ACEs, integrity level, trigger conditions, and that the privileged consumer uses this same object.'
}

function Expand-CommandPath {
    param([AllowNull()][string]$CommandLine)
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return $null }
    $expanded = [Environment]::ExpandEnvironmentVariables($CommandLine.Trim())
    if ($expanded -match '^(?i)\\SystemRoot\\') { $expanded = $env:SystemRoot + $expanded.Substring(11) }
    elseif ($expanded -match '^(?i)System32\\') { $expanded = Join-Path $env:SystemRoot $expanded }
    if ($expanded -match '^\s*"([^"]+\.(?:exe|com|bat|cmd|ps1|vbs|js))"') { return $matches[1] }
    if ($expanded -match '^\s*([A-Za-z]:\\.*?\.(?:exe|com|bat|cmd|ps1|vbs|js))(?:\s|$)') { return $matches[1] }
    return $null
}

function Get-UnquotedCandidates {
    param([string]$RawCommand, [string]$ImagePath)
    if ([string]::IsNullOrWhiteSpace($RawCommand) -or $RawCommand.TrimStart().StartsWith('"')) { return @() }
    if ($ImagePath -notmatch '\s') { return @() }
    $parts = $ImagePath -split ' '
    $result = New-Object 'System.Collections.Generic.List[string]'
    for ($i = 0; $i -lt ($parts.Count - 1); $i++) {
        $candidate = ($parts[0..$i] -join ' ')
        if ($candidate -notmatch '(?i)\.exe$') { $candidate += '.exe' }
        if ($candidate -ne $ImagePath) { [void]$result.Add($candidate) }
    }
    return $result.ToArray()
}

function Test-PrivilegedServiceAccount {
    param([string]$Account)
    return ($Account -match '^(?i)(LocalSystem|\.\\LocalSystem|NT AUTHORITY\\SYSTEM|LocalService|NT AUTHORITY\\LocalService|NetworkService|NT AUTHORITY\\NetworkService)$')
}

function Collect-Services {
    $services = Invoke-Check -Name 'Win32_Service' -ScriptBlock {
        Get-CimInstance -ClassName Win32_Service -Property Name, DisplayName, StartName, StartMode, State, PathName
    }
    $lines = New-Object 'System.Collections.Generic.List[string]'
    foreach ($service in @($services | Sort-Object Name)) {
        if (-not (Test-PrivilegedServiceAccount -Account $service.StartName)) { continue }
        $image = Expand-CommandPath -CommandLine $service.PathName
        [void]$lines.Add("Service=$($service.Name) Account=$($service.StartName) Mode=$($service.StartMode) State=$($service.State) Image=$image")
        $inspect = ($Mode -eq 'Full') -or ($service.StartMode -eq 'Auto') -or ($service.State -eq 'Running')
        if (-not $inspect -or -not $image -or -not (Test-SafeLocalPath -Path $image)) { continue }
        if (Test-Path -LiteralPath $image -PathType Leaf) {
            $fileAcl = Get-AclSignal -Path $image
            Add-AclFinding -Category 'service' -Title "Privileged service image has a write-like ACL signal: $($service.Name)" `
                -Signal $fileAcl -Context "Account=$($service.StartName); Mode=$($service.StartMode); State=$($service.State)"
        }
        $parent = Split-Path -Parent $image
        if ($parent -and (Test-Path -LiteralPath $parent -PathType Container)) {
            $parentAcl = Get-AclSignal -Path $parent
            Add-AclFinding -Category 'service' -Title "Privileged service directory has a write-like ACL signal: $($service.Name)" `
                -Signal $parentAcl -Context "Image=$image; Account=$($service.StartName)"
        }
        $unquoted = @(Get-UnquotedCandidates -RawCommand $service.PathName -ImagePath $image)
        if ($unquoted.Count -gt 0) {
            $controlledCandidates = New-Object 'System.Collections.Generic.List[string]'
            foreach ($candidate in $unquoted) {
                $candidateParent = Split-Path -Parent $candidate
                if ($candidateParent -and (Test-Path -LiteralPath $candidateParent -PathType Container)) {
                    $signal = Get-AclSignal -Path $candidateParent
                    if (@($signal.Allow).Count -gt 0) {
                        [void]$controlledCandidates.Add("Candidate=$candidate`n$(Format-AclSignal $signal)")
                    }
                }
            }
            if ($controlledCandidates.Count -gt 0) {
                Add-Finding -Severity 'HIGH' -Category 'unquoted-service-path' `
                    -Title "Unquoted privileged service path plus write-like directory ACL: $($service.Name)" `
                    -Evidence ("RawPath=$(Sanitize-Text $service.PathName)`n" + ($controlledCandidates.ToArray() -join "`n")) `
                    -NextCheck 'Confirm the exact SCM candidate resolution order and effective create/replace rights. Do not create a file until an authorized disposable lab validation.'
            }
            else {
                Add-Finding -Severity 'MED' -Category 'unquoted-service-path' `
                    -Title "Unquoted privileged service path: $($service.Name)" `
                    -Evidence "RawPath=$(Sanitize-Text $service.PathName); Candidates=$($unquoted -join ', ')" `
                    -NextCheck 'Check each candidate parent with effective-access tooling and confirm the service can be triggered under the observed account.'
            }
        }
        if ($Mode -eq 'Full' -and $image -notlike "$env:windir\*") {
            $serviceKey = "Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\$($service.Name)"
            if (Test-Path -LiteralPath $serviceKey) {
                $keyAcl = Get-AclSignal -Path $serviceKey -Kind Registry
                Add-AclFinding -Category 'service-registry' -Title "Service registry key has a write-like ACL signal: $($service.Name)" `
                    -Signal $keyAcl -Context "Account=$($service.StartName); Image=$image"
            }
        }
    }
    Add-Section -Title 'Privileged services' -Lines $lines.ToArray()
}

function Get-TaskPaths {
    param([string]$Execute, [string]$Arguments)
    $paths = New-Object 'System.Collections.Generic.List[string]'
    $image = Expand-CommandPath -CommandLine $Execute
    if ($image) { [void]$paths.Add($image) }
    if ($Arguments) {
        foreach ($match in [regex]::Matches($Arguments, '(?i)([A-Za-z]:\\[^"'']+?\.(?:ps1|bat|cmd|vbs|js|exe))')) {
            [void]$paths.Add($match.Groups[1].Value.Trim())
        }
    }
    return @($paths.ToArray() | Select-Object -Unique)
}

function Collect-ScheduledTasks {
    if (-not (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue)) {
        [void]$script:Errors.Add([pscustomobject]@{ Check='Scheduled tasks'; Error='Get-ScheduledTask is unavailable.' })
        return
    }
    $tasks = Invoke-Check -Name 'Get-ScheduledTask' -ScriptBlock { Get-ScheduledTask }
    $lines = New-Object 'System.Collections.Generic.List[string]'
    foreach ($task in @($tasks)) {
        $userId = [string]$task.Principal.UserId
        $runLevel = [string]$task.Principal.RunLevel
        $privileged = ($userId -match '^(?i)(SYSTEM|S-1-5-18|NT AUTHORITY\\SYSTEM)$') -or ($runLevel -eq 'Highest')
        if (-not $privileged) { continue }
        foreach ($action in @($task.Actions)) {
            $paths = @(Get-TaskPaths -Execute ([string]$action.Execute) -Arguments ([string]$action.Arguments))
            if ($Mode -eq 'Quick' -and $task.TaskPath -like '\Microsoft\Windows\*') {
                $outsideWindows = @($paths | Where-Object { $_ -notlike "$env:windir\*" })
                if ($outsideWindows.Count -eq 0) { continue }
            }
            [void]$lines.Add("Task=$($task.TaskPath)$($task.TaskName) Principal=$userId RunLevel=$runLevel Execute=$($action.Execute)")
            if ($paths.Count -eq 0 -and $action.Execute) {
                Add-Finding -Severity 'MED' -Category 'scheduled-task' `
                    -Title "Privileged task has a relative or unresolved action: $($task.TaskName)" `
                    -Evidence "Task=$($task.TaskPath)$($task.TaskName); Principal=$userId; Execute=$(Sanitize-Text $action.Execute)" `
                    -NextCheck 'Resolve the Windows working directory, PATH, COM handler, and exact action object; confirm a user-controlled search location.'
            }
            foreach ($path in $paths) {
                if (-not (Test-SafeLocalPath -Path $path)) { continue }
                if (Test-Path -LiteralPath $path -PathType Leaf) {
                    $fileAcl = Get-AclSignal -Path $path
                    Add-AclFinding -Category 'scheduled-task' -Title "Privileged task artifact has a write-like ACL signal: $($task.TaskName)" `
                        -Signal $fileAcl -Context "Principal=$userId; RunLevel=$runLevel; Task=$($task.TaskPath)$($task.TaskName)"
                }
                $parent = Split-Path -Parent $path
                if ($parent -and (Test-Path -LiteralPath $parent -PathType Container)) {
                    $parentAcl = Get-AclSignal -Path $parent
                    Add-AclFinding -Category 'scheduled-task' -Title "Privileged task directory has a write-like ACL signal: $($task.TaskName)" `
                        -Signal $parentAcl -Context "Artifact=$path; Principal=$userId"
                }
            }
        }
    }
    Add-Section -Title 'Privileged scheduled tasks' -Lines $lines.ToArray()
}

function Get-RegistryDword {
    param([string]$Path, [string]$Name)
    try {
        $script:Stats.ChecksRun++
        return Get-ItemPropertyValue -LiteralPath $Path -Name $Name -ErrorAction Stop
    }
    catch { return $null }
}

function Collect-Policies {
    $system = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $values = [ordered]@{
        EnableLUA                   = Get-RegistryDword $system 'EnableLUA'
        ConsentPromptBehaviorAdmin = Get-RegistryDword $system 'ConsentPromptBehaviorAdmin'
        PromptOnSecureDesktop      = Get-RegistryDword $system 'PromptOnSecureDesktop'
        FilterAdministratorToken   = Get-RegistryDword $system 'FilterAdministratorToken'
        AlwaysInstallElevatedHKLM  = Get-RegistryDword 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated'
        AlwaysInstallElevatedHKCU  = Get-RegistryDword 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated'
    }
    $lines = @()
    foreach ($key in $values.Keys) { $lines += "$key=$($values[$key])" }
    Add-Section -Title 'UAC and installer policy' -Lines $lines
    if ($values.AlwaysInstallElevatedHKLM -eq 1 -and $values.AlwaysInstallElevatedHKCU -eq 1) {
        Add-Finding -Severity 'CRIT' -Category 'installer-policy' `
            -Title 'AlwaysInstallElevated is enabled in both HKLM and HKCU' `
            -Evidence 'HKLM=1; HKCU=1; no MSI was created or executed.' `
            -NextCheck 'Verify the effective policy on the exact lab build. If validation is allowed, use a disposable snapshot and a harmless protected canary rather than a shell payload.'
    }
    if ($values.EnableLUA -eq 0) {
        Add-Finding -Severity 'LOW' -Category 'uac-policy' -Title 'UAC is disabled' -Evidence 'EnableLUA=0' `
            -NextCheck 'Interpret filtered-administrator findings carefully; UAC state changes the starting boundary but does not itself prove standard-user LPE.'
    }
}

function Collect-Autoruns {
    $keys = @(
        'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
    )
    $lines = New-Object 'System.Collections.Generic.List[string]'
    foreach ($key in $keys) {
        if (-not (Test-Path -LiteralPath $key)) { continue }
        $item = Invoke-Check -Name "Autorun key names: $key" -ScriptBlock { Get-Item -LiteralPath $key }
        if ($item) { [void]$lines.Add("Key=$key ValueNames=$(@($item.Property) -join ',')") }
        $signal = Get-AclSignal -Path $key -Kind Registry
        Add-AclFinding -Category 'autorun-registry' -Title 'Machine autorun key has a write-like ACL signal' `
            -Signal $signal -Context 'Machine Run/RunOnce processing at interactive logon'
    }
    $commonStartup = [Environment]::GetFolderPath('CommonStartup')
    $userStartup = [Environment]::GetFolderPath('Startup')
    foreach ($folder in @($commonStartup, $userStartup)) {
        if (-not $folder -or -not (Test-Path -LiteralPath $folder -PathType Container)) { continue }
        $names = Invoke-Check -Name "Startup folder names: $folder" -ScriptBlock {
            Get-ChildItem -LiteralPath $folder -File -Force | Select-Object -ExpandProperty Name
        }
        [void]$lines.Add("Folder=$folder Files=$(@($names) -join ',')")
    }
    if ($commonStartup -and (Test-Path -LiteralPath $commonStartup -PathType Container)) {
        $startupAcl = Get-AclSignal -Path $commonStartup
        Add-AclFinding -Category 'startup-folder' -Title 'Common Startup folder has a write-like ACL signal' `
            -Signal $startupAcl -Context 'All-users interactive logon startup'
    }
    Add-Section -Title 'Machine autorun surfaces (value names only)' -Lines $lines.ToArray()
}

function Get-NearestExistingParent {
    param([string]$Path)
    $candidate = $Path
    while ($candidate) {
        if (Test-Path -LiteralPath $candidate -PathType Container) { return $candidate }
        $parent = Split-Path -Parent $candidate
        if ($parent -eq $candidate) { break }
        $candidate = $parent
    }
    return $null
}

function Collect-Path {
    $machinePath = Invoke-Check -Name 'Machine PATH' -ScriptBlock { [Environment]::GetEnvironmentVariable('Path', 'Machine') }
    $userPath = Invoke-Check -Name 'User PATH' -ScriptBlock { [Environment]::GetEnvironmentVariable('Path', 'User') }
    $lines = @("MachinePath=$machinePath", "UserPath=$userPath")
    $entries = @($machinePath -split ';' | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.Trim().Trim('"')) } | Where-Object { $_ } | Select-Object -Unique)
    foreach ($entry in $entries) {
        if (-not (Test-SafeLocalPath -Path $entry)) {
            $lines += "Entry=$entry State=unresolved_or_nonlocal_skipped"
            continue
        }
        if (Test-Path -LiteralPath $entry -PathType Container) {
            $signal = Get-AclSignal -Path $entry
            $lines += "Entry=$entry Owner=$($signal.Owner) State=$($signal.State)"
            Add-AclFinding -Category 'machine-path' -Title "Machine PATH directory has a write-like ACL signal: $entry" `
                -Signal $signal -Context 'Potential basename resolution by a privileged process'
        }
        else {
            $parent = Get-NearestExistingParent -Path $entry
            $lines += "Entry=$entry State=missing ExistingParent=$parent"
            if ($parent) {
                $signal = Get-AclSignal -Path $parent
                if (@($signal.Allow).Count -gt 0) {
                    Add-Finding -Severity 'MED' -Category 'machine-path' `
                        -Title "Missing machine PATH entry has a write-like ancestor ACL: $entry" `
                        -Evidence "MissingEntry=$entry`n$(Format-AclSignal $signal)" `
                        -NextCheck 'Identify a privileged process that inherits this PATH and calls a command by basename; do not create the missing directory during reconnaissance.'
                }
            }
        }
    }
    Add-Section -Title 'Machine and user PATH trust chain' -Lines $lines
}

function Collect-CredentialClues {
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    if (Test-Path -LiteralPath $winlogon) {
        $item = Invoke-Check -Name 'Winlogon property names' -ScriptBlock { Get-Item -LiteralPath $winlogon }
        $propertyNames = @($item.Property)
        $interestingNames = @($propertyNames | Where-Object { $_ -in @('AutoAdminLogon', 'DefaultUserName', 'DefaultDomainName', 'DefaultPassword') })
        [void]$lines.Add("WinlogonPropertyNames=$($interestingNames -join ',')")
        if ($interestingNames -contains 'DefaultPassword') {
            Add-Finding -Severity 'HIGH' -Category 'credential-clue' `
                -Title 'Winlogon DefaultPassword value exists' `
                -Evidence 'Registry value name is present; value data was not read or retained.' `
                -NextCheck 'On the authorized lab target, manually assess whether the configured account has higher privileges. Avoid copying the password into reports.'
        }
    }

    $candidateFiles = @(
        "$env:windir\Panther\Unattend.xml",
        "$env:windir\Panther\Unattend\Unattend.xml",
        "$env:windir\System32\Sysprep\unattend.xml",
        "$env:SystemDrive\unattend.xml",
        "$env:SystemDrive\Windows.old\Windows\Panther\Unattend.xml"
    )
    foreach ($path in $candidateFiles) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
        $item = Invoke-Check -Name "Credential clue metadata: $path" -ScriptBlock { Get-Item -LiteralPath $path -Force }
        $signal = Get-AclSignal -Path $path
        [void]$lines.Add("CandidateFile=$path Size=$($item.Length) Owner=$($signal.Owner) ContentRead=false")
        Add-Finding -Severity 'MED' -Category 'credential-clue' `
            -Title "Unattended-installation file exists: $path" `
            -Evidence "Path=$path; Size=$($item.Length); Content was not read." `
            -NextCheck 'Review only in the authorized lab and redact any credentials immediately; test reuse manually rather than storing values in the report.'
    }

    try {
        $historyPath = (Get-PSReadLineOption -ErrorAction Stop).HistorySavePath
        if ($historyPath -and (Test-Path -LiteralPath $historyPath -PathType Leaf)) {
            $historyItem = Get-Item -LiteralPath $historyPath -Force
            [void]$lines.Add("PowerShellHistory=$historyPath Size=$($historyItem.Length) ContentRead=false")
            Add-Finding -Severity 'LOW' -Category 'user-trail' `
                -Title 'PowerShell history file exists' `
                -Evidence "Path=$historyPath; Size=$($historyItem.Length); Content was not read." `
                -NextCheck 'Manually inspect only relevant commands on the authorized target and avoid retaining secrets in notes.'
        }
    }
    catch { }

    if (Get-Command cmdkey.exe -ErrorAction SilentlyContinue) {
        $cmdkey = Invoke-Check -Name 'Credential Manager references' -ScriptBlock { & cmdkey.exe /list 2>$null }
        $safeLines = @($cmdkey | Where-Object { $_ -match '(?i)Target:|Type:|User:' })
        foreach ($line in $safeLines) { [void]$lines.Add("CredentialReference=$(Sanitize-Text $line)") }
    }

    $secretNames = @([Environment]::GetEnvironmentVariables().Keys | Where-Object { $_ -match '(?i)pass(word)?|passwd|secret|token|api[_-]?key|credential' } | Sort-Object)
    if ($secretNames.Count -gt 0) {
        [void]$lines.Add("CredentialLikeEnvironmentNames=$($secretNames -join ',') ValuesRead=false")
        Add-Finding -Severity 'MED' -Category 'credential-clue' `
            -Title 'Credential-like environment variable names are present' `
            -Evidence "Names=$($secretNames -join ','); values were not read or retained." `
            -NextCheck 'Trace where each variable is defined and whether it is reused by a higher-privilege service; keep values out of reports.'
    }
    Add-Section -Title 'Credential clues (values and file contents not collected)' -Lines $lines.ToArray()
}

function Resolve-SystemPath {
    param([string]$Path)
    if (-not $Path) { return $null }
    $resolved = [Environment]::ExpandEnvironmentVariables($Path.Trim().Trim('"'))
    if ($resolved -match '^(?i)\\SystemRoot\\') { $resolved = $env:SystemRoot + $resolved.Substring(11) }
    if ($resolved -match '^(?i)System32\\') { $resolved = Join-Path $env:SystemRoot $resolved }
    return $resolved
}

function Collect-Drivers {
    $drivers = Invoke-Check -Name 'Win32_SystemDriver' -ScriptBlock {
        Get-CimInstance -ClassName Win32_SystemDriver -Property Name, DisplayName, State, StartMode, PathName
    }
    $lines = New-Object 'System.Collections.Generic.List[string]'
    foreach ($driver in @($drivers | Sort-Object Name)) {
        $path = Resolve-SystemPath $driver.PathName
        if ($Mode -eq 'Quick') {
            if ($driver.State -eq 'Running') { [void]$lines.Add("Driver=$($driver.Name) State=$($driver.State) Mode=$($driver.StartMode) Path=$path") }
            continue
        }
        $version = ''
        $company = ''
        $signature = ''
        if ($path -and (Test-SafeLocalPath $path) -and (Test-Path -LiteralPath $path -PathType Leaf)) {
            $item = Invoke-Check -Name "Driver metadata: $path" -ScriptBlock { Get-Item -LiteralPath $path -Force }
            if ($item) { $version = $item.VersionInfo.FileVersion; $company = $item.VersionInfo.CompanyName }
            if (Get-Command Get-AuthenticodeSignature -ErrorAction SilentlyContinue) {
                $sig = Invoke-Check -Name "Driver signature: $path" -ScriptBlock { Get-AuthenticodeSignature -LiteralPath $path }
                if ($sig) { $signature = "$($sig.Status):$($sig.SignerCertificate.Subject)" }
            }
            $signal = Get-AclSignal -Path $path
            Add-AclFinding -Category 'driver' -Title "Registered driver image has a write-like ACL signal: $($driver.Name)" `
                -Signal $signal -Context "State=$($driver.State); Mode=$($driver.StartMode); Version=$version"
        }
        [void]$lines.Add("Driver=$($driver.Name) State=$($driver.State) Mode=$($driver.StartMode) Version=$version Company=$company Signature=$signature Path=$path")
    }
    Add-Section -Title 'Driver inventory' -Lines $lines.ToArray()
}

function Collect-LoopbackListeners {
    if (-not (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue)) { return }
    $listeners = Invoke-Check -Name 'Loopback listeners' -ScriptBlock {
        Get-NetTCPConnection -State Listen | Where-Object { $_.LocalAddress -in @('127.0.0.1', '::1') }
    }
    $lines = New-Object 'System.Collections.Generic.List[string]'
    foreach ($listener in @($listeners | Sort-Object LocalPort)) {
        $name = ''
        try { $name = (Get-Process -Id $listener.OwningProcess -ErrorAction Stop).ProcessName } catch { }
        [void]$lines.Add("Address=$($listener.LocalAddress):$($listener.LocalPort) PID=$($listener.OwningProcess) Process=$name")
    }
    Add-Section -Title 'Loopback-only listeners' -Lines $lines.ToArray()
    if ($lines.Count -gt 0) {
        Add-Finding -Severity 'LOW' -Category 'local-service' `
            -Title 'Loopback-only services expand the local attack surface' `
            -Evidence (($lines.ToArray() | Select-Object -First 20) -join "`n") `
            -NextCheck 'Identify the owning service account and exact product version before any authorized local protocol testing.'
    }
}

function Collect-InstalledSoftware {
    if ($Mode -ne 'Full') {
        Add-Section -Title 'Installed software metadata' -Lines @('Skipped in Quick mode. Full mode reads uninstall registry metadata and never queries Win32_Product.')
        return
    }
    $roots = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
    )
    $lines = New-Object 'System.Collections.Generic.List[string]'
    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        $keys = Invoke-Check -Name "Software registry: $root" -ScriptBlock { Get-ChildItem -LiteralPath $root }
        foreach ($key in @($keys)) {
            try {
                $name = Get-ItemPropertyValue -LiteralPath $key.PSPath -Name DisplayName -ErrorAction Stop
                $softwareVersion = Get-ItemPropertyValue -LiteralPath $key.PSPath -Name DisplayVersion -ErrorAction SilentlyContinue
                $publisher = Get-ItemPropertyValue -LiteralPath $key.PSPath -Name Publisher -ErrorAction SilentlyContinue
                if ($name) { [void]$lines.Add("Name=$name Version=$softwareVersion Publisher=$publisher") }
            }
            catch { }
        }
    }
    Add-Section -Title 'Installed software metadata' -Lines ($lines.ToArray() | Sort-Object -Unique)
}

function Invoke-DemoData {
    Add-Section -Title 'Synthetic Windows host' -Lines @(
        'ComputerName=DEMO-WIN11',
        'OS=Windows 11 Pro',
        'Build=26100.0000',
        'Identity=DEMO\student',
        'Integrity=Medium',
        'ExampleArgument=--password DemoSecretValue'
    )
    Add-Section -Title 'Synthetic service evidence' -Lines @(
        'Service=DemoUpdater Account=LocalSystem Mode=Auto Image=C:\Program Files\Demo App\updater.exe',
        'ACL signal only; effective access intentionally remains unproven.'
    )
    Add-Finding -Severity 'HIGH' -Category 'service' `
        -Title 'Synthetic privileged service directory ACL signal' `
        -Evidence "Object=C:\Program Files\Demo App`nAllow=BUILTIN\Users Modify`nConsumer=LocalSystem" `
        -NextCheck 'Confirm exact effective access and that the service consumes this same object.'
    Add-Finding -Severity 'MED' -Category 'scheduled-task' `
        -Title 'Synthetic relative SYSTEM task action' `
        -Evidence 'Task=\Demo\Maintenance; Execute=helper.exe; Principal=SYSTEM' `
        -NextCheck 'Resolve the task working directory and PATH, then verify control of the exact resolved helper.'
    return [pscustomobject][ordered]@{
        ComputerName = 'DEMO-WIN11'
        OS           = 'Windows 11 Pro (synthetic)'
        Version      = '10.0.26100'
        Build        = '26100.0000'
        Architecture = 'x64'
        Identity     = 'DEMO\student'
        Integrity    = 'Medium'
        IsAdmin      = $false
    }
}

function Get-SeverityCount {
    param([string]$Severity)
    return @($script:Findings | Where-Object { $_.Severity -eq $Severity }).Count
}

function Get-ReportObject {
    param([object]$HostContext)
    return [pscustomobject][ordered]@{
        SchemaVersion = 'lpe-scope-oscp-v1'
        Tool          = 'LPE-Scope Windows'
        ToolVersion   = $script:ToolVersion
        GeneratedAt   = [DateTimeOffset]::Now.ToString('o')
        Mode          = $Mode
        Demo          = [bool]$Demo
        ReadOnly      = $true
        Host          = $HostContext
        Summary       = [ordered]@{
            Total    = $script:Findings.Count
            Critical = Get-SeverityCount 'CRIT'
            High     = Get-SeverityCount 'HIGH'
            Medium   = Get-SeverityCount 'MED'
            Low      = Get-SeverityCount 'LOW'
        }
        SafetyStats   = $script:Stats
        Findings      = $script:Findings.ToArray()
        Errors        = $script:Errors.ToArray()
        Sections      = $script:Sections.ToArray()
        Notes         = @(
            'Findings are prioritized reconnaissance candidates, not proof of exploitability.',
            'ACL matches are signals only; evaluate deny ACEs, inheritance, integrity level, and exact effective access.',
            'No service/task/installer/device/IPC endpoint was triggered and no network requests were made.',
            'Credential values and file contents are excluded; credential-like text is redacted before retention.'
        )
    }
}

function Resolve-OutputPath {
    param([string]$Path)
    if ($Path -match '^(\\\\|\\\\\?\\|\\\\\.\\)') { throw "UNC and device output paths are refused: $Path" }
    $full = [IO.Path]::GetFullPath($Path)
    $directory = Split-Path -Parent $full
    if (-not (Test-Path -LiteralPath $directory -PathType Container)) {
        [void](New-Item -ItemType Directory -Path $directory -Force)
    }
    return $full
}

function Write-Utf8File {
    param([string]$Path, [string]$Content)
    $full = Resolve-OutputPath $Path
    [IO.File]::WriteAllText($full, $Content, (New-Object Text.UTF8Encoding($false)))
    return $full
}

function Write-TextReportFile {
    param([object]$Report, [string]$Path)
    $builder = New-Object Text.StringBuilder
    [void]$builder.AppendLine('LPE-SCOPE WINDOWS - OSCP RECON')
    [void]$builder.AppendLine("Generated=$($Report.GeneratedAt)")
    [void]$builder.AppendLine("Host=$($Report.Host.ComputerName) Build=$($Report.Host.Build) Mode=$($Report.Mode)")
    [void]$builder.AppendLine('ReadOnly=true NetworkRequests=0 TargetMutations=0 ExploitsExecuted=0')
    [void]$builder.AppendLine('')
    [void]$builder.AppendLine("ACTION QUEUE - $($Report.Summary.Total) candidates")
    foreach ($severity in @('CRIT', 'HIGH', 'MED', 'LOW')) {
        foreach ($finding in @($Report.Findings | Where-Object { $_.Severity -eq $severity })) {
            [void]$builder.AppendLine('')
            [void]$builder.AppendLine("[$severity] $($finding.Title) ($($finding.Category))")
            [void]$builder.AppendLine("Evidence: $($finding.Evidence)")
            [void]$builder.AppendLine("Next: $($finding.NextCheck)")
        }
    }
    [void]$builder.AppendLine('')
    [void]$builder.AppendLine('EVIDENCE NOTEBOOK')
    $index = 0
    foreach ($section in $Report.Sections) {
        $index++
        [void]$builder.AppendLine('')
        [void]$builder.AppendLine(("## {0:D2} - {1}" -f $index, $section.Title))
        foreach ($line in $section.Lines) { [void]$builder.AppendLine($line) }
    }
    [void]$builder.AppendLine('')
    [void]$builder.AppendLine('COLLECTOR ERRORS')
    foreach ($entry in $Report.Errors) { [void]$builder.AppendLine("- $($entry.Check): $($entry.Error)") }
    [void]$builder.AppendLine('')
    [void]$builder.AppendLine('SAFETY STATS')
    foreach ($key in $Report.SafetyStats.Keys) { [void]$builder.AppendLine("$key=$($Report.SafetyStats[$key])") }
    [void]$builder.AppendLine('')
    foreach ($note in $Report.Notes) { [void]$builder.AppendLine("NOTE: $note") }
    return Write-Utf8File -Path $Path -Content $builder.ToString()
}

function Html-Encode {
    param([AllowNull()][object]$Value)
    return [Net.WebUtility]::HtmlEncode([string]$Value)
}

function Write-HtmlReportFile {
    param([object]$Report, [string]$Path)
    $builder = New-Object Text.StringBuilder
    [void]$builder.AppendLine('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>LPE-Scope Windows</title><style>')
    [void]$builder.AppendLine(':root{--bg:#08111f;--panel:#111d30;--panel2:#172842;--text:#eaf1fb;--muted:#9fb2ca;--blue:#54b8ff;--crit:#ff4d6d;--high:#ff9f43;--med:#ffd166;--low:#6ee7a2;--line:#29415f}*{box-sizing:border-box}body{margin:0;background:linear-gradient(145deg,#07101c,#0c1930 62%,#102541);color:var(--text);font:15px/1.55 ui-monospace,SFMono-Regular,Consolas,"Liberation Mono",monospace}main{max-width:1180px;margin:auto;padding:34px 22px 70px}header{border:1px solid var(--line);border-radius:18px;padding:26px;background:rgba(17,29,48,.95);box-shadow:0 20px 55px #0007}h1{margin:0 0 6px;font-size:30px}.accent{color:var(--blue)}.subtitle,.meta{color:var(--muted)}.meta{margin-top:16px;display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:8px}.stats{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin:18px 0}.stat{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:15px}.stat b{display:block;font-size:25px}.crit b,.badge.crit{color:var(--crit)}.high b,.badge.high{color:var(--high)}.med b,.badge.med{color:var(--med)}.low b,.badge.low{color:var(--low)}section{margin-top:28px}h2{font-size:19px;margin:0 0 12px}.finding{background:var(--panel);border:1px solid var(--line);border-left:5px solid var(--line);border-radius:12px;padding:16px 18px;margin:11px 0}.finding.crit{border-left-color:var(--crit)}.finding.high{border-left-color:var(--high)}.finding.med{border-left-color:var(--med)}.finding.low{border-left-color:var(--low)}.badge{font-weight:800;margin-right:9px}.cat{color:var(--muted);font-size:12px}h3{display:inline;font-size:15px}dl{margin:11px 0 0;display:grid;grid-template-columns:90px 1fr;gap:5px 12px}dt{color:var(--muted)}dd{margin:0;white-space:pre-wrap;overflow-wrap:anywhere}details{background:var(--panel);border:1px solid var(--line);border-radius:12px;margin:10px 0;overflow:hidden}summary{cursor:pointer;padding:14px 17px;background:var(--panel2);font-weight:700}pre{margin:0;padding:16px;white-space:pre-wrap;overflow-wrap:anywhere;color:#d7e2f0;font:13px/1.45 ui-monospace,SFMono-Regular,Consolas,monospace}.notice{border:1px solid #755c20;background:#261f0d;padding:13px 16px;border-radius:12px;color:#ffe6a2}footer{color:var(--muted);margin-top:28px;font-size:12px}@media(max-width:760px){.stats{grid-template-columns:repeat(2,1fr)}dl{grid-template-columns:1fr}main{padding:18px 12px 45px}}</style></head><body><main>')
    [void]$builder.AppendLine("<header><h1>LPE-<span class='accent'>SCOPE</span> / WINDOWS</h1><div class='subtitle'>OSCP-focused, read-only, prioritized reconnaissance</div><div class='meta'><div>Host: <b>$(Html-Encode $Report.Host.ComputerName)</b></div><div>OS: <b>$(Html-Encode $Report.Host.OS)</b></div><div>Build: <b>$(Html-Encode $Report.Host.Build)</b></div><div>Identity: <b>$(Html-Encode $Report.Host.Identity)</b></div><div>Mode: <b>$(Html-Encode $Report.Mode)</b></div><div>Generated: <b>$(Html-Encode $Report.GeneratedAt)</b></div></div></header>")
    [void]$builder.AppendLine("<div class='stats'><div class='stat'><b>$($Report.Summary.Total)</b>Total</div><div class='stat crit'><b>$($Report.Summary.Critical)</b>Critical</div><div class='stat high'><b>$($Report.Summary.High)</b>High</div><div class='stat med'><b>$($Report.Summary.Medium)</b>Medium</div><div class='stat low'><b>$($Report.Summary.Low)</b>Low</div></div><div class='notice'>Candidates are not proof of exploitability. No state-changing validation was performed.</div>")
    [void]$builder.AppendLine('<section><h2>Action queue</h2>')
    foreach ($severity in @('CRIT', 'HIGH', 'MED', 'LOW')) {
        foreach ($finding in @($Report.Findings | Where-Object { $_.Severity -eq $severity })) {
            $class = $finding.Severity.ToLowerInvariant()
            [void]$builder.AppendLine("<article class='finding $class'><span class='badge $class'>[$(Html-Encode $finding.Severity)]</span><h3>$(Html-Encode $finding.Title)</h3> <span class='cat'>$(Html-Encode $finding.Category)</span><dl><dt>Evidence</dt><dd>$(Html-Encode $finding.Evidence)</dd><dt>Next</dt><dd>$(Html-Encode $finding.NextCheck)</dd></dl></article>")
        }
    }
    [void]$builder.AppendLine('</section><section><h2>Evidence notebook</h2>')
    $index = 0
    foreach ($section in $Report.Sections) {
        $index++
        [void]$builder.AppendLine(("<details><summary>{0:D2} - {1}</summary><pre>{2}</pre></details>" -f $index, (Html-Encode $section.Title), (Html-Encode ($section.Lines -join "`n"))))
    }
    [void]$builder.AppendLine('</section><section><h2>Collector errors</h2>')
    if (@($Report.Errors).Count -eq 0) { [void]$builder.AppendLine('<div class="finding low">No collector errors recorded.</div>') }
    foreach ($entry in $Report.Errors) { [void]$builder.AppendLine("<article class='finding med'><h3>$(Html-Encode $entry.Check)</h3><pre>$(Html-Encode $entry.Error)</pre></article>") }
    [void]$builder.AppendLine('</section><section><h2>Safety stats</h2><details open><summary>Measured activity</summary><pre>')
    foreach ($key in $Report.SafetyStats.Keys) { [void]$builder.AppendLine("$(Html-Encode $key)=$(Html-Encode $Report.SafetyStats[$key])") }
    [void]$builder.AppendLine('</pre></details></section><footer>Generated by LPE-Scope Windows. NetworkRequests=0; TargetMutations=0; ExploitsExecuted=0; SecretsRetained=0.</footer></main></body></html>')
    return Write-Utf8File -Path $Path -Content $builder.ToString()
}

function Write-JsonReportFile {
    param([object]$Report, [string]$Path)
    return Write-Utf8File -Path $Path -Content ($Report | ConvertTo-Json -Depth 10)
}

function Show-Summary {
    param([object]$Report)
    Write-Ui -Text ''
    Write-Ui -Text '====================================================================' -Level Header
    Write-Ui -Text "ACTION QUEUE - $($Report.Summary.Total) prioritized candidates" -Level Header
    Write-Ui -Text '====================================================================' -Level Header
    foreach ($severity in @('CRIT', 'HIGH', 'MED', 'LOW')) {
        foreach ($finding in @($Report.Findings | Where-Object { $_.Severity -eq $severity })) {
            $level = switch ($severity) { 'CRIT' { 'Critical' } 'HIGH' { 'High' } 'MED' { 'Medium' } default { 'Low' } }
            Write-Ui -Text ''
            Write-Ui -Text "[$severity] $($finding.Title) ($($finding.Category))" -Level $level
            Write-Ui -Text "  Evidence: $($finding.Evidence)"
            Write-Ui -Text "  Next:     $($finding.NextCheck)" -Level Header
        }
    }
    if ($Report.Summary.Total -eq 0) { Write-Ui -Text 'No high-signal candidates found. Continue manual enumeration.' -Level Low }
}

Write-Ui -Text '+--------------------------------------------------------------------+' -Level Header
Write-Ui -Text "| LPE-SCOPE WINDOWS $($script:ToolVersion) - OSCP READ-ONLY RECON" -Level Header
Write-Ui -Text '+--------------------------------------------------------------------+' -Level Header
Write-Ui -Text "  Mode=$Mode Demo=$([bool]$Demo) NetworkRequests=0 TargetMutations=0"

if ($Demo) {
    $hostContext = Invoke-DemoData
}
else {
    $hostContext = Collect-SystemAndToken
    Collect-Policies
    Collect-Services
    Collect-ScheduledTasks
    Collect-Autoruns
    Collect-Path
    Collect-CredentialClues
    Collect-Drivers
    Collect-LoopbackListeners
    Collect-InstalledSoftware
}

$requestedOutputs = 0
foreach ($candidateOutput in @($TextReport, $HtmlReport, $JsonReport)) {
    if (-not [string]::IsNullOrWhiteSpace($candidateOutput)) { $requestedOutputs++ }
}
$script:Stats.OutputFilesWritten = $requestedOutputs
$report = Get-ReportObject -HostContext $hostContext
Show-Summary -Report $report
$written = New-Object 'System.Collections.Generic.List[string]'
if ($TextReport) { [void]$written.Add((Write-TextReportFile -Report $report -Path $TextReport)) }
if ($HtmlReport) { [void]$written.Add((Write-HtmlReportFile -Report $report -Path $HtmlReport)) }
if ($JsonReport) { [void]$written.Add((Write-JsonReportFile -Report $report -Path $JsonReport)) }

Write-Ui -Text ''
Write-Ui -Text ("Completed in {0:N1}s. Checks={1}; NetworkRequests=0; TargetMutations=0; ExploitsExecuted=0." -f (([DateTimeOffset]::Now - $script:StartedAt).TotalSeconds), $script:Stats.ChecksRun) -Level Muted
foreach ($path in $written) { Write-Ui -Text "Report=$path" -Level Muted }
