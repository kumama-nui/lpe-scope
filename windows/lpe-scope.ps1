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
    [ValidateSet('Auto', 'Always', 'Never')]
    [string]$Color = 'Always',
    [ValidateRange(1, 1000)]
    [int]$Top = 10,
    [switch]$Details,
    [switch]$AllFindings,
    [switch]$Quiet,
    [switch]$Demo,
    [switch]$Version
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:ToolVersion = '1.2.0'
if (-not $PSBoundParameters.ContainsKey('Color') -and $env:NO_COLOR) { $Color = 'Never' }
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
$script:FindingGroups = @{}
$script:SuppressedFindings = 0
$script:AclCache = @{}
$script:CurrentSidSet = @{}
$script:DenySidSet = @{}
$script:IdentityNames = @()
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
        [ValidateSet('Normal', 'Header', 'Critical', 'High', 'Medium', 'Low', 'Muted', 'Command')]
        [string]$Level = 'Normal'
    )
    if ($NoColor -or $Color -eq 'Never' -or ($Color -eq 'Auto' -and $env:NO_COLOR)) {
        Write-Host $Text
        return
    }
    if ($Color -eq 'Always') {
        $code = switch ($Level) {
            'Critical' { '1;31' } 'High' { '38;5;208' } 'Medium' { '1;33' }
            'Command' { '1;32' } 'Header' { '1;36' } 'Muted' { '90' } default { '37' }
        }
        Write-Host ("{0}[{1}m{2}{0}[0m" -f [char]27, $code, $Text)
        return
    }
    $consoleColor = switch ($Level) {
        'Header'   { 'Cyan' }
        'Critical' { 'Red' }
        'High'     { 'DarkYellow' }
        'Medium'   { 'Yellow' }
        'Low'      { 'Green' }
        'Muted'    { 'DarkGray' }
        'Command'  { 'Green' }
        default    { 'Gray' }
    }
    Write-Host $Text -ForegroundColor $consoleColor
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
    if ($Details -and -not $Quiet) {
        Write-Ui -Text ''
        Write-Ui -Text ("[{0:D2}] {1}" -f $script:Sections.Count, $Title) -Level Header
        foreach ($line in $limited) { Write-Ui -Text ("  {0}" -f $line) }
    }
}

function Quote-PowerShellLiteral {
    param([string]$Value)
    # Metadata remains one literal argument, even if it contains quotes or $().
    return "'" + $Value.Replace("'", "''") + "'"
}

function Get-ServiceCheckCommands {
    param([string]$Name)
    $literal = Quote-PowerShellLiteral $Name
    return @("sc.exe qc $literal", "sc.exe sdshow $literal")
}

function Get-TaskCheckCommands {
    param([string]$Name, [string]$Path)
    $query = "Get-ScheduledTask -TaskName $(Quote-PowerShellLiteral ([Management.Automation.WildcardPattern]::Escape($Name))) -TaskPath $(Quote-PowerShellLiteral ([Management.Automation.WildcardPattern]::Escape($Path)))"
    return @("$query | Select-Object -ExpandProperty Principal", "$query | Select-Object -ExpandProperty Actions")
}

function Add-Finding {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('CRIT', 'HIGH', 'MED', 'LOW')]
        [string]$Severity,
        [Parameter(Mandatory = $true)][string]$Category,
        [Parameter(Mandatory = $true)][string]$Title,
        [Parameter(Mandatory = $true)][string]$Evidence,
        [Parameter(Mandatory = $true)][string]$NextCheck,
        [string[]]$Commands = @(),
        [string]$GroupKey = ''
    )
    if ($Severity -eq 'LOW') { $script:SuppressedFindings++; return }
    if ($Commands.Count -eq 0) {
        $Commands = switch ($Category) {
            'token' { @('whoami /priv', 'whoami /groups') }
            'installer-policy' { @(
                "reg.exe query 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer' /v AlwaysInstallElevated",
                "reg.exe query 'HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer' /v AlwaysInstallElevated") }
            default { @() }
        }
    }
    if ($Commands.Count -eq 0) { return }
    $safeEvidence = Sanitize-Text $Evidence
    $key = "$Severity|$Category|$Title|$safeEvidence"
    if ($script:FindingKeys.ContainsKey($key)) { return }
    $script:FindingKeys[$key] = $true
    $safeCommands = @($Commands | ForEach-Object { Sanitize-Text $_ } | Select-Object -Unique)
    if ($GroupKey -and $script:FindingGroups.ContainsKey($GroupKey)) {
        $existing = $script:FindingGroups[$GroupKey]
        $rank = @{ CRIT=0; HIGH=1; MED=2; LOW=3 }
        if ($rank[$Severity] -lt $rank[$existing.Severity]) { $existing.Severity = $Severity }
        $existing.Evidence += "`n`n" + $safeEvidence
        $existing.Commands = @(@($existing.Commands) + $safeCommands | Select-Object -Unique)
        return
    }
    $finding = [pscustomobject][ordered]@{
        Severity  = $Severity
        Category  = Sanitize-Text $Category
        Title     = Sanitize-Text $Title
        Evidence  = $safeEvidence
        NextCheck = Sanitize-Text $NextCheck
        Commands  = $safeCommands
    }
    [void]$script:Findings.Add($finding)
    if ($GroupKey) { $script:FindingGroups[$GroupKey] = $finding }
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
        $key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        $metadata = @{}
        foreach ($name in @('ProductName', 'DisplayVersion', 'CurrentBuildNumber', 'UBR', 'EditionID', 'InstallationType')) {
            $metadata[$name] = Get-ItemPropertyValue -LiteralPath $key -Name $name -ErrorAction SilentlyContinue
        }
        [pscustomobject]$metadata
    }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $script:IdentityNames = @($identity.Name, $identity.User.Value, ".\$env:USERNAME", "$env:COMPUTERNAME\$env:USERNAME")
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    $sids = New-Object 'System.Collections.Generic.List[string]'
    if ($identity.User) {
        [void]$sids.Add($identity.User.Value)
        $script:CurrentSidSet[$identity.User.Value] = $true
        $script:DenySidSet[$identity.User.Value] = $true
    }
    foreach ($group in @($identity.Groups)) {
        try {
            [void]$sids.Add($group.Value)
            $script:DenySidSet[$group.Value] = $true
            # IsInRole excludes deny-only/disabled groups from allow-ACE matching.
            if ($principal.IsInRole($group) -and $group.Value -notin @('S-1-5-32-544', 'S-1-5-18')) {
                $script:CurrentSidSet[$group.Value] = $true
            }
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
        if ($drive.DriveType -ne [IO.DriveType]::Fixed) { return $false }
        $full = [IO.Path]::GetFullPath($Path)
        $cursor = [IO.Path]::GetPathRoot($full)
        foreach ($part in @($full.Substring($cursor.Length) -split '\\' | Where-Object { $_ })) {
            $cursor = Join-Path $cursor $part
            $item = Get-Item -LiteralPath $cursor -Force -ErrorAction SilentlyContinue
            if ($null -eq $item) { break }
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return $false }
        }
        return $true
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
    $allow = New-Object 'System.Collections.Generic.List[string]'
    $deny = New-Object 'System.Collections.Generic.List[string]'
    $allowMask = 0L; $denyMask = 0L
    foreach ($rule in @($acl.Access)) {
        try { $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }
        catch { $sid = [string]$rule.IdentityReference }
        $isDeny = ($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Deny)
        if ($isDeny) { if (-not $script:DenySidSet.ContainsKey($sid)) { continue } }
        elseif (-not $script:CurrentSidSet.ContainsKey($sid)) { continue }
        if (($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
        $rights = if ($Kind -eq 'Registry') { $rule.RegistryRights } else { $rule.FileSystemRights }
        # Data/control rights only. WriteAttributes and WriteExtendedAttributes are not code modification.
        $mask = if ($Kind -eq 'Registry') { 0xC0002 } else { 0xC0006 }
        if (([long]$rights -band $mask) -eq 0) { continue }
        $line = "Sid=$sid Type=$($rule.AccessControlType) Rights=$rights Inherited=$($rule.IsInherited)"
        if ($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Deny) { [void]$deny.Add($line); $denyMask = $denyMask -bor [long]$rights }
        else { [void]$allow.Add($line); $allowMask = $allowMask -bor [long]$rights }
    }
    $signal = [pscustomobject][ordered]@{
        Path  = $Path
        Owner = [string]$acl.Owner
        Allow = $allow.ToArray()
        Deny  = $deny.ToArray()
        AllowMask = $allowMask
        DenyMask = $denyMask
        State = 'acl_signal_only_effective_access_not_proven'
    }
    $script:AclCache[$key] = $signal
    return $signal
}

function Format-AclSignal {
    param([Parameter(Mandatory = $true)][object]$Signal)
    $lines = @("Object=$($Signal.Path)")
    foreach ($line in @($Signal.Allow)) { $lines += "Allow=$line" }
    foreach ($line in @($Signal.Deny)) { $lines += "Deny=$line" }
    $lines += @("Owner=$($Signal.Owner)", "State=$($Signal.State)")
    return ($lines -join "`n")
}

function Add-AclFinding {
    param(
        [Parameter(Mandatory = $true)][string]$Category,
        [Parameter(Mandatory = $true)][string]$Title,
        [Parameter(Mandatory = $true)][object]$Signal,
        [Parameter(Mandatory = $true)][string]$Context,
        [ValidateSet('CRIT', 'HIGH', 'MED', 'LOW')][string]$Severity = 'HIGH',
        [string[]]$ContextCommands = @(),
        [string]$GroupKey = ''
    )
    if (@($Signal.Allow).Count -eq 0) { return }
    if (@($Signal.Deny).Count -gt 0) { $Severity = 'MED' }
    $literal = Quote-PowerShellLiteral $Signal.Path
    $commands = @($ContextCommands) + @("Get-Acl -LiteralPath $literal | Format-List Owner,AccessToString")
    Add-Finding -Severity $Severity -Category $Category -Title $Title `
        -Evidence ("Context=$Context`n" + (Format-AclSignal -Signal $Signal)) `
        -NextCheck 'Check the account, exact consumed path, allow/deny rights, and available trigger.' `
        -Commands $commands -GroupKey $GroupKey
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

function ConvertFrom-ServiceSddl {
    param([string]$Sddl)
    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($Sddl)
    $allow = @(); $deny = @()
    if ($null -eq $descriptor.DiscretionaryAcl) {
        $allow = @('Null service DACL: unrestricted service-object access')
    }
    else {
        foreach ($ace in $descriptor.DiscretionaryAcl) {
            if ($ace -isnot [Security.AccessControl.QualifiedAce] -or $ace.IsCallback) { continue }
            if (([int]$ace.AceFlags -band [int][Security.AccessControl.AceFlags]::InheritOnly) -ne 0) { continue }
            $sid = $ace.SecurityIdentifier.Value
            # SERVICE_CHANGE_CONFIG / WRITE_DAC / WRITE_OWNER / GENERIC_WRITE / GENERIC_ALL.
            if (($ace.AccessMask -band 0x500C0002) -eq 0) { continue }
            $entry = 'Sid={0} Mask=0x{1:X8} Rights=service-configuration-or-ACL-control' -f $sid, $ace.AccessMask
            if ($ace.AceQualifier -eq [Security.AccessControl.AceQualifier]::AccessAllowed -and $script:CurrentSidSet.ContainsKey($sid)) { $allow += $entry }
            if ($ace.AceQualifier -eq [Security.AccessControl.AceQualifier]::AccessDenied -and $script:DenySidSet.ContainsKey($sid)) { $deny += $entry }
        }
    }
    return [pscustomobject]@{ Allow=$allow; Deny=$deny }
}

function Get-ServiceDaclSignal {
    param([string]$Name)
    if (-not (Get-Command sc.exe -ErrorAction SilentlyContinue)) { return $null }
    return Invoke-Check -Name "Service security descriptor: $Name" -ScriptBlock {
        $output = @(& sc.exe sdshow $Name 2>$null)
        if ($LASTEXITCODE -ne 0) { throw 'Service descriptor could not be read.' }
        $sddl = @($output | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^(?:[OGDS]:)' }) -join ''
        if (-not $sddl) { throw 'No service security descriptor was returned.' }
        ConvertFrom-ServiceSddl $sddl
    }
}

function Add-ArtifactFindings {
    param([string]$Path, [string]$Category, [string]$Title, [string]$Context,
          [string[]]$Commands, [string]$GroupKey, [string]$Severity='HIGH')
    if (-not $Path -or -not (Test-SafeLocalPath $Path)) { return }
    $exists = Test-Path -LiteralPath $Path -PathType Leaf
    if ($exists) {
        $signal = Get-AclSignal -Path $Path
        Add-AclFinding -Category $Category -Title $Title -Signal $signal -Context $Context `
            -ContextCommands $Commands -GroupKey $GroupKey -Severity $Severity
    }
    $parent = Split-Path -Parent $Path
    $directParent = $parent
    while ($parent -and -not (Test-Path -LiteralPath $parent -PathType Container)) {
        $next = Split-Path -Parent $parent
        if ($next -eq $parent) { return }
        $parent = $next
    }
    if (-not $parent -or -not (Test-SafeLocalPath $parent)) { return }
    $parentSignal = Get-AclSignal -Path $parent
    if (@($parentSignal.Allow).Count -eq 0) { return }
    $needed = if ($parent -eq $directParent) { 2 } else { 6 }
    if (($parentSignal.AllowMask -band $needed) -ne $needed -and ($parentSignal.AllowMask -band 0xC0000) -eq 0) { return }
    Add-AclFinding -Category $Category -Title $Title -Signal $parentSignal -Severity MED `
        -Context "$Context; Artifact=$Path; Missing=$(-not $exists); Directory control needs replacement or DLL-resolution confirmation" `
        -ContextCommands $Commands -GroupKey $GroupKey
}

function Collect-Services {
    $services = Invoke-Check -Name 'Win32_Service' -ScriptBlock {
        Get-CimInstance -ClassName Win32_Service -Property Name, DisplayName, StartName, StartMode, State, PathName
    }
    $lines = New-Object 'System.Collections.Generic.List[string]'
    foreach ($service in @($services | Sort-Object Name)) {
        if ($null -eq $service -or -not $service.StartName -or $service.StartName -in $script:IdentityNames) { continue }
        $severity = if (Test-PrivilegedServiceAccount $service.StartName) { 'HIGH' } else { 'MED' }
        $commands = @(Get-ServiceCheckCommands $service.Name)
        $groupKey = "service:$($service.Name)"
        $title = "Service candidate: $($service.Name)"
        $context = "Account=$($service.StartName); Mode=$($service.StartMode); State=$($service.State)"
        $image = Expand-CommandPath -CommandLine $service.PathName
        [void]$lines.Add("Service=$($service.Name) $context Image=$image")

        # Read stopped/manual services too: configuration access does not require a running image.
        $dacl = Get-ServiceDaclSignal $service.Name
        if ($null -ne $dacl -and @($dacl.Allow).Count -gt 0) {
            $daclSeverity = if (@($dacl.Deny).Count -gt 0) { 'MED' } else { $severity }
            Add-Finding -Severity $daclSeverity -Category service -Title $title -GroupKey $groupKey `
                -Evidence ("$context`nService object: configuration/ACL control`n" + (@($dacl.Allow) -join "`n") + "`nDeny=" + (@($dacl.Deny) -join '; ')) `
                -NextCheck 'Confirm CHANGE_CONFIG or ACL-control access, the service account and start/restart conditions.' -Commands $commands
        }

        $artifacts = @(Get-TaskPaths -Execute $service.PathName -Arguments $service.PathName)
        $serviceKey = "Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\$($service.Name)"
        $dll = Get-RegistryDword -Path "$serviceKey\Parameters" -Name ServiceDll
        if ($dll -is [string] -and $dll) {
            $dll = [Environment]::ExpandEnvironmentVariables($dll.Trim().Trim('"'))
            if ($dll -match '^\\SystemRoot\\') { $dll = $env:SystemRoot + $dll.Substring(11) }
            $artifacts += $dll
        }
        foreach ($artifact in @($artifacts | Select-Object -Unique)) {
            Add-ArtifactFindings -Path $artifact -Category service -Title $title -Context $context `
                -Commands $commands -GroupKey $groupKey -Severity $severity
        }

        if ($image -and (Test-SafeLocalPath $image)) {
            foreach ($candidate in @(Get-UnquotedCandidates -RawCommand $service.PathName -ImagePath $image)) {
                # An existing candidate must itself be controllable; directory creation alone is insufficient.
                $existing = Test-Path -LiteralPath $candidate -PathType Leaf
                $object = if ($existing) { $candidate } else { Split-Path -Parent $candidate }
                if (-not $object -or -not (Test-Path -LiteralPath $object)) { continue }
                $signal = Get-AclSignal -Path $object
                if (@($signal.Allow).Count -eq 0) { if ($existing) { break }; continue }
                if (-not $existing -and ($signal.AllowMask -band 0xC0002) -eq 0) { continue }
                Add-AclFinding -Category service -Title $title -Signal $signal -Severity $severity `
                    -Context "$context; UnquotedCandidate=$candidate; Existing=$existing" `
                    -ContextCommands $commands -GroupKey $groupKey
                # A present executable ends the search sequence even if it is not writable.
                if ($existing) { break }
            }
        }
        if (Test-Path -LiteralPath $serviceKey) {
            Add-AclFinding -Category service -Title $title -Signal (Get-AclSignal -Path $serviceKey -Kind Registry) `
                -Context "$context; Service registry configuration" -Severity $severity -ContextCommands $commands -GroupKey $groupKey
        }
    }
    Add-Section -Title 'Service execution paths and security descriptors' -Lines $lines.ToArray()
}

function Get-TaskPaths {
    param([string]$Execute, [string]$Arguments, [string]$WorkingDirectory='')
    $paths = New-Object 'System.Collections.Generic.List[string]'
    $image = Expand-CommandPath -CommandLine $Execute
    if ($image) { [void]$paths.Add($image) }
    $expanded = [Environment]::ExpandEnvironmentVariables($Arguments)
    foreach ($match in [regex]::Matches($expanded, '(?i)([A-Za-z]:\\[^"''\r\n]+?\.(?:ps1|bat|cmd|vbs|js|exe|dll|py))(?=["''\s,]|$)')) {
        [void]$paths.Add($match.Groups[1].Value.Trim())
    }
    $work = [Environment]::ExpandEnvironmentVariables($WorkingDirectory.Trim().Trim('"'))
    if ($work -match '^[A-Za-z]:\\') {
        $relative = $Execute.Trim().Trim('"')
        if ($relative -match '^(?:\.\\)?[^:\r\n]+\.(?:exe|com|ps1|bat|cmd|vbs|js)$') {
            [void]$paths.Add([IO.Path]::GetFullPath((Join-Path $work $relative)))
        }
        foreach ($match in [regex]::Matches($expanded, '(?i)(?:^|\s)(?:"(?<path>[^":\r\n]+\.(?:ps1|bat|cmd|vbs|js|py))"|''(?<path>[^'':\r\n]+\.(?:ps1|bat|cmd|vbs|js|py))''|(?<path>[^:"''\s]+\.(?:ps1|bat|cmd|vbs|js|py)))(?=\s|$)')) {
            [void]$paths.Add([IO.Path]::GetFullPath((Join-Path $work $match.Groups['path'].Value)))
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
        if ($null -eq $task) { continue }
        $userId = [string]$task.Principal.UserId
        $runLevel = [string]$task.Principal.RunLevel
        if ($userId -in $script:IdentityNames) { continue }
        $system = $userId -match '^(?i)(SYSTEM|S-1-5-18|NT AUTHORITY\\SYSTEM)$'
        if (-not $system -and $runLevel -ne 'Highest' -and -not $userId) { continue }
        $severity = if ($system -and [string]$task.State -ne 'Disabled') { 'HIGH' } else { 'MED' }
        foreach ($action in @($task.Actions)) {
            if (-not $action.PSObject.Properties['Execute']) { continue }
            $commands = @(Get-TaskCheckCommands -Name $task.TaskName -Path $task.TaskPath)
            $groupKey = "task:$($task.TaskPath)$($task.TaskName)"
            $working = if ($action.PSObject.Properties['WorkingDirectory']) { [string]$action.WorkingDirectory } else { '' }
            $paths = @(Get-TaskPaths -Execute ([string]$action.Execute) -Arguments ([string]$action.Arguments) -WorkingDirectory $working)
            [void]$lines.Add("Task=$($task.TaskPath)$($task.TaskName) Principal=$userId RunLevel=$runLevel Execute=$($action.Execute) WorkingDirectory=$working")
            foreach ($path in $paths) {
                Add-ArtifactFindings -Path $path -Category scheduled-task -Title "Scheduled task candidate: $($task.TaskName)" `
                    -Context "Principal=$userId; RunLevel=$runLevel; State=$($task.State)" -Commands $commands -GroupKey $groupKey -Severity $severity
            }
        }
    }
    Add-Section -Title 'Scheduled task consumers and working directories' -Lines $lines.ToArray()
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
            -NextCheck 'Confirm that both policy values are 1 in the current user session.'
    }
    if ($values.EnableLUA -eq 0) {
        Add-Finding -Severity 'LOW' -Category 'uac-policy' -Title 'UAC is disabled' -Evidence 'EnableLUA=0' `
            -NextCheck 'Interpret filtered-administrator findings carefully; UAC state changes the starting boundary but does not itself prove standard-user LPE.'
    }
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
                -NextCheck 'Check the configured logon identity and its privileges; review the value on the lab host if relevant.' `
                -Commands @("reg.exe query 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' /v DefaultUserName", "reg.exe query 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' /v AutoAdminLogon")
        }
    }

    $candidateFiles = @(
        "$env:windir\Panther\Unattend.xml",
        "$env:windir\Panther\Unattend\Unattend.xml",
        "$env:windir\System32\Sysprep\unattend.xml",
        "$env:windir\System32\Sysprep\sysprep.inf",
        "$env:SystemDrive\sysprep.inf",
        "$env:SystemDrive\inetpub\wwwroot\web.config",
        "$env:SystemDrive\unattend.xml",
        "$env:SystemDrive\Windows.old\Windows\Panther\Unattend.xml"
    )
    foreach ($path in $candidateFiles) {
        if (-not (Test-SafeLocalPath $path)) { continue }
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
        $item = Invoke-Check -Name "Credential clue metadata: $path" -ScriptBlock { Get-Item -LiteralPath $path -Force }
        $signal = Get-AclSignal -Path $path
        [void]$lines.Add("CandidateFile=$path Size=$($item.Length) Owner=$($signal.Owner) ContentRead=false")
        Add-Finding -Severity 'MED' -Category 'credential-clue' `
            -Title "Setup or application configuration exists: $path" `
            -Evidence "Path=$path; Size=$($item.Length); Content was not read." `
            -NextCheck 'Review the referenced setup file for an account that could have higher privileges.' `
            -Commands @("Get-Content -LiteralPath $(Quote-PowerShellLiteral $path) -TotalCount 120")
    }

    $historyPaths = @()
    try { $historyPaths += (Get-PSReadLineOption -ErrorAction Stop).HistorySavePath } catch { }
    if ($env:APPDATA) {
        $historyPaths += @("$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt", "$env:APPDATA\Microsoft\PowerShell\PSReadLine\ConsoleHost_history.txt")
    }
    foreach ($historyPath in @($historyPaths | Where-Object { $_ } | Select-Object -Unique)) {
        if (-not (Test-SafeLocalPath $historyPath)) { continue }
        try {
        if ($historyPath -and (Test-Path -LiteralPath $historyPath -PathType Leaf)) {
            $historyItem = Get-Item -LiteralPath $historyPath -Force
            [void]$lines.Add("PowerShellHistory=$historyPath Size=$($historyItem.Length) ContentRead=false")
            if ($historyItem.Length -gt 0) { Add-Finding -Severity 'MED' -Category 'user-trail' `
                -Title 'PowerShell history file exists' `
                -Evidence "Path=$historyPath; Size=$($historyItem.Length); Content was not read." `
                -NextCheck 'Check for runas, remote sessions, backup scripts, and credentials associated with another account.' `
                -Commands @("Get-Content -LiteralPath $(Quote-PowerShellLiteral $historyPath) -Tail 80") -GroupKey credential:history }
        }
        } catch { }
    }

    if (Get-Command cmdkey.exe -ErrorAction SilentlyContinue) {
        $cmdkey = Invoke-Check -Name 'Credential Manager references' -ScriptBlock { & cmdkey.exe /list 2>$null }
        $safeLines = @($cmdkey | Where-Object { $_ -match '(?i)Target:|Type:|User:|\u30bf\u30fc\u30b2\u30c3\u30c8:|\u7a2e\u985e:|\u30e6\u30fc\u30b6\u30fc:' })
        foreach ($line in $safeLines) { [void]$lines.Add("CredentialReference=$(Sanitize-Text $line)") }
        $domainTargets = @($safeLines | Where-Object { $_ -match '(?i)Domain:(interactive|target)=' })
        if ($domainTargets.Count -gt 0) {
            Add-Finding -Severity MED -Category credential-clue -Title 'Stored Windows logon credential references' `
                -Evidence ($domainTargets -join "`n") -NextCheck 'Check the saved target/account and whether it grants a different lab identity.' `
                -Commands @('cmdkey.exe /list', 'whoami') -GroupKey credential:saved-logon
        }
    }

    $secretNames = @([Environment]::GetEnvironmentVariables().Keys | Where-Object { $_ -match '(?i)pass(word)?|passwd|secret|token|api[_-]?key|credential' } | Sort-Object)
    if ($secretNames.Count -gt 0) {
        [void]$lines.Add("CredentialLikeEnvironmentNames=$($secretNames -join ',') ValuesRead=false")
        Add-Finding -Severity 'LOW' -Category 'credential-clue' `
            -Title 'Credential-like environment variable names are present' `
            -Evidence "Names=$($secretNames -join ','); values were not read or retained." `
            -NextCheck 'Trace where each variable is defined and whether it is reused by a higher-privilege service; keep values out of reports.'
    }
    Add-Section -Title 'Credential clues (values and file contents not collected)' -Lines $lines.ToArray()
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
        -Title 'Synthetic privileged service binary ACL signal' `
        -Evidence "Object=C:\Program Files\Demo App\updater.exe`nAllow=BUILTIN\Users Modify`nConsumer=LocalSystem" `
        -NextCheck 'Confirm effective rights, service account, image path, and restart permissions.' `
        -Commands @("sc.exe qc 'DemoUpdater'", "sc.exe sdshow 'DemoUpdater'", "Get-Acl -LiteralPath 'C:\Program Files\Demo App\updater.exe' | Format-List Owner,AccessToString")
    Add-Finding -Severity 'MED' -Category 'scheduled-task' `
        -Title 'Synthetic SYSTEM task parent directory ACL signal' `
        -Evidence 'Task=\Demo\Maintenance; Execute=helper.exe; WorkingDirectory=C:\Demo; ParentCreateFiles=true; Principal=SYSTEM' `
        -NextCheck 'Confirm the task working directory, resolved helper, directory rights and replacement conditions.' `
        -Commands (Get-TaskCheckCommands -Name 'Maintenance' -Path '\Demo\')
    Add-Finding -Severity LOW -Category context -Title 'Ordinary inventory noise' -Evidence 'Normal system inventory' -NextCheck 'Not an action candidate.'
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
        SchemaVersion = 'lpe-scope-oscp-v2'
        Tool          = 'LPE-Scope Windows'
        ToolVersion   = $script:ToolVersion
        GeneratedAt   = [DateTimeOffset]::Now.ToString('o')
        Mode          = $Mode
        Demo          = [bool]$Demo
        ReadOnly      = $true
        Focus         = 'oscp-lpe'
        SuppressedInformational = $script:SuppressedFindings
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
            [void]$builder.AppendLine('Commands (PowerShell; run manually):')
            foreach ($command in $finding.Commands) { [void]$builder.AppendLine("  $command") }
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
    [void]$builder.AppendLine('<style>.commands{background:#071321;border:1px solid #305d51;border-radius:8px;margin-top:12px}.commands pre{color:#93efbc;padding:12px 16px}.command-label{color:#93efbc;padding:8px 16px;border-bottom:1px solid #305d51;font-size:12px}.filters{display:flex;gap:8px;flex-wrap:wrap;margin:16px 0}button{border:1px solid #4a6483;border-radius:7px;background:#172842;color:#eaf1fb;padding:8px 13px;cursor:pointer}button[aria-pressed=true]{background:#284769;border-color:#54b8ff}.copy{float:right;padding:3px 10px;margin:-2px 0}.meta{overflow-wrap:anywhere}.notice{font-size:13px}article[hidden]{display:none}</style>')
    [void]$builder.AppendLine("<header><h1>LPE-<span class='accent'>SCOPE</span> / WINDOWS</h1><div class='subtitle'>OSCP LPE / priority + evidence + next commands</div><div class='meta'><div>Host: <b>$(Html-Encode $Report.Host.ComputerName)</b></div><div>Build: <b>$(Html-Encode $Report.Host.Build)</b></div><div>Identity: <b>$(Html-Encode $Report.Host.Identity)</b></div><div>Mode: <b>$(Html-Encode $Report.Mode)</b></div></div></header>")
    [void]$builder.AppendLine("<style>.stats{grid-template-columns:repeat(4,1fr)}@media(max-width:760px){.stats{grid-template-columns:repeat(2,1fr)}}</style><div class='stats'><div class='stat'><b>$($Report.Summary.Total)</b>Candidates</div><div class='stat crit'><b>$($Report.Summary.Critical)</b>Critical</div><div class='stat high'><b>$($Report.Summary.High)</b>Check first</div><div class='stat med'><b>$($Report.Summary.Medium)</b>Possible</div></div>")
    [void]$builder.AppendLine('<section><h2>Action queue</h2><div class="filters"><button data-filter="all" aria-pressed="true">All candidates</button><button data-filter="CRIT">Critical</button><button data-filter="HIGH">High</button><button data-filter="MED">Possible</button></div>')
    [void]$builder.AppendLine('<style>code{font:inherit}.commands pre{font-size:14px;line-height:1.65}.finding h3{overflow-wrap:anywhere}.subtitle{overflow-wrap:anywhere}</style>')
    foreach ($severity in @('CRIT', 'HIGH', 'MED', 'LOW')) {
        foreach ($finding in @($Report.Findings | Where-Object { $_.Severity -eq $severity })) {
            $class = $finding.Severity.ToLowerInvariant()
            $evidenceLines = @($finding.Evidence -split "`r?`n" | Where-Object { $_ })
            $evidencePreview = ($evidenceLines | Select-Object -First 3) -join "`n"
            $extraEvidence = ''
            if ($evidenceLines.Count -gt 3) { $extraEvidence = "<details><summary>All evidence</summary><pre>$(Html-Encode $finding.Evidence)</pre></details>" }
            [void]$builder.AppendLine("<article class='finding $class' data-severity='$severity'><span class='badge $class'>[$severity]</span><h3>$(Html-Encode $finding.Title)</h3> <span class='cat'>$(Html-Encode $finding.Category)</span><dl><dt>Evidence</dt><dd>$(Html-Encode $evidencePreview)</dd><dt>Confirm</dt><dd>$(Html-Encode $finding.NextCheck)</dd></dl>$extraEvidence<div class='commands'><div class='command-label'>NEXT COMMANDS / PowerShell / manual<button class='copy'>Copy</button></div><pre><code>$(Html-Encode ($finding.Commands -join "`n"))</code></pre></div></article>")
        }
    }
    [void]$builder.AppendLine('</section><section><details><summary>Supporting evidence and collection details</summary>')
    $index = 0
    foreach ($section in $Report.Sections) {
        $index++
        [void]$builder.AppendLine(("<details><summary>{0:D2} - {1}</summary><pre>{2}</pre></details>" -f $index, (Html-Encode $section.Title), (Html-Encode ($section.Lines -join "`n"))))
    }
    [void]$builder.AppendLine('</details></section><section><details><summary>Collector errors</summary>')
    if (@($Report.Errors).Count -eq 0) { [void]$builder.AppendLine('<div class="finding low">No collector errors recorded.</div>') }
    foreach ($entry in $Report.Errors) { [void]$builder.AppendLine("<article class='finding med'><h3>$(Html-Encode $entry.Check)</h3><pre>$(Html-Encode $entry.Error)</pre></article>") }
    [void]$builder.AppendLine('</details></section><section><details><summary>Collection counters</summary><pre>')
    foreach ($key in $Report.SafetyStats.Keys) { [void]$builder.AppendLine("$(Html-Encode $key)=$(Html-Encode $Report.SafetyStats[$key])") }
    [void]$builder.AppendLine('</pre></details></section><footer>LPE-Scope Windows. Green commands are suggestions to run manually; the report never executes them.</footer></main><script>document.querySelectorAll("[data-filter]").forEach(b=>b.addEventListener("click",()=>{document.querySelectorAll("[data-filter]").forEach(x=>x.setAttribute("aria-pressed",String(x===b)));document.querySelectorAll("[data-severity]").forEach(x=>x.hidden=b.dataset.filter!=="all"&&x.dataset.severity!==b.dataset.filter)}));document.querySelectorAll(".copy").forEach(b=>b.addEventListener("click",async()=>{const c=b.closest(".commands").querySelector("code");try{await navigator.clipboard.writeText(c.textContent);b.textContent="Copied"}catch(e){const r=document.createRange();r.selectNodeContents(c);getSelection().removeAllRanges();getSelection().addRange(r);b.textContent="Select + Ctrl+C"}}));</script></body></html>')
    return Write-Utf8File -Path $Path -Content $builder.ToString()
}

function Write-JsonReportFile {
    param([object]$Report, [string]$Path)
    return Write-Utf8File -Path $Path -Content ($Report | ConvertTo-Json -Depth 10)
}

function Show-Summary {
    param([object]$Report)
    Write-Ui -Text ''
    Write-Ui -Text "ACTION QUEUE - $($Report.Summary.Total) prioritized candidates" -Level Header
    Write-Ui -Text 'CRIT/HIGH = check first | MED = needs context | green = next commands' -Level Muted
    $shown = 0
    foreach ($severity in @('CRIT', 'HIGH', 'MED', 'LOW')) {
        foreach ($finding in @($Report.Findings | Where-Object { $_.Severity -eq $severity })) {
            if (-not ($AllFindings -or $Details) -and $shown -ge $Top) { continue }
            $shown++
            $level = switch ($severity) { 'CRIT' { 'Critical' } 'HIGH' { 'High' } 'MED' { 'Medium' } default { 'Low' } }
            Write-Ui -Text ''
            Write-Ui -Text "[$shown][$severity] $($finding.Title)" -Level $level
            $evidenceLines = @($finding.Evidence -split "`r?`n" | Where-Object { $_ })
            if (-not $Details) { $evidenceLines = @($evidenceLines | Select-Object -First 3) }
            foreach ($line in $evidenceLines) { Write-Ui -Text "  | $line" -Level Muted }
            Write-Ui -Text "  Confirm: $($finding.NextCheck)"
            Write-Ui -Text '  Next commands (PowerShell):' -Level Header
            foreach ($command in $finding.Commands) { Write-Ui -Text "    $command" -Level Command }
        }
    }
    if ($shown -lt $Report.Summary.Total) { Write-Ui -Text "Showing $shown/$($Report.Summary.Total). Use -AllFindings or HTML/JSON for all candidates." -Level Medium }
    if (@($Report.Errors).Count -gt 0) { Write-Ui -Text "$(@($Report.Errors).Count) collection errors; see the report for coverage gaps." -Level Medium }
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
    $hostContext = Invoke-Check -Name 'System and token collector' -ScriptBlock { Collect-SystemAndToken }
    if ($null -eq $hostContext) {
        $hostContext = [pscustomobject]@{ ComputerName=$env:COMPUTERNAME; OS='Unavailable'; Version=''; Build=''; Architecture=''; Identity=$env:USERNAME; Integrity='Unknown'; IsAdmin=$false }
    }
    foreach ($collector in @('Collect-Policies', 'Collect-Services', 'Collect-ScheduledTasks', 'Collect-CredentialClues', 'Collect-LoopbackListeners')) {
        Invoke-Check -Name $collector -ScriptBlock { & $collector } | Out-Null
    }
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
