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
    [string]$InspectFile,
    [string]$Member = 'text',
    [ValidateRange(1, 20000)]
    [int]$Line = 1,
    [switch]$Version
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:ToolVersion = '1.4.0'
$script:SelfPath = $PSCommandPath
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
$script:CredentialConsumerRoots = @{}
$script:CredentialStats = @{ Status='not-run' }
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
    # Bound additional hunting to application locations actually referenced by a service/task.
    if (Get-Variable -Scope Script -Name CredentialConsumerRoots -ErrorAction SilentlyContinue) {
        $consumerRoot = Split-Path -Parent $Path
        if ($consumerRoot.Length -gt 3 -and -not $consumerRoot.StartsWith($env:SystemRoot, [StringComparison]::OrdinalIgnoreCase) -and $script:CredentialConsumerRoots.Count -lt 30) { $script:CredentialConsumerRoots[$consumerRoot] = $true }
    }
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

function Test-CredentialLiteral {
    param([string]$Value)
    $valueText = $Value.Trim().Trim('"', "'")
    if (-not $valueText -or $valueText -match '^(?i:null|none|true|false|undefined|changeme|change_me|changeit|example|dummy|redacted|required|optional|disabled|enabled|string|this|that|the|not|must|should|never|please|not.set|your[_-].*|insert[_-].*|replace[_-].*|sample[_-].*|\*+|\?+|x{3,}|\.{3,}|!vault|!env)$') { return $false }
    return $valueText -notmatch '^\$[A-Za-z_][\w]*$|\$\{|\$\(|%[A-Za-z_][\w]*%|\{\{|\}\}|^<|^\[|^\(|^@[({]|^/|(?i:process\.env|os\.environ|os\.getenv|getenv\(|getpass\(|Read-Host|ConvertTo-|^ENC\()'
}

function Get-CredentialMatches {
    param([string]$Text, [string]$Name)
    $key = '(?:[a-z0-9_.-]*(?:password|passwd|secret|token)|(?:[a-z0-9]+[_-])?(?:pass|pwd|api[_-]?key))'
    $value = @'
(?<value>"[^"\r\n]{1,512}"|'[^'\r\n]{1,512}'|[^\s;,<>"'\]\)}]{1,512})
'@
    $patterns = @(
        @('literal credential assignment', ('(?<![\w])' + $key + '["'']?(?:\s*\])?\s*[:=]\s*' + $value)),
        @('credential in connection URI', '\b[a-z][a-z0-9+.-]*://[^\s/:@]+:(?<value>[^\s/@]+)@'),
        @('literal password argument', ('(?:--password|--passwd|/pass(?:word)?)[=:\s]+' + $value)),
        @('literal password definition', ('define\s*\(\s*["'']' + $key + '["'']\s*,\s*' + $value)),
        @('XML credential value', ('<(?:password|passwd|pwd|secret|token)>\s*(?:<value>)?\s*' + $value)),
        @('XML credential setting', ('(?:key|name)\s*=\s*["'']' + $key + '["''][^>\r\n]{0,160}?\bvalue\s*=\s*' + $value)),
        @('plaintext SecureString input', ('ConvertTo-SecureString\s+' + $value + '\s+-AsPlainText\b'))
    )
    $result = New-Object 'System.Collections.Generic.List[object]'
    $compiled = @($patterns | ForEach-Object { [pscustomobject]@{ Label=$_[0]; Regex=[regex]::new($_[1], [Text.RegularExpressions.RegexOptions]::IgnoreCase, [TimeSpan]::FromMilliseconds(200)) } })
    $stopAt = [DateTime]::UtcNow.AddSeconds(5)
    $configuredDeadline = Get-Variable -Scope Script -Name CredentialDeadline -ErrorAction SilentlyContinue
    if ($configuredDeadline) { $stopAt = $configuredDeadline.Value }
    $lineNumber = 0; $passwordColumn = -1; $pending = $false
    foreach ($line in ($Text -split '\r?\n')) {
        $lineNumber++
        if ($lineNumber % 64 -eq 0 -and [DateTime]::UtcNow -gt $stopAt) { $script:CredentialStats.Bounded++; break }
        if ($lineNumber -gt 20000 -or $line.Length -gt 16384 -or $line -match '^\s*(?:#|//|;|<!--)') { continue }
        $reason = ''
        if ($pending) {
            $match = [regex]::Match($line, '(?i)^\s*(?:<Value>)?\s*' + $value + '\s*(?:</Value>)?\s*$')
            if ($match.Success -and (Test-CredentialLiteral $match.Groups['value'].Value)) { $reason = 'labelled password value' }
            $pending = $false
        }
        if ($line -match '-----BEGIN (?:(?:RSA|EC|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----') { $reason = 'private-key material (contents withheld)' }
        foreach ($pair in $compiled) {
            foreach ($match in $pair.Regex.Matches($line)) {
                if (Test-CredentialLiteral $match.Groups['value'].Value) { $reason = $pair.Label; break }
            }
            if ($reason) { break }
        }
        if (-not $reason -and $line -match '(?i)\b(?:mysql|mysqldump|sshpass)\b') {
            foreach ($match in [regex]::Matches($line, '(?:^|\s)-p\s*' + $value)) {
                if ((Test-CredentialLiteral $match.Groups['value'].Value) -and -not $match.Groups['value'].Value.StartsWith('-')) { $reason = 'literal password in client history' }
            }
        }
        if (-not $reason -and $line -match '(?i)\b(?:curl|wget)\b') {
            $match = [regex]::Match($line, '(?:^|\s)(?:-u|--user)\s+["'']?[^\s:''"]+:(?<value>[^\s''";]+)')
            if ($match.Success -and (Test-CredentialLiteral $match.Groups['value'].Value)) { $reason = 'literal user/password client argument' }
        }
        if (-not $reason -and $line -match '(?i)\bnet(?:\.exe)?\s+use\b' -and $line -match '(?i)/user:') {
            $match = [regex]::Match($line, '(?i)\buse\s+\\\\\S+\s+' + $value)
            if ($match.Success -and (Test-CredentialLiteral $match.Groups['value'].Value)) { $reason = 'literal network-logon history argument' }
        }
        if (-not $reason -and $Name -like '*.netrc') {
            $match = [regex]::Match($line, '(?i)\bpassword\s+' + $value)
            if ($match.Success -and (Test-CredentialLiteral $match.Groups['value'].Value)) { $reason = 'netrc password entry' }
        }
        if (-not $reason -and $Name -like '*.pgpass') {
            $fields = $line -split '(?<!\\):'
            if ($fields.Count -eq 5 -and (Test-CredentialLiteral $fields[4])) { $reason = 'pgpass authentication entry' }
        }
        $cells = @([regex]::Matches($line, '(?:^|,)("(?:[^"]|"")*"|[^,]*)') | ForEach-Object { $_.Groups[1].Value.Trim().Trim('"') })
        $lower = @($cells | ForEach-Object { $_.ToLowerInvariant() })
        if ($lower -contains 'password' -and @($lower | Where-Object { $_ -in @('user','username','account','login') }).Count) {
            $passwordColumn = [Array]::IndexOf($lower, 'password')
        }
        elseif ($passwordColumn -ge 0 -and $cells.Count -gt $passwordColumn -and (Test-CredentialLiteral $cells[$passwordColumn])) { $reason = 'credential table row' }
        if ($reason) { [void]$result.Add([pscustomobject]@{ Line=$lineNumber; Reason=$reason }) }
        if ($line -match '(?i)(?:\bpassword\s*:|<Password>)\s*$') { $pending = $true }
        if ($result.Count -ge 3) { break }
    }
    return $result.ToArray()
}

function Read-CredentialStream {
    param([IO.Stream]$Stream, [int]$Limit=1048576)
    $reader = [IO.StreamReader]::new($Stream, [Text.Encoding]::UTF8, $true)
    try {
        $buffer = New-Object char[] ($Limit + 1)
        $count = $reader.ReadBlock($buffer, 0, $buffer.Length)
        if ($count -gt $Limit) { $script:CredentialStats.Bounded++; $count = $Limit }
        $text = [string]::new($buffer, 0, $count)
        if ($text.IndexOf([char]0) -ge 0) { throw 'Binary text is unsupported.' }
        return $text
    }
    finally { $reader.Dispose() }
}

function ConvertFrom-CredentialXml {
    param([string]$Text)
    $settings = [Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $settings.MaxCharactersInDocument = 1048576
    $reader = [Xml.XmlReader]::Create([IO.StringReader]::new($Text), $settings)
    try {
        $document = [Xml.XmlDocument]::new()
        $document.XmlResolver = $null
        $document.Load($reader)
        return ,$document
    }
    finally { $reader.Dispose() }
}

function Read-CredentialSimplePdf {
    param([string]$Path)
    if (-not ('LpeScopePdf14' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;
using System.Diagnostics;
public static class LpeScopePdf14 {
    const int Limit = 1048576;
    static readonly Encoding Bytes = Encoding.GetEncoding(28591);
    static Match Match(string s, string p) { return Regex.Match(s, p, RegexOptions.Singleline, TimeSpan.FromSeconds(4)); }
    static bool Has(string s, string p) { return Match(s,p).Success; }
    static bool Delimiter(char c) { return " \t\r\n\f\0()<>[]{}/%".IndexOf(c)>=0; }
    static string Decode(string value) {
        byte[] b=Bytes.GetBytes(value);
        if(b.Length>=2 && b[0]==254 && b[1]==255) return Encoding.BigEndianUnicode.GetString(b,2,b.Length-2);
        if(b.Length>=2 && b[0]==255 && b[1]==254) return Encoding.Unicode.GetString(b,2,b.Length-2);
        return value.IndexOf('\0')>=0 ? "" : value;
    }
    static string Text(string s, Stopwatch watch) {
        int i=0; bool active=false, array=false;
        StringBuilder pending=new StringBuilder(), output=new StringBuilder();
        while(i<s.Length && output.Length<Limit) {
            if(watch.ElapsedMilliseconds>4000) throw new InvalidDataException("PDF time limit.");
            char c=s[i];
            if(char.IsWhiteSpace(c) || c=='\0') { i++; continue; }
            if(c=='%') { int e=s.IndexOf('\n',i); i=e<0?s.Length:e+1; continue; }
            if(c=='/') { i++; while(i<s.Length && !Delimiter(s[i]))i++; continue; }
            if(c=='(') {
                i++; int depth=1; StringBuilder v=new StringBuilder();
                while(i<s.Length && depth>0) {
                    c=s[i++];
                    if(c=='\\' && i<s.Length) {
                        c=s[i++];
                        if(c>='0' && c<='7') {
                            int n=c-'0', count=1;
                            while(count<3 && i<s.Length && s[i]>='0' && s[i]<='7') { n=n*8+s[i++]-'0'; count++; }
                            c=(char)(n&255);
                        }
                        else if(c=='\r' || c=='\n') { if(c=='\r' && i<s.Length && s[i]=='\n')i++; continue; }
                        else { switch(c) { case 'n':c='\n';break; case 'r':c='\r';break; case 't':c='\t';break; case 'b':c='\b';break; case 'f':c='\f';break; } }
                        v.Append(c);
                    }
                    else if(c=='(') { depth++; v.Append(c); }
                    else if(c==')') { depth--; if(depth>0)v.Append(c); }
                    else v.Append(c);
                }
                if(active && depth==0)pending.Append(Decode(v.ToString()));
                continue;
            }
            if(c=='<' && (i+1>=s.Length || s[i+1]!='<')) {
                int e=s.IndexOf('>',i+1); if(e<0)break;
                string h=Regex.Replace(s.Substring(i+1,e-i-1),@"\s+","");
                if(active && Has(h,@"\A[0-9a-fA-F]*\z")) {
                    if(h.Length%2!=0)h+="0";
                    byte[] b=new byte[h.Length/2];
                    for(int j=0;j<b.Length;j++)b[j]=Convert.ToByte(h.Substring(j*2,2),16);
                    pending.Append(Decode(Bytes.GetString(b)));
                }
                i=e+1; continue;
            }
            if(c=='[' || c==']') { array=c=='['; i++; continue; }
            if(Delimiter(c)) { i++; continue; }
            int start=i; while(i<s.Length && !Delimiter(s[i]))i++;
            string word=s.Substring(start,i-start);
            if(word=="BT") { active=true; pending.Length=0; }
            else if(word=="ET") { if(active)output.Append('\n'); active=false; pending.Length=0; }
            else if(active) {
                if(word=="Tj" || word=="TJ" || word=="'" || word=="\"") {
                    if(word=="'" || word=="\"")output.Append('\n');
                    output.Append(pending); pending.Length=0;
                }
                else if(word=="Td" || word=="TD" || word=="Tm" || word=="T*") { output.Append('\n'); pending.Length=0; }
                else if(array) {
                    double n;
                    if(double.TryParse(word,System.Globalization.NumberStyles.Float,System.Globalization.CultureInfo.InvariantCulture,out n) && n<=-120)pending.Append(' ');
                }
            }
        }
        return output.ToString();
    }
    public static string Read(string path) {
        Stopwatch watch=Stopwatch.StartNew();
        byte[] file;
        using(FileStream f=File.OpenRead(path)) {
            if(f.Length>8L*Limit)throw new InvalidDataException("PDF file limit.");
            file=new byte[(int)f.Length]; int done=0,n;
            while(done<file.Length && (n=f.Read(file,done,file.Length-done))>0)done+=n;
        }
        string pdf=Bytes.GetString(file);
        if(!pdf.StartsWith("%PDF-",StringComparison.Ordinal) || Has(pdf,@"/Encrypt\b"))throw new InvalidDataException("Unsupported or protected PDF.");
        Regex streams=new Regex(@"(?:\r?\n|\r)stream(?:\r\n|\n|\r)(.*?)endstream",RegexOptions.Singleline,TimeSpan.FromSeconds(4));
        StringBuilder output=new StringBuilder(); int count=0,total=0;
        for(Match m=streams.Match(pdf);m.Success;m=m.NextMatch()) {
            if(++count>32 || watch.ElapsedMilliseconds>4000)break;
            int start=pdf.LastIndexOf("obj",m.Index,StringComparison.Ordinal)+3;
            string head=pdf.Substring(start,m.Index-start);
            if(Has(head,@"/Subtype\s*/Image\b"))continue;
            byte[] data=Bytes.GetBytes(m.Groups[1].Value);
            Match length=Match(head,@"/Length\s+(\d+)(?!\d)(?!\s+\d+\s+R)"); int size;
            if(length.Success && int.TryParse(length.Groups[1].Value,out size) && size<data.Length)Array.Resize(ref data,size);
            if(Has(head,@"/Filter\b")) {
                if(!Has(head,@"/Filter\s*(?:/FlateDecode\b|\[\s*/FlateDecode\s*\])") || Has(head,@"/Predictor\s+(?!1\b)\d+"))continue;
                if(data.Length<6 || (data[0]&15)!=8 || ((data[0]<<8)+data[1])%31!=0 || (data[1]&32)!=0)continue;
                try {
                    using(MemoryStream input=new MemoryStream(data,2,data.Length-6))
                    using(DeflateStream z=new DeflateStream(input,CompressionMode.Decompress))
                    using(MemoryStream plain=new MemoryStream()) {
                        byte[] b=new byte[4096]; int n;
                        while(plain.Length<=Limit && (n=z.Read(b,0,b.Length))>0) {
                            if(watch.ElapsedMilliseconds>4000)throw new InvalidDataException("PDF time limit.");
                            plain.Write(b,0,n);
                        }
                        data=plain.ToArray();
                    }
                } catch(InvalidDataException) { continue; }
            }
            if(data.Length>Limit)continue;
            total+=data.Length; if(total>4*Limit)break;
            output.Append(Text(Bytes.GetString(data),watch)); output.Append('\n');
            if(output.Length>=Limit)break;
        }
        return output.ToString(0,Math.Min(output.Length,Limit));
    }
}
'@
    }
    return [LpeScopePdf14]::Read($Path)
}

function Read-CredentialPdf {
    param([string]$Path)
    $file = [IO.File]::OpenRead($Path)
    try {
        if ($file.Length -gt 8388608) { throw 'PDF file limit.' }
        $reader = [IO.StreamReader]::new($file,[Text.Encoding]::GetEncoding(28591),$false)
        try { if ($reader.ReadToEnd() -match '/Encrypt\b') { throw 'Protected PDF; content unconfirmed.' } }
        finally { $reader.Dispose() }
    }
    finally { $file.Dispose() }
    $converter = Get-Command pdftotext.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $converter) { return [pscustomobject]@{ Source='PDF simple text (partial)'; Text=(Read-CredentialSimplePdf $Path) } }
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $converter.Source
    $info.Arguments = '-f 1 -l 20 -layout -nopgbrk "' + $Path + '" -'
    $info.UseShellExecute = $false; $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true; $info.RedirectStandardError = $true
    $process = [Diagnostics.Process]::new(); $process.StartInfo = $info
    try {
        [void]$process.Start()
        $errorRead = $process.StandardError.ReadToEndAsync()
        $watch = [Diagnostics.Stopwatch]::StartNew()
        $builder = [Text.StringBuilder]::new()
        $buffer = New-Object char[] 4096
        $limited = $false
        while ($builder.Length -lt 1048576) {
            $task = $process.StandardOutput.ReadAsync($buffer, 0, [Math]::Min($buffer.Length, 1048576 - $builder.Length))
            $remaining = [Math]::Max(1, 4000 - [int]$watch.ElapsedMilliseconds)
            if (-not $task.Wait($remaining) -or $watch.ElapsedMilliseconds -gt 4000) { throw 'PDF reader timeout.' }
            $count = $task.Result
            if ($count -eq 0) { break }
            [void]$builder.Append($buffer, 0, $count)
        }
        if ($builder.Length -ge 1048576) { $script:CredentialStats.Bounded++; $limited = $true; if (-not $process.HasExited) { $process.Kill() } }
        if (-not $process.WaitForExit(1000)) { throw 'PDF reader did not exit.' }
        if ((-not $limited -and $process.ExitCode -ne 0) -or $builder.Length -eq 0) { throw 'PDF text unavailable.' }
        return [pscustomobject]@{ Source='PDF text (pages 1-20)'; Text=$builder.ToString() }
    }
    finally {
        try { if (-not $process.HasExited) { $process.Kill() } } catch { }
        $process.Dispose()
    }
}

function Read-CredentialParts {
    param([string]$Path)
    $extension = [IO.Path]::GetExtension($Path).ToLowerInvariant()
    if ($extension -in @('.zip','.docx','.xlsx','.pptx','.odt','.ods')) {
        Add-Type -AssemblyName System.IO.Compression,System.IO.Compression.FileSystem
        $archive = [IO.Compression.ZipFile]::OpenRead($Path)
        try {
            if ($archive.Entries.Count -gt 1024) { throw 'Archive entry limit.' }
            $total = 0L; $selected = 0; $shared = @(); $returned = 0; $failed = 0
            $sharedEntry = $archive.GetEntry('xl/sharedStrings.xml')
            if ($extension -eq '.xlsx' -and $sharedEntry) {
                if ($sharedEntry.Length -gt 1048576) { throw 'Shared string limit.' }
                $xml = ConvertFrom-CredentialXml (Read-CredentialStream $sharedEntry.Open())
                $shared = @($xml.SelectNodes('//*[local-name()="si"]') | ForEach-Object { $_.InnerText })
                $total += $sharedEntry.Length
            }
            foreach ($entry in @($archive.Entries | Sort-Object FullName)) {
                $name = $entry.FullName
                if ($name -match '[\t\r\n]|(?:^|[/\\])\.\.(?:[/\\]|$)' -or -not $entry.Name) { continue }
                if ($extension -ne '.zip') {
                    if ($name -notmatch '^(?:word/(?:document|header\d+|footer\d+)\.xml|ppt/slides/slide\d+\.xml|xl/worksheets/sheet\d+\.xml|content\.xml)$') { continue }
                }
                elseif (-not (Test-CredentialFileName $entry.Name) -or [IO.Path]::GetExtension($name) -in @('.zip','.gz','.docx','.xlsx','.pptx','.odt','.ods','.pdf','.doc','.xls','.kdbx')) { continue }
                $selected++
                if ($entry.Length -gt 1048576) { $script:CredentialStats.Bounded++; continue }
                if ($selected -gt 24 -or $total + $entry.Length -gt 4194304) { $script:CredentialStats.Bounded++; break }
                $total += $entry.Length
                try {
                $text = Read-CredentialStream $entry.Open()
                if ($extension -ne '.zip') {
                    $xml = ConvertFrom-CredentialXml $text
                    if ($name -like 'xl/worksheets/*') {
                        $rows = foreach ($row in $xml.SelectNodes('//*[local-name()="row"]')) {
                            $cells = [Collections.Generic.List[string]]::new()
                            foreach ($cell in $row.ChildNodes) {
                                $cellText = $cell.InnerText
                                if ($cell.GetAttribute('t') -eq 's') {
                                    $index = 0
                                    if ([int]::TryParse($cellText, [ref]$index) -and $index -ge 0 -and $index -lt $shared.Count) { $cellText = $shared[$index] } else { $cellText = '' }
                                }
                                $letters = [regex]::Match($cell.GetAttribute('r'), '^[A-Za-z]+').Value
                                $column = 0
                                if ($letters) { foreach ($letter in $letters.ToUpperInvariant().ToCharArray()) { $column = $column * 26 + [int]$letter - 64 } } else { $column = $cells.Count + 1 }
                                if ($column -gt 256) { continue }
                                while ($cells.Count -lt $column) { [void]$cells.Add('""') }
                                $cells[$column - 1] = '"' + $cellText.Replace('"','""') + '"'
                            }
                            $cells -join ','
                        }
                        $text = $rows -join "`n"
                    }
                    else {
                        $paragraphs = @($xml.SelectNodes('//*[local-name()="p" or local-name()="si"]') | ForEach-Object { $_.InnerText })
                        $text = if ($paragraphs.Count) { $paragraphs -join "`n" } else { $xml.InnerText }
                    }
                }
                $returned++
                [pscustomobject]@{ Source=$name; Text=$text }
                }
                catch { $failed++ }
            }
            if ($failed -gt 0 -and $returned -eq 0) { throw 'Archive members could not be read.' }
            $script:CredentialStats.Unsupported += $failed
        }
        finally { $archive.Dispose() }
    }
    elseif ($extension -eq '.gz') {
        Add-Type -AssemblyName System.IO.Compression
        $file = [IO.File]::OpenRead($Path)
        try {
            $stream = [IO.Compression.GZipStream]::new($file, [IO.Compression.CompressionMode]::Decompress)
            [pscustomobject]@{ Source='gzip text'; Text=(Read-CredentialStream $stream) }
        }
        finally { $file.Dispose() }
    }
    elseif ($extension -eq '.pdf') { Read-CredentialPdf $Path }
    elseif ($extension -in @('.doc','.xls','.kdbx')) { throw 'Opaque document or vault; manual review required.' }
    else { [pscustomobject]@{ Source='text'; Text=(Read-CredentialStream ([IO.File]::OpenRead($Path))) } }
}

function Test-CredentialFileName {
    param([string]$Name)
    if ($Name -match '(?i)(?:^|[._-])(?:example|sample|template|test|spec)(?:[._-]|$)' -or $Name -like 'lpe-scope*') { return $false }
    return $Name -match '(?i)(?:history(?:\.txt)?$|^\.env|^\.netrc$|^\.pgpass$|^\.my\.cnf$|^\.git-credentials$|^credentials$|^id_(?:rsa|ed25519|ecdsa)$|\.(?:txt|md|csv|ini|conf|cfg|config|cnf|env|json|ya?ml|xml|properties|toml|php|py|pl|rb|sh|bash|zsh|ps1|bat|cmd|vbs|sql|eml|mbox|bak|old|save|backup|orig|pem|key|docx|xlsx|pptx|odt|ods|pdf|zip|gz|doc|xls|kdbx)$|credential|password|passwd|onboard|new.employee|handover|account.access|login.detail|access.detail|vault)'
}

function Get-CredentialCheckCommands {
    param([string]$Path, [string]$Source, [int]$Line)
    $literal = Quote-PowerShellLiteral $Path
    if ($Source -eq 'file') { return @("Get-Item -LiteralPath $literal | Format-List FullName,Length,LastWriteTime") }
    $self = Get-Variable -Name SelfPath -Scope Script -ErrorAction SilentlyContinue
    $launcher = if ($self -and $self.Value) { $self.Value } else { '.\lpe-scope.ps1' }
    return @('& ' + (Quote-PowerShellLiteral $launcher) + ' -InspectFile ' + $literal + ' -Member ' + (Quote-PowerShellLiteral $Source) + ' -Line ' + $Line)
}

function Show-CredentialExcerpt {
    param([string]$Path, [string]$Source, [int]$AtLine)
    if (-not (Test-SafeLocalPath $Path)) { throw 'Inspection requires a local path.' }
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $item.Length -gt 8388608) { throw 'Inspection requires a regular file of at most 8 MiB.' }
    $parts = if ($Source -eq 'PDF simple text (partial)') { @([pscustomobject]@{ Source=$Source; Text=(Read-CredentialSimplePdf $Path) }) } else { @(Read-CredentialParts $Path) }
    foreach ($part in $parts) {
        if ($part.Source -eq $Source) {
            $rows = @($part.Text -split '\r?\n')
            $start = [Math]::Max(0,$AtLine - 3)
            for ($i=$start; $i -lt [Math]::Min($rows.Count,$AtLine + 4); $i++) {
                $row = $rows[$i] -replace '[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]', '?'
                $row.Substring(0,[Math]::Min($row.Length,16384))
            }
            return
        }
    }
    throw 'Requested member could not be read with the available reader.'
}

function Invoke-CredentialFile {
    param([string]$Path)
    if (-not (Test-SafeLocalPath $Path) -or $script:CredentialSeen.ContainsKey($Path)) { return }
    $script:CredentialSeen[$Path] = $true
    try {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $item.Length -eq 0) { return }
        if ($item.Length -gt 8388608) { $script:CredentialStats.Bounded++; return }
        $script:CredentialStats.Checked++
        $script:CredentialStats.Bytes += [Math]::Min($item.Length, 1048576)
        $hits = 0
        foreach ($part in @(Read-CredentialParts $Path)) {
            $matchName = if ($part.Source -eq 'text') { $item.Name } else { $part.Source }
            foreach ($match in @(Get-CredentialMatches -Text $part.Text -Name $matchName)) {
                $location = if ($part.Source -eq 'text') { "text:$($match.Line)" } else { "$($part.Source); ExtractedTextLine=$($match.Line)" }
                Add-Finding -Severity MED -Category credential-content -Title "Credential content: $($item.Name)" `
                    -Evidence "Path=$Path`nLocation=$location; Match=$($match.Reason); Value=<redacted>" `
                    -NextCheck 'Review the indicated location locally; identify the account, privileged consumer and whether the credential is current.' `
                    -Commands (Get-CredentialCheckCommands $Path $part.Source $match.Line) -GroupKey "credential-file:$Path"
                $hits++
                if ($hits -ge 3) { break }
            }
            if ($hits -ge 3) { break }
            if ($part.Source -eq 'PDF simple text (partial)' -and $hits -eq 0) { throw 'Partial PDF text; content unconfirmed.' }
        }
        if ($hits) { $script:CredentialStats.Matched++ }
    }
    catch {
        $script:CredentialStats.Unsupported++
        if ([IO.Path]::GetFileName($Path) -match '(?i)credential|password|passwd|onboard|new.employee|handover|account.access|login.detail|access.detail|vault|\.kdbx$') {
            if ($script:CredentialStats.Manual -lt 3) {
                Add-Finding -Severity MED -Category credential-content -Title 'Credential-themed documents need manual review' `
                    -Evidence "Path=$Path; Reader unavailable, unsupported, protected or unreadable format; content unconfirmed." `
                    -NextCheck 'Inspect this document or vault with an appropriate local reader; no credential content was confirmed.' `
                    -Commands (Get-CredentialCheckCommands $Path file 0) -GroupKey credential:manual-documents
            }
            $script:CredentialStats.Manual++
        }
    }
}

function Get-CredentialRoots {
    $drive = $env:SystemDrive
    $roots = @("$drive\Users", "$env:ProgramData", "$drive\inetpub\wwwroot", "$drive\xampp", "$drive\wamp64", "$drive\Apache24\conf", "$drive\scripts", "$drive\tools", "$drive\backup", "$drive\backups")
    $roots += @("$env:windir\Panther\Unattend.xml", "$env:windir\Panther\Unattend\Unattend.xml", "$env:windir\System32\Sysprep\unattend.xml", "$env:windir\System32\Sysprep\sysprep.inf", "$drive\sysprep.inf", "$drive\unattend.xml", "$drive\Windows.old\Windows\Panther\Unattend.xml")
    if (Test-SafeLocalPath "$drive\Users") {
        foreach ($profile in @(Get-ChildItem -LiteralPath "$drive\Users" -Directory -Force -ErrorAction SilentlyContinue)) {
            $roots += @("$($profile.FullName)\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt", "$($profile.FullName)\AppData\Roaming\Microsoft\PowerShell\PSReadLine\ConsoleHost_history.txt")
        }
    }
    try { $roots += (Get-PSReadLineOption -ErrorAction Stop).HistorySavePath } catch { }
    if (Get-Variable -Scope Script -Name CredentialConsumerRoots -ErrorAction SilentlyContinue) { $roots += @($script:CredentialConsumerRoots.Keys) }
    return @($roots | Where-Object { $_ } | Select-Object -Unique)
}

function Invoke-CredentialHunt {
    param([string[]]$Roots = @())
    if ($Roots.Count -eq 0) { $Roots = @(Get-CredentialRoots) }
    $script:CredentialStats = @{ Status='ran'; Checked=0; Matched=0; Unsupported=0; Bounded=0; Bytes=0L; Manual=0 }
    $script:CredentialSeen = @{}
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $seconds = if ($Mode -eq 'Full') { 60 } else { 20 }
    $script:CredentialDeadline = [DateTime]::UtcNow.AddSeconds($seconds)
    $fileLimit = if ($Mode -eq 'Full') { 2000 } else { 600 }
    $byteLimit = if ($Mode -eq 'Full') { 134217728 } else { 33554432 }
    $depthLimit = if ($Mode -eq 'Full') { 9 } else { 6 }
    $queue = [Collections.Generic.Queue[object]]::new()
    foreach ($root in $Roots) {
        if ($watch.Elapsed.TotalSeconds -gt $seconds -or $script:CredentialStats.Checked -ge $fileLimit -or $script:CredentialStats.Bytes -ge $byteLimit) { $script:CredentialStats.Bounded++; break }
        if (-not (Test-SafeLocalPath $root)) { continue }
        if ([IO.File]::Exists($root)) { Invoke-CredentialFile $root }
        elseif ([IO.Directory]::Exists($root)) { $queue.Enqueue([pscustomobject]@{ Path=$root; Depth=0 }) }
    }
    $directories = 0
    while ($queue.Count) {
        if ($watch.Elapsed.TotalSeconds -gt $seconds -or $script:CredentialStats.Checked -ge $fileLimit -or $script:CredentialStats.Bytes -ge $byteLimit -or $directories -ge 1500) { $script:CredentialStats.Bounded++; break }
        $directory = $queue.Dequeue(); $directories++
        try {
            $entries = @([IO.Directory]::EnumerateFileSystemEntries($directory.Path) | Select-Object -First 4097)
            if ($entries.Count -gt 4096) { $script:CredentialStats.Bounded++ }
            foreach ($entry in @($entries | Select-Object -First 4096 | Sort-Object { if ([IO.Path]::GetFileName($_) -match '(?i)history|^\.env|credential|password|onboard') { 0 } else { 1 } }, { $_ })) {
                if ($watch.Elapsed.TotalSeconds -gt $seconds -or $script:CredentialStats.Checked -ge $fileLimit -or $script:CredentialStats.Bytes -ge $byteLimit) { $script:CredentialStats.Bounded++; break }
                try {
                    $attributes = [IO.File]::GetAttributes($entry)
                    if (($attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                    $name = [IO.Path]::GetFileName($entry)
                    if (($attributes -band [IO.FileAttributes]::Directory) -ne 0) {
                        if ($directory.Depth -lt $depthLimit -and $name -notmatch '^(?i:AppData|\.git|\.cache|\.npm|node_modules|vendor|venv|\.venv|__pycache__|site-packages|dist|build|Package Cache|Packages|Windows|Windows Defender|Windows Defender Advanced Threat Protection)$') {
                            $queue.Enqueue([pscustomobject]@{ Path=$entry; Depth=($directory.Depth + 1) })
                        }
                    }
                    elseif (Test-CredentialFileName $name) { Invoke-CredentialFile $entry }
                }
                catch { $script:CredentialStats.Unsupported++ }
            }
        }
        catch { $script:CredentialStats.Unsupported++ }
    }
    $summary = 'Checked={0}; MatchedFiles={1}; Unavailable={2}; LimitsReached={3}; ManualDocuments={4}' -f $script:CredentialStats.Checked, $script:CredentialStats.Matched, $script:CredentialStats.Unsupported, $script:CredentialStats.Bounded, $script:CredentialStats.Manual
    Add-Section -Title 'Credential hunt coverage (values withheld)' -Lines @($summary, "Roots=$($Roots -join '; ')", 'Built-in .NET readers for text/Office/ZIP/gzip; PDF uses pdftotext.exe when available, otherwise partial simple-text reading. No installs, archive extraction, recursive archives, OCR or protected-store decoding.')
    Write-Ui -Text "Credential hunt: $summary" -Level Muted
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

    Invoke-CredentialHunt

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
        [void]$lines.Add("CredentialLikeEnvironmentNames=$($secretNames -join ',') ValuesRetained=false")
        Add-Finding -Severity 'LOW' -Category 'credential-clue' `
            -Title 'Credential-like environment variable names are present' `
            -Evidence "Names=$($secretNames -join ','); values were not retained." `
            -NextCheck 'Trace where each variable is defined and whether it is reused by a higher-privilege service; keep values out of reports.'
    }
    Add-Section -Title 'Credential references (values withheld)' -Lines $lines.ToArray()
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
    Add-Finding -Severity MED -Category credential-content -Title 'Credential content: settings.config.bak' `
        -Evidence "Path=C:\Lab Backups\settings.config.bak`nLocation=text:42; Match=literal credential assignment; Value=<redacted>; Synthetic=true" `
        -NextCheck 'Review the indicated lines locally and identify the associated service account.' `
        -Commands (Get-CredentialCheckCommands 'C:\Lab Backups\settings.config.bak' text 42)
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
        CredentialHunt = $script:CredentialStats
        Findings      = $script:Findings.ToArray()
        Errors        = $script:Errors.ToArray()
        Sections      = $script:Sections.ToArray()
        Notes         = @(
            'Findings are prioritized reconnaissance candidates, not proof of exploitability.',
            'ACL matches are signals only; evaluate deny ACEs, inheritance, integrity level, and exact effective access.',
            'No service/task/installer/device/IPC endpoint was triggered and no network requests were made.',
            'Bounded local file contents are inspected for credential signals. Reports retain paths, locations and match types; file-hunt values are withheld.'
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

if ($InspectFile) {
    $script:CredentialStats = @{ Checked=0; Matched=0; Unsupported=0; Bounded=0; Bytes=0L; Manual=0 }
    Show-CredentialExcerpt $InspectFile $Member $Line
    return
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
