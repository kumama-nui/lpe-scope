$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$repoRoot = Split-Path -Parent $PSScriptRoot
$scriptPath = Join-Path $repoRoot 'windows\lpe-scope.ps1'
if (-not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) {
    throw "Windows script not found: $scriptPath"
}

$tokens = $null
$parseErrors = $null
[System.Management.Automation.Language.Parser]::ParseFile(
    $scriptPath,
    [ref]$tokens,
    [ref]$parseErrors
) | Out-Null
if ($parseErrors.Count -gt 0) {
    $messages = $parseErrors | ForEach-Object {
        '{0}:{1}: {2}' -f $_.Extent.StartLineNumber, $_.Extent.StartColumnNumber, $_.Message
    }
    throw "PowerShell parse failed:`n$($messages -join "`n")"
}

$testRoot = Join-Path ([IO.Path]::GetTempPath()) ("lpe-scope-test-{0}" -f [guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $testRoot)

$previousNoColor = $env:NO_COLOR
try {
    $env:NO_COLOR = $null
    $textPath = Join-Path $testRoot 'report.txt'
    $htmlPath = Join-Path $testRoot 'report.html'
    $jsonPath = Join-Path $testRoot 'report.json'

    $console = @(& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $scriptPath `
        -Demo -Top 1 `
        -TextReport $textPath -HtmlReport $htmlPath -JsonReport $jsonPath) -join "`n"
    if ($LASTEXITCODE -ne 0) {
        throw "Demo process exited with code $LASTEXITCODE"
    }

    foreach ($path in @($textPath, $htmlPath, $jsonPath)) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "Expected report was not created: $path"
        }
        if ((Get-Item -LiteralPath $path).Length -eq 0) {
            throw "Report is empty: $path"
        }
    }

    $text = Get-Content -LiteralPath $textPath -Raw
    $html = Get-Content -LiteralPath $htmlPath -Raw
    $jsonRaw = Get-Content -LiteralPath $jsonPath -Raw
    $allOutput = $text + $html + $jsonRaw

    if ($allOutput.Contains('DemoSecretValue')) {
        throw 'Synthetic secret was retained in report output.'
    }
    if (-not $allOutput.Contains('<redacted>')) {
        throw 'Expected redaction marker was not found.'
    }

    $report = $jsonRaw | ConvertFrom-Json
    if (-not $report.Demo -or -not $report.ReadOnly) {
        throw 'Demo/read-only report flags are incorrect.'
    }
    if (@($report.Findings).Count -lt 1) {
        throw 'Demo report contains no prioritized findings.'
    }
    if ($console -notmatch 'Showing 1/3' -or $console -match '\[2\]\[MED\]') { throw 'Top limit did not produce a compact console.' }
    if (-not $console.Contains([string][char]27)) { throw 'Default ANSI color was not emitted.' }
    $env:NO_COLOR = '1'
    $plain = @(& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $scriptPath -Demo) -join "`n"
    if ($LASTEXITCODE -ne 0 -or $plain.Contains([string][char]27)) { throw 'NO_COLOR was not respected.' }
    $env:NO_COLOR = $null
    if ($console -match '\[01\]' -or $allOutput -match 'Ordinary inventory noise') { throw 'Informational noise leaked into candidates.' }
    if (@($report.Findings).Count -ne 3) { throw 'Top limit incorrectly truncated the complete report.' }
    if ($text -notmatch 'Credential content: settings.config.bak') { throw 'Credential demo is missing.' }
    foreach ($finding in $report.Findings) {
        if (@($finding.Commands).Count -eq 0) { throw 'Candidate has no next commands.' }
        foreach ($command in $finding.Commands) {
            $commandTokens = $null; $commandErrors = $null
            [System.Management.Automation.Language.Parser]::ParseInput($command, [ref]$commandTokens, [ref]$commandErrors) | Out-Null
            if ($commandErrors.Count) { throw "Invalid generated command: $command" }
        }
    }
    if ($html -notmatch 'data-filter="HIGH"' -or $html -notmatch 'NEXT COMMANDS / PowerShell') { throw 'HTML filters or command blocks are missing.' }
    foreach ($field in @('NetworkRequests', 'TargetMutations', 'ServicesChanged', 'TasksTriggered', 'InstallersExecuted', 'ExploitsExecuted', 'SecretsRetained')) {
        if ([int]$report.SafetyStats.$field -ne 0) {
            throw "Safety counter is non-zero: $field=$($report.SafetyStats.$field)"
        }
    }
    if ([int]$report.SafetyStats.OutputFilesWritten -ne 3) {
        throw "Unexpected output count: $($report.SafetyStats.OutputFilesWritten)"
    }

    & (Join-Path $PSScriptRoot 'Test-WindowsCandidates.ps1')
    & (Join-Path $PSScriptRoot 'Test-WindowsCoverage.ps1')
    & (Join-Path $PSScriptRoot 'Test-WindowsCredentials.ps1')
    Write-Host 'Windows report, compact view, ANSI, commands, filtering and redaction tests: PASS' -ForegroundColor Green
}
finally {
    $env:NO_COLOR = $previousNoColor
    if (Test-Path -LiteralPath $testRoot) {
        $resolvedTestRoot = (Resolve-Path -LiteralPath $testRoot).Path
        $tempBase = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\') + '\'
        if (-not $resolvedTestRoot.StartsWith($tempBase, [StringComparison]::OrdinalIgnoreCase) -or (Split-Path -Leaf $resolvedTestRoot) -notlike 'lpe-scope-test-*') { throw 'Refusing cleanup outside the test directory.' }
        Remove-Item -LiteralPath $resolvedTestRoot -Recurse -Force
    }
}
