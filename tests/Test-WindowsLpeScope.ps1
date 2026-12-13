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

try {
    $textPath = Join-Path $testRoot 'report.txt'
    $htmlPath = Join-Path $testRoot 'report.html'
    $jsonPath = Join-Path $testRoot 'report.json'

    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $scriptPath `
        -Demo -Quiet -NoColor `
        -TextReport $textPath -HtmlReport $htmlPath -JsonReport $jsonPath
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
    foreach ($field in @('NetworkRequests', 'TargetMutations', 'ServicesChanged', 'TasksTriggered', 'InstallersExecuted', 'ExploitsExecuted', 'SecretsRetained')) {
        if ([int]$report.SafetyStats.$field -ne 0) {
            throw "Safety counter is non-zero: $field=$($report.SafetyStats.$field)"
        }
    }
    if ([int]$report.SafetyStats.OutputFilesWritten -ne 3) {
        throw "Unexpected output count: $($report.SafetyStats.OutputFilesWritten)"
    }

    Write-Host 'Windows AST, demo, report, safety-counter, and redaction tests: PASS' -ForegroundColor Green
}
finally {
    if (Test-Path -LiteralPath $testRoot) {
        Remove-Item -LiteralPath $testRoot -Recurse -Force
    }
}
