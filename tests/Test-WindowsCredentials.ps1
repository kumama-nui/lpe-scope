$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$scriptPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'windows\lpe-scope.ps1'
$tokens=$null; $errors=$null
$ast = [Management.Automation.Language.Parser]::ParseFile($scriptPath,[ref]$tokens,[ref]$errors)
foreach ($definition in $ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] },$false)) { . ([scriptblock]::Create($definition.Extent.Text)) }
$script:Findings = [Collections.Generic.List[object]]::new()
$script:Sections = [Collections.Generic.List[object]]::new()
$script:FindingKeys=@{}; $script:FindingGroups=@{}; $script:SuppressedFindings=0
$script:CredentialStats=@{ Checked=0; Matched=0; Unsupported=0; Bounded=0; Bytes=0L; Manual=0 }
$script:SelfPath=$scriptPath
$Mode='Quick'; $MaxItems=80; $Details=$false; $Quiet=$true; $Color='Never'; $NoColor=$true
$cases = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'credential-cases.json') -Raw | ConvertFrom-Json
foreach ($case in $cases) {
    $hits = @(Get-CredentialMatches $case.text $case.name)
    if (($hits.Count -gt 0) -ne $case.hit) { throw "Credential matcher regression: $($case.name); hits=$($hits | ConvertTo-Json -Compress)" }
    if (($hits | ConvertTo-Json -Depth 4) -match 'LabOnly_') { throw 'Secret leaked from matcher.' }
}
$testRoot=Join-Path ([IO.Path]::GetTempPath()) ('lpe-scope-credential-' + [guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path $testRoot)
Add-Type -AssemblyName System.IO.Compression,System.IO.Compression.FileSystem
function Write-TestZip {
    param([string]$Path,[hashtable]$Entries)
    $zip=[IO.Compression.ZipFile]::Open($Path,[IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($key in $Entries.Keys) {
            $entry=$zip.CreateEntry($key)
            $writer=[IO.StreamWriter]::new($entry.Open())
            try { $writer.Write($Entries[$key]) } finally { $writer.Dispose() }
        }
    } finally { $zip.Dispose() }
}
$readerTestPath = $env:PATH
try {
    # Ensure content readers and emitted commands cannot discover Python/pdftotext.
    $env:PATH = ''
    $pdfCases = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'pdf-cases.json') -Raw | ConvertFrom-Json
    foreach ($case in $pdfCases) {
        $path = Join-Path $testRoot $case.name
        [IO.File]::WriteAllBytes($path,[Convert]::FromBase64String($case.base64))
        $text = ''
        try { $text = Read-CredentialSimplePdf $path } catch { if ($case.hit) { throw } }
        $hits = @(Get-CredentialMatches $text $case.name)
        if (($hits.Count -gt 0) -ne $case.hit) { throw "Native PDF regression: $($case.name)" }
        if ($case.hit -and -not $text.Contains($case.contains)) { throw "PDF token decoding regression: $($case.name)" }
        if ($case.hit) {
            $command = @(Get-CredentialCheckCommands $path 'PDF simple text (partial)' $hits[0].Line)[0]
            $excerpt = & ([scriptblock]::Create($command)) | Out-String
            if (-not $excerpt.Contains($case.contains) -or $excerpt -match 'LPE-SCOPE WINDOWS|Completed in') { throw 'PDF confirmation command did not select a scan-free excerpt.' }
        }
    }
    Write-TestZip (Join-Path $testRoot 'onboarding.docx') @{ 'word/document.xml'='<w:document xmlns:w="urn:test"><w:body><w:p><w:r><w:t>Temporary pass</w:t></w:r><w:r><w:t>word: LabOnly_Doc42!</w:t></w:r></w:p></w:body></w:document>' }
    Write-TestZip (Join-Path $testRoot 'accounts.xlsx') @{
        'xl/sharedStrings.xml'='<sst xmlns="urn:test"><si><t>username</t></si><si><t>password</t></si><si><t>svc</t></si><si><t>LabOnly_Sheet42!</t></si></sst>'
        'xl/worksheets/sheet1.xml'='<worksheet xmlns="urn:test"><sheetData><row><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row><row><c r="A2" t="s"><v>2</v></c><c r="B2" t="s"><v>3</v></c></row></sheetData></worksheet>'
    }
    Write-TestZip (Join-Path $testRoot 'config-backup.zip') @{ 'app/config.ini'='password=LabOnly_Zip42!'; '../do-not-extract.txt'='password=LabOnly_Traversal42!'; 'a-binary.cfg'=([string][char]0 + 'binary') }
    Write-TestZip (Join-Path $testRoot 'ordinary.docx') @{ 'word/document.xml'='<document><p>Meeting minutes: nothing sensitive.</p></document>' }
    Write-TestZip (Join-Path $testRoot 'onboarding-xxe.docx') @{ 'word/document.xml'='<!DOCTYPE doc [<!ENTITY external SYSTEM "file:///DO_NOT_READ">]><doc><p>&external;</p></doc>' }
    Write-TestZip (Join-Path $testRoot 'huge.zip') @{ 'huge.cfg'=('x' * 1100000 + "`npassword=LabOnly_OverLimit42!") }
    $stream=[IO.File]::Create((Join-Path $testRoot 'config.bak.gz'))
    $gzip=[IO.Compression.GZipStream]::new($stream,[IO.Compression.CompressionMode]::Compress)
    $writer=[IO.StreamWriter]::new($gzip)
    $writer.Write('password=LabOnly_Gzip42!'); $writer.Dispose(); $stream.Dispose()
    [IO.File]::WriteAllText((Join-Path $testRoot 'utf16.config'),'password=LabOnly_Utf1642!',[Text.Encoding]::Unicode)
    [IO.File]::WriteAllText((Join-Path $testRoot 'sample.cfg'),'password=LabOnly_Sample42!')
    $oddName = 'odd '' $(Write-Output NEVER_EXECUTED).ini'
    [IO.File]::WriteAllText((Join-Path $testRoot $oddName),'password=LabOnly_Quoted42!')
    [void](New-Item -ItemType Directory -Path (Join-Path $testRoot 'node_modules'))
    [IO.File]::WriteAllText((Join-Path $testRoot 'node_modules\config.ini'),'password=LabOnly_Dependency42!')
    function Get-CredentialRoots { return @($testRoot) }
    Invoke-CredentialHunt
    foreach ($name in @('onboarding.docx','accounts.xlsx','config-backup.zip','config.bak.gz','utf16.config')) {
        if (@($script:Findings | Where-Object { $_.Title -eq "Credential content: $name" }).Count -ne 1) { throw "Document/backup detection failed: $name" }
    }
    $report=$script:Findings | ConvertTo-Json -Depth 8
    if ($report -match 'LabOnly_|ordinary.docx|do-not-extract|sample.cfg|node_modules') { throw 'Noise, archive traversal name or secret was retained.' }
    if ($report -notmatch 'onboarding-xxe.docx') { throw 'Unsupported relevant document was not marked for manual review.' }
    if ($script:CredentialStats.Bounded -lt 1) { throw 'Archive size limit was not enforced.' }
    if (@($script:Findings | Where-Object { $_.Title -eq "Credential content: $oddName" }).Count -ne 1) { throw 'Quoted path was not detected.' }
    foreach ($finding in $script:Findings) {
        if (@($finding.Commands).Count -eq 0) { throw 'Missing next command.' }
        foreach ($command in $finding.Commands) {
            [void][Management.Automation.Language.Parser]::ParseInput($command,[ref]$tokens,[ref]$errors)
            if ($errors.Count) { throw "Invalid confirmation command: $command" }
            if ($finding.Title -like 'Credential content:*') {
                $excerpt = & ([scriptblock]::Create($command)) | Out-String
                if ($excerpt -notmatch 'LabOnly_' -or $excerpt -match 'LPE-SCOPE WINDOWS|Completed in') { throw 'Confirmation command did not display the indicated content without a scan.' }
            }
        }
    }
    Write-Host 'Windows default credential content, noise exclusions, Office/archives, limits and value withholding: PASS' -ForegroundColor Green
}
finally {
    $env:PATH = $readerTestPath
    $resolved=[IO.Path]::GetFullPath($testRoot)
    $base=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\') + '\'
    if (-not $resolved.StartsWith($base,[StringComparison]::OrdinalIgnoreCase) -or (Split-Path -Leaf $resolved) -notlike 'lpe-scope-credential-*') { throw 'Unsafe test cleanup path.' }
    Remove-Item -LiteralPath $resolved -Recurse -Force
}
