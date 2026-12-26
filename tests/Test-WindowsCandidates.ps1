$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$scriptPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'windows\lpe-scope.ps1'
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$errors)
# Import function definitions only. The live entry point is never evaluated.
foreach ($function in $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
    . ([scriptblock]::Create($function.Extent.Text))
}
$script:Findings = New-Object 'System.Collections.Generic.List[object]'
$script:Errors = New-Object 'System.Collections.Generic.List[object]'
$script:FindingKeys = @{}; $script:FindingGroups = @{}; $script:AclCache = @{}
$script:SuppressedFindings = 0; $script:Stats = @{ ChecksRun=0 }
$script:CurrentSidSet = @{ 'S-1-5-32-545'=$true }
$script:DenySidSet = @{ 'S-1-5-32-545'=$true; 'S-1-5-32-544'=$true }

function New-TestAce {
    param([string]$Sid, [string]$Type='Allow', [string]$Propagation='None')
    [pscustomobject]@{
        IdentityReference = [Security.Principal.SecurityIdentifier]::new($Sid)
        RegistryRights = [Security.AccessControl.RegistryRights]::FullControl
        AccessControlType = [Security.AccessControl.AccessControlType]$Type
        PropagationFlags = [Security.AccessControl.PropagationFlags]$Propagation
        IsInherited = $false
    }
}
function Get-Acl { param([string]$LiteralPath) return $script:TestAcl }

$script:TestAcl = [pscustomobject]@{ Owner='SYSTEM'; Access=@((New-TestAce 'S-1-5-32-544'), (New-TestAce 'S-1-5-32-546'), (New-TestAce 'S-1-5-32-545' 'Allow' 'InheritOnly')) }
$signal = Get-AclSignal -Kind Registry -Path 'Registry::synthetic-noise'
if (@($signal.Allow).Count -ne 0) { throw 'Admin, non-member or inherit-only ACE was treated as usable access.' }

$script:TestAcl = [pscustomobject]@{ Owner='SYSTEM'; Access=@((New-TestAce 'S-1-5-32-545'), (New-TestAce 'S-1-5-32-544' 'Deny')) }
$signal = Get-AclSignal -Kind Registry -Path 'Registry::synthetic-deny'
if (@($signal.Allow).Count -ne 1 -or @($signal.Deny).Count -ne 1) { throw 'Enabled allow or deny-only group evidence was lost.' }
Add-AclFinding -Category service -Title Demo -Signal $signal -Context 'Synthetic service' -GroupKey service:demo
if ($script:Findings[0].Severity -ne 'MED') { throw 'Deny evidence was not downgraded to conditional priority.' }
Add-Finding -Severity HIGH -Category service -Title Demo -Evidence 'Second artifact' -NextCheck 'Check it' -Commands @('sc.exe qc ''demo''') -GroupKey service:demo
if ($script:Findings.Count -ne 1 -or $script:Findings[0].Severity -ne 'HIGH' -or @($script:Findings[0].Commands).Count -ne 2) { throw 'Service grouping lost a command or failed to merge.' }

$literal = 'C:\Lab\O''Brien $(Write-Output unexpected); [x]\file.exe'
$quoted = Quote-PowerShellLiteral $literal
$quotedAst = [System.Management.Automation.Language.Parser]::ParseInput("Get-Item -LiteralPath $quoted", [ref]$tokens, [ref]$errors)
$constant = @($quotedAst.FindAll({ param($node) $node -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $node.StringConstantType -eq 'SingleQuoted' }, $true))
if ($errors.Count -or $constant.Count -ne 1 -or $constant[0].Value -cne $literal) { throw 'Metadata did not remain a single exact PowerShell literal.' }
if ((Html-Encode '<script>alert(1)</script>') -cne '&lt;script&gt;alert(1)&lt;/script&gt;') { throw 'HTML metadata was not escaped.' }
Write-Host 'Windows synthetic ACL, grouping and literal-quoting tests: PASS' -ForegroundColor Green
