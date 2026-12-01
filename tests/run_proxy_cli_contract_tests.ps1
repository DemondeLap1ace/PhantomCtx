[CmdletBinding()]
param(
    [switch]$SkipBuild
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
$phantomCtx = [IO.Path]::GetFullPath((Join-Path $root 'x64\PhantomCtx.exe'))
$artifactRoot = [IO.Path]::GetFullPath((Join-Path $root 'x64\proxy-cli-contract'))
$evidencePath = [IO.Path]::GetFullPath((Join-Path $root 'tests\results\proxy-cli-contract.json'))

$evidence = [ordered]@{
    schemaVersion = 1
    test = 'proxy-cli-contract'
    contractVersion = 1
    startedUtc = [DateTime]::UtcNow.ToString('o')
    completedUtc = $null
    status = 'running'
    skipBuild = [bool]$SkipBuild
    executable = $phantomCtx
    executableSha256 = $null
    assertions = [ordered]@{}
    cases = [ordered]@{}
    error = $null
}

function Write-Evidence {
    $directory = Split-Path -Parent $evidencePath
    if (!(Test-Path -LiteralPath $directory)) {
        New-Item -ItemType Directory -Path $directory -Force | Out-Null
    }
    $evidence.completedUtc = [DateTime]::UtcNow.ToString('o')
    $json = $evidence | ConvertTo-Json -Depth 8
    [IO.File]::WriteAllText($evidencePath, $json + [Environment]::NewLine,
                             [Text.UTF8Encoding]::new($false))
}

function Invoke-Captured {
    param([string[]]$Arguments)

    $oldErrorAction = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & $phantomCtx @Arguments 2>&1 | ForEach-Object { [string]$_ }
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $oldErrorAction
    }
    [pscustomobject]@{
        ExitCode = $exitCode
        Output = ($output -join [Environment]::NewLine)
    }
}

function Assert-Contains {
    param(
        [string]$Text,
        [string]$Expected,
        [string]$Context
    )

    if ($Text.IndexOf($Expected, [StringComparison]::OrdinalIgnoreCase) -lt 0) {
        throw "$Context did not contain '$Expected'. Output:`n$Text"
    }
}

function Run-Case {
    param(
        [string]$Name,
        [string[]]$Arguments,
        [int]$ExpectedExitCode,
        [string]$ExpectedText
    )

    $result = Invoke-Captured -Arguments $Arguments
    if ($result.ExitCode -ne $ExpectedExitCode) {
        throw "$Name expected exit code $ExpectedExitCode but received $($result.ExitCode). Output:`n$($result.Output)"
    }
    Assert-Contains -Text $result.Output -Expected $ExpectedText -Context $Name
    $evidence.cases[$Name] = [ordered]@{
        exitCode = $result.ExitCode
        expectedExitCode = $ExpectedExitCode
        output = $result.Output
    }
    Write-Host "[PASS] $Name"
}

trap {
    $evidence.status = 'failed'
    $evidence.error = $_.Exception.Message
    try { Write-Evidence } catch { }
    exit 1
}

if (!$SkipBuild) {
    & (Join-Path $root 'compile.bat')
    if ($LASTEXITCODE -ne 0) {
        throw "PhantomCtx build failed with exit code $LASTEXITCODE"
    }
}
if (!(Test-Path -LiteralPath $phantomCtx -PathType Leaf)) {
    throw "PhantomCtx.exe was not found at '$phantomCtx'"
}

New-Item -ItemType Directory -Path $artifactRoot -Force | Out-Null
$evidence.executableSha256 = (Get-FileHash -LiteralPath $phantomCtx -Algorithm SHA256).Hash
$notepad = Join-Path $env:WINDIR 'System32\notepad.exe'
if (!(Test-Path -LiteralPath $notepad -PathType Leaf)) {
    throw "notepad.exe was not found at '$notepad'"
}

Run-Case 'help' @('-m', 'proxy', '-h') 0 'Usage:'
Run-Case 'help-orig-name' @('-m', 'proxy', '-h') 0 '--orig-name <NAME>'
Run-Case 'missing-target' @('-m', 'proxy', '-s', 'analyze') 1 'proxy requires -p <TARGET> and -d <DLL>'
Run-Case 'unknown-option' @('-m', 'proxy', '-s', 'analyze', '-p', 'x', '-d', 'y', '--bogus') 1 "Unknown proxy argument '--bogus'"
Run-Case 'analyze-rejects-out-dir' @('-m', 'proxy', '-s', 'analyze', '-p', 'x', '-d', 'y', '--out-dir', 'z') 1 "Proxy option '--out-dir' is not valid for 'analyze'"
Run-Case 'verify-rejects-json' @('-m', 'proxy', '-s', 'verify', '-p', 'x', '-d', 'y', '--dll-path', 'z', '--json', 'q') 1 "Proxy option '--json' is not valid for 'verify'"
Run-Case 'missing-option-value' @('-m', 'proxy', '-s', 'analyze', '-p', 'x', '-d', 'y', '--json') 1 "Proxy option '--json' requires a value"
Run-Case 'generate-rejects-entry-without-payload' @('-m', 'proxy', '-s', 'generate', '-p', 'x', '-d', 'y', '--entry', 'StartW', '--out-dir', 'z') 1 '--entry requires --payload'
Run-Case 'invalid-all-exports' @('-m', 'proxy', '-s', 'analyze', '-p', 'x', '-d', 'y', '--all-exports', 'maybe') 1 "--all-exports must be 'yes' or 'no'"
Run-Case 'generate-requires-out-dir' @('-m', 'proxy', '-s', 'generate', '-p', 'x', '-d', 'y') 1 'generate requires --out-dir'
Run-Case 'verify-requires-dll-path' @('-m', 'proxy', '-s', 'verify', '-p', 'x', '-d', 'y') 1 'verify requires --dll-path <PROXY>'

$analyzeJson = Join-Path $artifactRoot 'notepad-user32-analyze.json'
Run-Case 'analyze-notepad-user32' @(
    '-m', 'proxy', '-s', 'analyze', '-p', $notepad,
    '-d', 'user32.dll', '--original-dll', 'user32.dll',
    '--json', $analyzeJson
) 0 'Required exports: 87'

if (!(Test-Path -LiteralPath $analyzeJson -PathType Leaf)) {
    throw "Analyze JSON was not written: $analyzeJson"
}
$plan = Get-Content -LiteralPath $analyzeJson -Raw -Encoding UTF8 | ConvertFrom-Json
if ($plan.status -ne 'ready' -or
    $plan.imports.required -ne 87 -or
    $plan.imports.named -ne 87 -or
    $plan.imports.ordinal -ne 0 -or
    $plan.imports.missing -ne 0) {
    throw "Unexpected notepad analyze plan: $($plan | ConvertTo-Json -Depth 5)"
}
if ($plan.forwardingMode -ne 'closure' -or
    $plan.closureExportCount -ne ($plan.imports.required + $plan.closureAddedExports) -or
    $plan.closureExportCount -gt $plan.fullExportCount) {
    throw "Unexpected notepad closure plan: $($plan | ConvertTo-Json -Depth 5)"
}
if ([string]$plan.original.moduleBase -notmatch '^user32_[a-z0-9]{8}$') {
    throw "Default original module name was not randomized: $($plan.original.moduleBase)"
}

$explicitAnalyzeJson = Join-Path $artifactRoot 'notepad-user32-explicit-orig.json'
Run-Case 'analyze-explicit-orig-name' @(
    '-m', 'proxy', '-s', 'analyze', '-p', $notepad,
    '-d', 'user32.dll', '--original-dll', 'user32.dll',
    '--orig-name', 'user32_static01',
    '--json', $explicitAnalyzeJson
) 0 'Staged original module: user32_static01'
$explicitPlan = Get-Content -LiteralPath $explicitAnalyzeJson -Raw -Encoding UTF8 |
    ConvertFrom-Json
if ($explicitPlan.original.moduleBase -ne 'user32_static01') {
    throw "Explicit original module name was not preserved: $($explicitPlan.original.moduleBase)"
}
Run-Case 'invalid-orig-name' @(
    '-m', 'proxy', '-s', 'analyze', '-p', $notepad,
    '-d', 'user32.dll', '--original-dll', 'user32.dll',
    '--orig-name', 'bad.name'
) 1 'Invalid --orig-name value'

$mpnotify = Join-Path $env:WINDIR 'System32\mpnotify.exe'
if (!(Test-Path -LiteralPath $mpnotify -PathType Leaf)) {
    throw "mpnotify.exe was not found at '$mpnotify'"
}
$mpnotifyAnalyzeJson = Join-Path $artifactRoot 'mpnotify-advapi32-analyze.json'
Run-Case 'analyze-mpnotify-dependency-closure' @(
    '-m', 'proxy', '-s', 'analyze', '-p', $mpnotify,
    '-d', 'advapi32.dll', '--original-dll', 'advapi32.dll',
    '--json', $mpnotifyAnalyzeJson
) 0 'Dependency closure: complete'
$mpnotifyPlan = Get-Content -LiteralPath $mpnotifyAnalyzeJson -Raw -Encoding UTF8 |
    ConvertFrom-Json
if ($mpnotifyPlan.dependencies.dependencyCount -ne 12 -or
    $mpnotifyPlan.dependencies.requirementCount -ne 74 -or
    $mpnotifyPlan.dependencies.resolvedCount -ne 60 -or
    $mpnotifyPlan.dependencies.missingCount -ne 0 -or
    $mpnotifyPlan.dependencies.missingDllCount -ne 0 -or
    $mpnotifyPlan.dependencies.inspectionFailureCount -ne 0 -or
    $mpnotifyPlan.dependencies.apiSetDependencyCount -ne 6 -or
    $mpnotifyPlan.dependencies.apiSetRequirementCount -ne 14 -or
    $mpnotifyPlan.dependencies.closureComplete -ne $true) {
    throw "Unexpected mpnotify dependency closure: $($mpnotifyPlan.dependencies | ConvertTo-Json -Depth 5)"
}

$evidence.assertions.help = $true
$evidence.assertions.usageErrors = $true
$evidence.assertions.notepadAnalyze = $true
$evidence.assertions.closurePlanShape = $true
$evidence.assertions.origNameRandomized = $true
$evidence.assertions.origNameExplicit = $true
$evidence.assertions.dependencyClosure = $true
$evidence.status = 'passed'
Write-Evidence

Write-Host '[PASS] Proxy CLI contract tests completed'
Write-Host "[INFO] Evidence: $evidencePath"
