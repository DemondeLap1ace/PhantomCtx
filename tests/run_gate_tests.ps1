[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [string]$PayloadPath,
    [int]$ExternalPayloadTimeoutSeconds = 20
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
$artifactRoot = [IO.Path]::GetFullPath((Join-Path $root 'x64\gate-tests'))
$evidencePath = [IO.Path]::GetFullPath((Join-Path $root 'tests\results\latest.json'))
$script:testEvidence = [ordered]@{
    schemaVersion = 1
    test = 'gate-proxy-integration'
    startedUtc = [DateTime]::UtcNow.ToString('o')
    completedUtc = $null
    status = 'running'
    skipBuild = [bool]$SkipBuild
    payloadInput = if ($PayloadPath) { [IO.Path]::GetFullPath($PayloadPath) } else { $null }
    payloadSha256 = $null
    artifactRoot = $artifactRoot
    evidencePath = $evidencePath
    assertions = [ordered]@{}
    artifacts = [ordered]@{}
    externalPayload = $null
    error = $null
}
$rootPrefix = $root.TrimEnd('\') + '\'
if (!$artifactRoot.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) {
    throw "Refusing to clean an artifact path outside the repository: $artifactRoot"
}

function Add-TestArtifact {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$Path
    )

    if (!(Test-Path -LiteralPath $Path -PathType Leaf)) {
        $script:testEvidence.artifacts[$Name] = [ordered]@{ path = $Path; exists = $false }
        return
    }

    $item = Get-Item -LiteralPath $Path
    $script:testEvidence.artifacts[$Name] = [ordered]@{
        path = $item.FullName
        bytes = $item.Length
        sha256 = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash
    }
}

function Set-TestAssertion {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][bool]$Passed
    )
    $script:testEvidence.assertions[$Name] = $Passed
}

function Write-TestEvidence {
    $directory = Split-Path -Parent $evidencePath
    if (!(Test-Path -LiteralPath $directory)) {
        New-Item -ItemType Directory -Path $directory -Force | Out-Null
    }
    $script:testEvidence.completedUtc = [DateTime]::UtcNow.ToString('o')
    $json = $script:testEvidence | ConvertTo-Json -Depth 8
    [IO.File]::WriteAllText($evidencePath, $json + [Environment]::NewLine,
                             [Text.UTF8Encoding]::new($false))
}

trap {
    $script:testEvidence.status = 'failed'
    $script:testEvidence.error = $_.Exception.Message
    try {
        Add-TestArtifact 'phantomCtx' (Join-Path $root 'x64\PhantomCtx.exe')
        Add-TestArtifact 'notepadUser32Analyze' (Join-Path $artifactRoot 'notepad-user32-analyze.json')
    }
    catch {
    }
    Write-TestEvidence
    exit 1
}

function Invoke-Native {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [string[]]$Arguments
    )

    & $FilePath @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$FilePath failed with exit code $LASTEXITCODE"
    }
}

function Invoke-Captured {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [string[]]$Arguments
    )

    $oldErrorAction = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & $FilePath @Arguments 2>&1 | ForEach-Object { [string]$_ }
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
        [Parameter(Mandatory = $true)]
        [string]$Text,
        [Parameter(Mandatory = $true)]
        [string]$Expected,
        [Parameter(Mandatory = $true)]
        [string]$Context
    )

    if ($Text.IndexOf($Expected, [StringComparison]::OrdinalIgnoreCase) -lt 0) {
        throw "$Context did not contain '$Expected'. Output:`n$Text"
    }
}

function Wait-ForText {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [Parameter(Mandatory = $true)]
        [string]$Expected,
        [int]$TimeoutSeconds = 15
    )

    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    do {
        if (Test-Path -LiteralPath $Path) {
            $text = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
            if ($text -and $text.IndexOf($Expected,
                                           [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                return $text
            }
        }
        Start-Sleep -Milliseconds 100
    } while ([DateTime]::UtcNow -lt $deadline)

    $partial = ''
    if (Test-Path -LiteralPath $Path) {
        $partial = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
    }
    throw "Timed out waiting for '$Expected' in '$Path'. Partial content:`n$partial"
}

function Stop-TestProcess {
    param([int]$ProcessId)

    if ($ProcessId -le 0) {
        return
    }
    $process = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
    if ($process) {
        Stop-Process -Id $ProcessId -Force -ErrorAction SilentlyContinue
    }
}

function Invoke-SpawnLoadTest {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Payload,
        [Parameter(Mandatory = $true)]
        [string]$Label,
        [Parameter(Mandatory = $true)]
        [string]$Proxy,
        [Parameter(Mandatory = $true)]
        [string]$TargetExe,
        [Parameter(Mandatory = $true)]
        [string]$PhantomCtx,
        [Parameter(Mandatory = $true)]
        [string]$MarkerDirectory,
        [int]$StartTimeoutSeconds = 15
    )

    $proxyMarker = Join-Path $MarkerDirectory "$Label-proxy.txt"
    $payloadMarker = Join-Path $MarkerDirectory "$Label-payload.txt"
    $resultMarker = Join-Path $MarkerDirectory "$Label-result.txt"
    Remove-Item -LiteralPath $proxyMarker, $payloadMarker, $resultMarker -Force -ErrorAction SilentlyContinue

    $targetPid = 0
    $oldProxyMarker = $env:PHANTOMCTX_PROXY_MARKER
    $oldPayloadPath = $env:PHANTOMCTX_PAYLOAD_PATH
    $oldPayloadMarker = $env:PHANTOMCTX_PAYLOAD_MARKER
    $oldResultMarker = $env:PHANTOMCTX_RESULT_MARKER
    $workingDirectory = Split-Path -Parent $Proxy
    Push-Location $workingDirectory

    try {
        $env:PHANTOMCTX_PROXY_MARKER = $proxyMarker
        $env:PHANTOMCTX_PAYLOAD_PATH = $Payload
        $env:PHANTOMCTX_PAYLOAD_MARKER = $payloadMarker
        $env:PHANTOMCTX_RESULT_MARKER = $resultMarker

        $spawn = Invoke-Captured $PhantomCtx @(
            '-m', 'spawn', '-s', 'add-entry',
            '-p', $TargetExe,
            '-d', 'gate_fixture.dll',
            '--dll-path', $Proxy
        )
        if ($spawn.ExitCode -ne 0) {
            throw "PhantomCtx spawn failed for '$Label'. Output:`n$($spawn.Output)"
        }

        $pidMatch = [regex]::Match($spawn.Output, 'Suspended target created: PID\s+(\d+)')
        if ($pidMatch.Success) {
            $targetPid = [int]$pidMatch.Groups[1].Value
        }

        $targetProcess = $null
        if ($targetPid -gt 0) {
            $targetProcess = Get-Process -Id $targetPid -ErrorAction SilentlyContinue
        }
        $proxyText = Wait-ForText -Path $proxyMarker -Expected 'payload-start-called' `
                                  -TimeoutSeconds $StartTimeoutSeconds
        return [pscustomobject]@{
            ProcessId = $targetPid
            Process = $targetProcess
            ProxyMarker = $proxyMarker
            PayloadMarker = $payloadMarker
            ResultMarker = $resultMarker
            ProxyText = $proxyText
        }
    }
    finally {
        Pop-Location
        $env:PHANTOMCTX_PROXY_MARKER = $oldProxyMarker
        $env:PHANTOMCTX_PAYLOAD_PATH = $oldPayloadPath
        $env:PHANTOMCTX_PAYLOAD_MARKER = $oldPayloadMarker
        $env:PHANTOMCTX_RESULT_MARKER = $oldResultMarker
    }
}

if (!$SkipBuild) {
    Push-Location $root
    try {
        Invoke-Native (Join-Path $root 'compile.bat') @()
    }
    finally {
        Pop-Location
    }
}

$phantomCtx = Join-Path $root 'x64\PhantomCtx.exe'
if (!(Test-Path -LiteralPath $phantomCtx)) {
    throw "PhantomCtx.exe was not found at '$phantomCtx'. Run without -SkipBuild."
}

if (Test-Path -LiteralPath $artifactRoot) {
    Remove-Item -LiteralPath $artifactRoot -Recurse -Force
}

$buildDir = Join-Path $artifactRoot 'build'
$proxyDir = Join-Path $artifactRoot 'proxy'
$nativeProxyDir = Join-Path $artifactRoot 'native-proxy'
$explicitProxyDir = Join-Path $artifactRoot 'explicit-orig-proxy'
$notepadProxyDir = Join-Path $artifactRoot 'notepad-user32'
$markerDir = Join-Path $artifactRoot 'markers'
New-Item -ItemType Directory -Path $buildDir, $proxyDir, $nativeProxyDir, $explicitProxyDir, $markerDir -Force | Out-Null

$originalSource = Join-Path $PSScriptRoot 'gate_fixture_original.c'
$targetSource = Join-Path $PSScriptRoot 'gate_fixture_target.c'
$payloadSource = Join-Path $PSScriptRoot 'gate_fixture_payload.c'
$targetManifest = Join-Path $PSScriptRoot 'gate_fixture_target.manifest'

$originalBuildDll = Join-Path $buildDir 'gate_fixture.dll'
$originalDll = Join-Path $buildDir 'gate_fixture_orig.dll'
$originalLib = Join-Path $buildDir 'gate_fixture.lib'
$originalForwardLib = Join-Path $buildDir 'gate_fixture_orig.lib'
$targetExe = Join-Path $buildDir 'gate_fixture_target.exe'
$payloadDll = Join-Path $proxyDir 'gate_fixture_payload.dll'
$proxyDef = Join-Path $nativeProxyDir 'gate_fixture.def'
$proxyDll = Join-Path $nativeProxyDir 'gate_fixture.dll'
$proxyLib = Join-Path $nativeProxyDir 'gate_fixture_proxy.lib'
$proxyManifest = Join-Path $nativeProxyDir 'proxy-manifest.json'

Write-Host "[INFO] Building original fixture DLL"
Invoke-Native 'cl.exe' @(
    '/nologo', '/W4', '/WX', '/O2', '/LD', $originalSource,
    '/Fo:' + (Join-Path $buildDir 'gate_fixture_original.obj'),
    '/link', "/OUT:$originalBuildDll", "/IMPLIB:$originalLib"
)
Move-Item -LiteralPath $originalBuildDll -Destination $originalDll
Invoke-Native 'cl.exe' @(
    '/nologo', '/W4', '/WX', '/O2', '/LD', $originalSource,
    '/Fo:' + (Join-Path $buildDir 'gate_fixture_orig_link.obj'),
    '/link', "/OUT:$originalDll", "/IMPLIB:$originalForwardLib"
)

Write-Host "[INFO] Building delay-IAT target and payload fixtures"
Invoke-Native 'cl.exe' @(
    '/nologo', '/W4', '/WX', '/O2', $targetSource,
    '/Fo:' + (Join-Path $buildDir 'gate_fixture_target.obj'),
    '/link', $originalLib, "/OUT:$targetExe", '/DELAYLOAD:gate_fixture.dll',
    'delayimp.lib', '/SUBSYSTEM:CONSOLE', '/MANIFEST:EMBED',
    "/MANIFESTINPUT:$targetManifest"
)
Invoke-Native 'cl.exe' @(
    '/nologo', '/W4', '/WX', '/O2', '/LD', $payloadSource,
    '/Fo:' + (Join-Path $proxyDir 'gate_fixture_payload.obj'),
    '/link', "/OUT:$payloadDll",
    "/IMPLIB:$proxyDir\gate_fixture_payload.lib"
)

Write-Host "[INFO] Analyzing target imports with the native proxy planner"
$nativeAnalyzeJson = Join-Path $nativeProxyDir 'analyze.json'
$nativeAnalyze = Invoke-Captured $phantomCtx @(
    '-m', 'proxy', '-s', 'analyze', '-p', $targetExe,
    '-d', 'gate_fixture.dll', '--original-dll', $originalDll,
    '--json', $nativeAnalyzeJson
)
if ($nativeAnalyze.ExitCode -ne 0) {
    throw "Native proxy analyze failed. Output:`n$($nativeAnalyze.Output)"
}
Assert-Contains $nativeAnalyze.Output 'Required exports: 2' 'Native proxy analyze output'

Write-Host "[INFO] Generating and building forwarding proxy with the native proxy planner"
$nativeGenerate = Invoke-Captured $phantomCtx @(
    '-m', 'proxy', '-s', 'generate', '-p', $targetExe,
    '-d', 'gate_fixture.dll', '--original-dll', $originalDll,
    '--payload', $payloadDll, '--entry', 'StartW',
    '--out-dir', $nativeProxyDir
)
if ($nativeGenerate.ExitCode -ne 0) {
    throw "Native proxy generation failed. Output:`n$($nativeGenerate.Output)"
}
Assert-Contains $nativeGenerate.Output 'PASS: built proxy' 'Native proxy build output'

$nativeManifest = Get-Content -LiteralPath $proxyManifest -Raw -Encoding UTF8 |
    ConvertFrom-Json
$nativeOriginalModule = [string]$nativeManifest.original.moduleBase
$nativeStagedOriginal = [string]$nativeManifest.artifacts.stagedOriginal
$nativeResourceId = [int]$nativeManifest.payload.resourceId
if ($nativeOriginalModule -notmatch '^gate_fixture_[a-z0-9]{8}$') {
    throw "Native proxy original module was not randomized: $nativeOriginalModule"
}
if ((Split-Path -Leaf $nativeStagedOriginal) -ne "$nativeOriginalModule.dll") {
    throw "Staged original path does not match the randomized module: $nativeStagedOriginal"
}
if ($nativeResourceId -lt 1000 -or $nativeResourceId -gt 65535 -or $nativeResourceId -eq 101) {
    throw "Payload resource ID is outside the randomized range: $nativeResourceId"
}
$nativeBootstrap = Get-Content -LiteralPath $nativeManifest.artifacts.source -Raw -Encoding UTF8
$nativeResource = Get-Content -LiteralPath $nativeManifest.artifacts.payloadResource -Raw -Encoding UTF8
Assert-Contains $nativeBootstrap "#define PC_PAYLOAD_RESOURCE_ID ${nativeResourceId}u" 'Generated bootstrap source'
Assert-Contains $nativeResource "$nativeResourceId RCDATA" 'Generated payload resource'

$defText = Get-Content -LiteralPath $proxyDef -Raw
Assert-Contains $defText "GateFixtureAdd=$nativeOriginalModule.GateFixtureAdd" 'Generated proxy definition'
Assert-Contains $defText "GateFixtureRecord=$nativeOriginalModule.GateFixtureRecord" 'Generated proxy definition'

Write-Host "[INFO] Verifying native forwarding targets"
$nativeVerify = Invoke-Captured $phantomCtx @(
    '-m', 'proxy', '-s', 'verify', '-p', $targetExe,
    '-d', 'gate_fixture.dll', '--original-dll',
    $nativeStagedOriginal,
    '--dll-path', $proxyDll
)
if ($nativeVerify.ExitCode -ne 0) {
    throw "Native proxy verify failed. Output:`n$($nativeVerify.Output)"
}
Assert-Contains $nativeVerify.Output 'verified 2 forwarding' 'Native proxy verify output'
Assert-Contains $nativeVerify.Output "to $nativeOriginalModule" 'Native proxy verify output'
Set-TestAssertion 'randomizedOrigName' $true
Set-TestAssertion 'randomizedPayloadResourceId' $true

Write-Host "[INFO] Verifying explicit --orig-name on proxy generate"
$explicitOrigName = 'gate_fixture_static01'
$explicitGenerate = Invoke-Captured $phantomCtx @(
    '-m', 'proxy', '-s', 'generate', '-p', $targetExe,
    '-d', 'gate_fixture.dll', '--original-dll', $originalDll,
    '--payload', $payloadDll, '--entry', 'StartW',
    '--orig-name', $explicitOrigName,
    '--out-dir', $explicitProxyDir
)
if ($explicitGenerate.ExitCode -ne 0) {
    throw "Explicit-orig proxy generation failed. Output:`n$($explicitGenerate.Output)"
}
$explicitManifestPath = Join-Path $explicitProxyDir 'proxy-manifest.json'
$explicitManifest = Get-Content -LiteralPath $explicitManifestPath -Raw -Encoding UTF8 |
    ConvertFrom-Json
if ([string]$explicitManifest.original.moduleBase -ne $explicitOrigName) {
    throw "Explicit --orig-name was not preserved by generate: $($explicitManifest.original.moduleBase)"
}
$explicitDef = Get-Content -LiteralPath (Join-Path $explicitProxyDir 'gate_fixture.def') -Raw
Assert-Contains $explicitDef "GateFixtureAdd=$explicitOrigName.GateFixtureAdd" 'Explicit-orig proxy definition'
$explicitVerify = Invoke-Captured $phantomCtx @(
    '-m', 'proxy', '-s', 'verify', '-p', $targetExe,
    '-d', 'gate_fixture.dll', '--original-dll', $originalDll,
    '--orig-name', $explicitOrigName,
    '--dll-path', (Join-Path $explicitProxyDir 'gate_fixture.dll')
)
if ($explicitVerify.ExitCode -ne 0) {
    throw "Explicit-orig proxy verification failed. Output:`n$($explicitVerify.Output)"
}
Assert-Contains $explicitVerify.Output "to $explicitOrigName" 'Explicit-orig verify output'
Set-TestAssertion 'explicitOrigNameGenerate' $true

Write-Host "[INFO] Verifying one-level forwarder closure expansion"
$closureDir = Join-Path $artifactRoot 'closure'
$closureProxyDir = Join-Path $closureDir 'proxy'
$closureDepDll = Join-Path $closureDir 'gate_closure_dep.dll'
$closureDepLib = Join-Path $closureDir 'gate_closure_dep.lib'
$closureOriginalDll = Join-Path $closureDir 'gate_closure_original.dll'
$closureOriginalLib = Join-Path $closureDir 'gate_closure_original.lib'
$closureTargetExe = Join-Path $closureDir 'gate_closure_target.exe'
$closureAnalyzeJson = Join-Path $closureDir 'analyze.json'
$closureManifestPath = Join-Path $closureProxyDir 'proxy-manifest.json'
$closureDefPath = Join-Path $closureProxyDir 'gate_closure_original.def'
New-Item -ItemType Directory -Path $closureDir, $closureProxyDir -Force | Out-Null

Invoke-Native 'cl.exe' @(
    '/nologo', '/W4', '/WX', '/O2', '/LD',
    (Join-Path $PSScriptRoot 'gate_closure_dep.c'),
    '/Fo:' + (Join-Path $closureDir 'gate_closure_dep.obj'),
    '/link', "/OUT:$closureDepDll", "/IMPLIB:$closureDepLib"
)
Invoke-Native 'cl.exe' @(
    '/nologo', '/W4', '/WX', '/O2', '/LD',
    (Join-Path $PSScriptRoot 'gate_closure_original.c'),
    '/Fo:' + (Join-Path $closureDir 'gate_closure_original.obj'),
    '/link', "/OUT:$closureOriginalDll", "/IMPLIB:$closureOriginalLib"
)
Invoke-Native 'cl.exe' @(
    '/nologo', '/W4', '/WX', '/O2',
    (Join-Path $PSScriptRoot 'gate_closure_target.c'),
    '/Fo:' + (Join-Path $closureDir 'gate_closure_target.obj'),
    '/link', $closureOriginalLib, "/OUT:$closureTargetExe",
    '/SUBSYSTEM:CONSOLE'
)

$closureAnalyze = Invoke-Captured $phantomCtx @(
    '-m', 'proxy', '-s', 'analyze', '-p', $closureTargetExe,
    '-d', 'gate_closure_original.dll', '--original-dll', $closureOriginalDll,
    '--json', $closureAnalyzeJson
)
if ($closureAnalyze.ExitCode -ne 0) {
    throw "Forwarder closure analyze failed. Output:`n$($closureAnalyze.Output)"
}
$closurePlan = Get-Content -LiteralPath $closureAnalyzeJson -Raw -Encoding UTF8 |
    ConvertFrom-Json
if ($closurePlan.imports.required -ne 1 -or
    $closurePlan.closureExportCount -ne 2 -or
    $closurePlan.closureAddedExports -ne 1 -or
    $closurePlan.unverifiedForwarderCount -ne 1) {
    throw "Unexpected forwarder closure plan: $($closurePlan | ConvertTo-Json -Depth 6)"
}

$closureGenerate = Invoke-Captured $phantomCtx @(
    '-m', 'proxy', '-s', 'generate', '-p', $closureTargetExe,
    '-d', 'gate_closure_original.dll', '--original-dll', $closureOriginalDll,
    '--out-dir', $closureProxyDir
)
if ($closureGenerate.ExitCode -ne 0) {
    throw "Forwarder closure generation failed. Output:`n$($closureGenerate.Output)"
}
$closureManifest = Get-Content -LiteralPath $closureManifestPath -Raw -Encoding UTF8 |
    ConvertFrom-Json
if ($closureManifest.forwardingMode -ne 'closure' -or
    $closureManifest.closureExportCount -ne 2 -or
    $closureManifest.fullExportCount -ne 3 -or
    $closureManifest.closureAddedExports -ne 1 -or
    $closureManifest.unverifiedForwarderCount -ne 1 -or
    $closureManifest.unverifiedForwarderTargets.Count -ne 1) {
    throw "Unexpected forwarder closure manifest: $($closureManifest | ConvertTo-Json -Depth 6)"
}
$closureOriginalModule = [string]$closureManifest.original.moduleBase
$closureStagedOriginal = [string]$closureManifest.artifacts.stagedOriginal
if ($closureOriginalModule -notmatch '^gate_closure_original_[a-z0-9]{8}$') {
    throw "Closure proxy original module was not randomized: $closureOriginalModule"
}
$closureDefText = Get-Content -LiteralPath $closureDefPath -Raw -Encoding UTF8
Assert-Contains $closureDefText "GateClosureSeed=$closureOriginalModule.GateClosureSeed" 'Closure proxy definition'
Assert-Contains $closureDefText "GateClosureLeaf=$closureOriginalModule.GateClosureLeaf" 'Closure proxy definition'

$closureProxyDll = Join-Path $closureProxyDir 'gate_closure_original.dll'
$closureVerify = Invoke-Captured $phantomCtx @(
    '-m', 'proxy', '-s', 'verify', '-p', $closureTargetExe,
    '-d', 'gate_closure_original.dll', '--original-dll', $closureStagedOriginal,
    '--dll-path', $closureProxyDll
)
if ($closureVerify.ExitCode -ne 0) {
    throw "Forwarder closure verify failed. Output:`n$($closureVerify.Output)"
}
Assert-Contains $closureVerify.Output 'verified 2 forwarding exports' 'Forwarder closure verify output'
Assert-Contains $closureVerify.Output "to $closureOriginalModule" 'Forwarder closure verify output'
Set-TestAssertion 'forwarderClosureExpanded' $true
Write-Host "[PASS] Forwarder closure expanded one level and recorded the deep target as unverified"

Write-Host "[INFO] Checking gate refusal for a bare payload"
$directGate = Invoke-Captured $phantomCtx @(
    '-m', 'gate', '-p', $targetExe, '-d', 'gate_fixture.dll',
    '--dll-path', $payloadDll
)
if ($directGate.ExitCode -eq 0) {
    throw "Gate incorrectly accepted a payload without required forwarded exports."
}
Assert-Contains $directGate.Output 'missing 2 required export' 'Bare payload gate output'
Set-TestAssertion 'barePayloadRefused' $true
Write-Host "[PASS] Bare payload refused"

Write-Host "[INFO] Checking gate acceptance for the generated proxy"
$proxyGate = Invoke-Captured $phantomCtx @(
    '-m', 'gate', '-p', $targetExe, '-d', 'gate_fixture.dll',
    '--dll-path', $proxyDll
)
if ($proxyGate.ExitCode -ne 0) {
    throw "Gate rejected the generated forwarding proxy. Output:`n$($proxyGate.Output)"
}
Assert-Contains $proxyGate.Output 'forwarding proxy covers all declared IAT/delay imports' 'Proxy gate output'
Set-TestAssertion 'generatedProxyAccepted' $true
Write-Host "[PASS] Generated proxy accepted"

$notepad = Join-Path $env:WINDIR 'System32\notepad.exe'
if (Test-Path -LiteralPath $notepad -PathType Leaf) {
    Write-Host "[INFO] Analyzing notepad.exe!user32.dll with the native proxy planner"
    $notepadAnalyzeJson = Join-Path $artifactRoot 'notepad-user32-analyze.json'
    $notepadAnalyze = Invoke-Captured $phantomCtx @(
        '-m', 'proxy', '-s', 'analyze', '-p', $notepad,
        '-d', 'user32.dll', '--original-dll', 'user32.dll',
        '--json', $notepadAnalyzeJson
    )
    if ($notepadAnalyze.ExitCode -ne 0) {
        throw "Native notepad user32 analysis failed. Output:`n$($notepadAnalyze.Output)"
    }
    Assert-Contains $notepadAnalyze.Output 'Required exports: 87' 'Notepad user32 analysis'
    Set-TestAssertion 'notepadAnalysisGenerated' $true

    $notepadGate = Invoke-Captured $phantomCtx @(
        '-m', 'gate', '-p', $notepad, '-d', 'user32.dll',
        '--dll-path', $payloadDll
    )
    if ($notepadGate.ExitCode -eq 0) {
        throw "Gate incorrectly accepted a non-proxy payload for notepad.exe!user32.dll."
    }
    Assert-Contains $notepadGate.Output 'REFUSED' 'Notepad user32 gate output'
    Write-Host "[PASS] Real target analysis completed and bare payload rejected"
}

Write-Host "[INFO] Spawning target through Activation Context redirection"
$synthetic = Invoke-SpawnLoadTest -Payload $payloadDll -Label 'synthetic' `
    -Proxy $proxyDll -TargetExe $targetExe -PhantomCtx $phantomCtx `
    -MarkerDirectory $markerDir -StartTimeoutSeconds 15

try {
    $syntheticResultText = Wait-ForText -Path $synthetic.ResultMarker -Expected '42' -TimeoutSeconds 15
    $syntheticPayloadText = Wait-ForText -Path $synthetic.PayloadMarker -Expected 'payload-start=42' -TimeoutSeconds 15
    $syntheticProxyText = Wait-ForText -Path $synthetic.ProxyMarker -Expected 'payload-start-returned' -TimeoutSeconds 15
}
catch {
    Stop-TestProcess $synthetic.ProcessId
    throw
}

Assert-Contains $syntheticProxyText 'proxy-loaded' 'Proxy execution marker'
Assert-Contains $syntheticProxyText 'payload-loaded' 'Proxy execution marker'
Assert-Contains $syntheticProxyText 'payload-start-called' 'Proxy execution marker'
Assert-Contains $syntheticPayloadText 'payload-start=42' 'Synthetic payload marker'
Assert-Contains $syntheticResultText '42' 'Forwarded target result'
Set-TestAssertion 'syntheticProxyLoad' $true
Write-Host "[PASS] Proxy loaded, forwarded both IAT calls, and started the payload"

if ($PayloadPath) {
    $resolvedPayload = Resolve-Path -LiteralPath $PayloadPath -ErrorAction Stop
    $externalPayload = [IO.Path]::GetFullPath($resolvedPayload.Path)
    if (!(Test-Path -LiteralPath $externalPayload -PathType Leaf)) {
        throw "External payload does not exist: $externalPayload"
    }

    $hash = (Get-FileHash -LiteralPath $externalPayload -Algorithm SHA256).Hash
    $script:testEvidence.payloadSha256 = $hash
    Write-Host "[INFO] External payload SHA256: $hash"
    $externalProxyDir = Join-Path $artifactRoot 'external-payload-proxy'
    $externalGenerate = Invoke-Captured $phantomCtx @(
        '-m', 'proxy', '-s', 'generate', '-p', $targetExe,
        '-d', 'gate_fixture.dll', '--original-dll', $originalDll,
        '--payload', $externalPayload, '--entry', 'StartW',
        '--out-dir', $externalProxyDir
    )
    if ($externalGenerate.ExitCode -ne 0) {
        throw "External payload proxy generation failed. Output:`n$($externalGenerate.Output)"
    }
    $externalProxyDll = Join-Path $externalProxyDir 'gate_fixture.dll'
    $external = Invoke-SpawnLoadTest -Payload $externalPayload -Label 'external' `
        -Proxy $externalProxyDll -TargetExe $targetExe -PhantomCtx $phantomCtx `
        -MarkerDirectory $markerDir -StartTimeoutSeconds $ExternalPayloadTimeoutSeconds

    try {
        $externalProxyText = Wait-ForText -Path $external.ProxyMarker `
            -Expected 'payload-start-called' -TimeoutSeconds 5
        Assert-Contains $externalProxyText 'proxy-loaded' 'External payload proxy marker'
        Assert-Contains $externalProxyText 'payload-loaded' 'External payload proxy marker'

        Set-TestAssertion 'externalPayloadStartW' $true
        $returned = $false
        $processExitedBeforeReturn = $false
        $returnDeadline = [DateTime]::UtcNow.AddSeconds($ExternalPayloadTimeoutSeconds)
        do {
            $externalProxyText = Get-Content -LiteralPath $external.ProxyMarker -Raw -Encoding UTF8
            if ($externalProxyText.IndexOf(
                    'payload-start-returned', [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                $returned = $true
                break
            }
            if ($external.ProcessId -gt 0 -and
                !(Get-Process -Id $external.ProcessId -ErrorAction SilentlyContinue)) {
                $processExitedBeforeReturn = $true
                break
            }
            Start-Sleep -Milliseconds 100
        } while ([DateTime]::UtcNow -lt $returnDeadline)

        Write-Host "[PASS] External payload loaded and StartW was entered"
        Write-Host "[INFO] StartW returned within ${ExternalPayloadTimeoutSeconds}s: $returned"
        Write-Host "[INFO] Target exited before StartW returned: $processExitedBeforeReturn"
        $exitCode = $null
        if ($external.Process) {
            try {
                if ($external.Process.HasExited) {
                    $exitCode = $external.Process.ExitCode
                }
            }
            catch {
            }
        }
        $script:testEvidence.externalPayload = [ordered]@{
            path = $externalPayload
            sha256 = $hash
            startWEntered = $true
            startWReturned = $returned
            exitedBeforeReturn = $processExitedBeforeReturn
            exitCode = $exitCode
            proxy = $externalProxyDll
        }
        if (Test-Path -LiteralPath $external.ResultMarker) {
            $externalResult = Get-Content -LiteralPath $external.ResultMarker -Raw -Encoding UTF8
            if ($externalResult -and $externalResult.Contains('42')) {
                Write-Host "[PASS] Forwarded target calls also completed with the external payload"
            }
        }
    }
    finally {
        Stop-TestProcess $external.ProcessId
    }
}

$script:testEvidence.status = 'passed'
Add-TestArtifact 'phantomCtx' $phantomCtx
Add-TestArtifact 'syntheticProxy' $proxyDll
Add-TestArtifact 'syntheticPayload' $payloadDll
Add-TestArtifact 'notepadUser32Analyze' (Join-Path $artifactRoot 'notepad-user32-analyze.json')
Write-TestEvidence

Write-Host "[PASS] WP1-B proxy integration tests completed"
Write-Host "[INFO] Artifacts: $artifactRoot"
