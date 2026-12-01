[CmdletBinding()]
param(
    [string]$PayloadPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
$artifactRoot = [IO.Path]::GetFullPath((Join-Path $root 'x64\wp2-a2-advapi32'))
$deliveryRoot = [IO.Path]::GetFullPath((Join-Path $root 'dist\mpnotify-advapi32'))
$evidencePath = [IO.Path]::GetFullPath((Join-Path $root 'tests\results\wp2-a2-mpnotify-advapi32.json'))
$targetPath = Join-Path $env:WINDIR 'System32\mpnotify.exe'
$originalDll = Join-Path $env:WINDIR 'System32\advapi32.dll'
$rootPrefix = $root.TrimEnd('\') + '\'

if (!$artifactRoot.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) {
    throw "Refusing to clean an artifact path outside the repository: $artifactRoot"
}
if (!$deliveryRoot.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) {
    throw "Refusing to clean a delivery path outside the repository: $deliveryRoot"
}

$evidence = [ordered]@{
    schemaVersion = 1
    test = 'wp2-a2-mpnotify-advapi32-business-payload-three-file-package'
    startedUtc = [DateTime]::UtcNow.ToString('o')
    completedUtc = $null
    status = 'running'
    target = [ordered]@{ path = $targetPath; sha256 = $null }
    original = [ordered]@{ path = $originalDll; sha256 = $null }
    payload = [ordered]@{
        kind = $null
        external = $false
        sourcePath = $null
        packagedAsResource = $false
        entry = 'StartW'
    }
    hostSignature = [ordered]@{
        path = $targetPath
        status = $null
        valid = $false
        statusMessage = $null
        signerSubject = $null
        signerThumbprint = $null
        certificateNotBefore = $null
        certificateNotAfter = $null
        timestampSubject = $null
    }
    artifacts = [ordered]@{}
    allExports = $false
    delivery = [ordered]@{
        path = $deliveryRoot
        onlyThreeFiles = $false
        files = @()
    }
    generate = [ordered]@{
        exitCode = $null
        forwardingMode = $null
        closureExportCount = $null
        fullExportCount = $null
        originalModule = $null
        payloadResourceId = $null
        output = $null
    }
    verify = [ordered]@{
        exitCode = $null
        closureExportCount = $null
        forwardingExports = $null
        output = $null
        allExportsExitCode = $null
        allExportsOutput = $null
        manifestLookupExitCode = $null
        manifestLookupOutput = $null
    }
    spawn = [ordered]@{ exitCode = $null; output = $null; targetPid = $null; activationContextAddress = $null }
    observations = [ordered]@{
        proxyModulePath = $null
        originalModulePath = $null
        proxyLoadedFromArtifact = $false
        embeddedPayloadLoaded = $false
        forwardedExports = [ordered]@{}
        startWCallCount = $null
        proxyStartCalledCount = $null
        dllMainAttachCount = $null
        tlsAttachCount = $null
        doubleExecution = $null
        activationContextProtection = $null
        activationContextProtectionName = $null
        targetNormalExit = $false
        targetExitCode = $null
        targetExitPath = $null
        forcedCleanExit = $false
        payloadRequestedCleanExit = $false
        targetStoppedByTest = $false
        businessRegistryValue = $null
        businessHeartbeatCount = 0
        businessSteadyStateAlive = $false
        businessStopRequested = $false
        businessCleanupCompleted = $false
        targetDidNotCrash = $false
        proxyLoadedBySignedHost = $false
    }
    assertions = [ordered]@{
        hostAuthenticodeValid = $false
        proxyLoadedBySignedHost = $false
        forwardingExportsResolved = $false
        payloadLoadedFromResource = $false
        payloadExecutedExactlyOnce = $false
        businessRegistryReadPassed = $false
        businessHeartbeatObserved = $false
        businessSteadyStateAlive = $false
        businessShutdownCompleted = $false
        payloadRequestedCleanExit = $false
        targetDidNotCrash = $false
        deliveryExactlyThreeFiles = $false
        randomizedOrigName = $false
        randomizedPayloadResourceId = $false
        noFixedOriginalModuleStrings = $false
        noFixedResourceIdStrings = $false
        deliveryProxyNoFixedStaticStrings = $false
        resourceIdMatchesManifest = $false
    }
    markers = [ordered]@{ proxy = $null; payload = $null; businessStop = $null }
    error = $null
}

function Write-Evidence {
    $directory = Split-Path -Parent $evidencePath
    if (!(Test-Path -LiteralPath $directory)) {
        New-Item -ItemType Directory -Path $directory -Force | Out-Null
    }
    $evidence.completedUtc = [DateTime]::UtcNow.ToString('o')
    $json = $evidence | ConvertTo-Json -Depth 10
    [IO.File]::WriteAllText($evidencePath, $json + [Environment]::NewLine,
                             [Text.UTF8Encoding]::new($false))
}

function Add-Artifact {
    param([string]$Name, [string]$Path)
    if (!(Test-Path -LiteralPath $Path -PathType Leaf)) {
        $evidence.artifacts[$Name] = [ordered]@{ path = $Path; exists = $false }
        return
    }
    $item = Get-Item -LiteralPath $Path
    $evidence.artifacts[$Name] = [ordered]@{
        path = $item.FullName
        bytes = $item.Length
        sha256 = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash
    }
}

function Invoke-Captured {
    param([string]$FilePath, [string[]]$Arguments)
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

function Wait-ForMarker {
    param([string]$Path, [string]$Expected, [int]$TimeoutSeconds)
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    do {
        if (Test-Path -LiteralPath $Path -PathType Leaf) {
            $text = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
            if ($text.IndexOf($Expected, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                return $text
            }
        }
        Start-Sleep -Milliseconds 100
    } while ([DateTime]::UtcNow -lt $deadline)
    throw "Timed out waiting for '$Expected' in $Path"
}

function Test-ByteSequence {
    param([byte[]]$Haystack, [byte[]]$Needle)
    if (!$Needle -or $Needle.Length -eq 0 -or $Needle.Length -gt $Haystack.Length) {
        return $false
    }
    $last = $Haystack.Length - $Needle.Length
    for ($i = 0; $i -le $last; $i++) {
        $matched = $true
        for ($j = 0; $j -lt $Needle.Length; $j++) {
            if ($Haystack[$i + $j] -ne $Needle[$j]) {
                $matched = $false
                break
            }
        }
        if ($matched) { return $true }
    }
    return $false
}

function Test-BinaryText {
    param([string]$Path, [string]$Text)
    $bytes = [IO.File]::ReadAllBytes($Path)
    return (Test-ByteSequence $bytes ([Text.Encoding]::ASCII.GetBytes($Text))) -or
           (Test-ByteSequence $bytes ([Text.Encoding]::Unicode.GetBytes($Text)))
}

function Assert-BinaryExcludesText {
    param([string]$Path, [string]$Text)
    if (Test-BinaryText -Path $Path -Text $Text) {
        throw "Binary '$Path' contains forbidden literal '$Text'."
    }
}

if (-not ('PeResourceProbe' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;

public static class PeResourceProbe
{
    private delegate bool EnumResNameProc(
        IntPtr module, IntPtr type, IntPtr name, IntPtr parameter);

    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr LoadLibraryExW(
        string fileName, IntPtr file, uint flags);

    [DllImport("kernel32", SetLastError = true)]
    private static extern bool FreeLibrary(IntPtr module);

    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool EnumResourceNamesW(
        IntPtr module, IntPtr type, EnumResNameProc callback, IntPtr parameter);

    public static int[] GetRcdataIds(string path)
    {
        const uint LoadLibraryAsDataFile = 0x00000002u;
        const int Rcdata = 10;
        IntPtr module = LoadLibraryExW(path, IntPtr.Zero, LoadLibraryAsDataFile);
        if (module == IntPtr.Zero)
            throw new Win32Exception(Marshal.GetLastWin32Error());

        List<int> ids = new List<int>();
        try
        {
            EnumResNameProc callback = delegate(IntPtr handle, IntPtr type,
                                                IntPtr name, IntPtr parameter)
            {
                long id = name.ToInt64();
                if (id > 0 && id <= 0xffff) ids.Add((int)id);
                return true;
            };
            if (!EnumResourceNamesW(module, new IntPtr(Rcdata), callback, IntPtr.Zero))
                throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        finally
        {
            FreeLibrary(module);
        }
        return ids.ToArray();
    }
}
'@
}

$targetProcess = $null
$exitCode = $null
$payloadDll = $null
$originalModuleBase = $null
$payloadResourceId = $null
$stagedOriginalBuild = $null
$stagedOriginal = $null
$spawnWorkingDirectoryPushed = $false

try {
    if ([IntPtr]::Size -ne 8) {
        throw 'WP2-A2 acceptance requires a native x64 PowerShell process.'
    }

    $signature = Get-AuthenticodeSignature -LiteralPath $targetPath
    $signerCertificate = $signature.SignerCertificate
    if (!$signerCertificate) {
        throw "Signed host has no signer certificate: $targetPath"
    }
    $evidence.hostSignature.status = [string]$signature.Status
    $evidence.hostSignature.valid = ($signature.Status -eq 'Valid')
    $evidence.hostSignature.statusMessage = [string]$signature.StatusMessage
    $evidence.hostSignature.signerSubject = $signerCertificate.Subject
    $evidence.hostSignature.signerThumbprint = $signerCertificate.Thumbprint
    $evidence.hostSignature.certificateNotBefore = $signerCertificate.NotBefore.ToString('o')
    $evidence.hostSignature.certificateNotAfter = $signerCertificate.NotAfter.ToString('o')
    if ($signature.TimeStamperCertificate) {
        $evidence.hostSignature.timestampSubject = $signature.TimeStamperCertificate.Subject
    }
    $evidence.assertions.hostAuthenticodeValid = $evidence.hostSignature.valid
    if (!$evidence.hostSignature.valid) {
        throw "Target host Authenticode validation failed: $($signature.Status)"
    }

    $cl = (Get-Command cl.exe -ErrorAction Stop).Source
    $phantomCtxSource = Join-Path $root 'x64\PhantomCtx.exe'
    if (!(Test-Path -LiteralPath $phantomCtxSource -PathType Leaf)) {
        throw "PhantomCtx.exe was not built: $phantomCtxSource"
    }

    if (Test-Path -LiteralPath $artifactRoot) {
        $resolvedArtifactRoot = [IO.Path]::GetFullPath($artifactRoot)
        if (!$resolvedArtifactRoot.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) {
            throw "Refusing to remove artifact directory outside repository: $resolvedArtifactRoot"
        }
        Remove-Item -LiteralPath $resolvedArtifactRoot -Recurse -Force
    }
    if (Test-Path -LiteralPath $deliveryRoot) {
        $resolvedDeliveryRoot = [IO.Path]::GetFullPath($deliveryRoot)
        if (!$resolvedDeliveryRoot.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) {
            throw "Refusing to remove delivery directory outside repository: $resolvedDeliveryRoot"
        }
        Remove-Item -LiteralPath $resolvedDeliveryRoot -Recurse -Force
    }
    New-Item -ItemType Directory -Path $artifactRoot -Force | Out-Null

    $phantomCtxBuild = Join-Path $artifactRoot 'PhantomCtx.exe'
    Copy-Item -LiteralPath $phantomCtxSource -Destination $phantomCtxBuild -Force

    if ($PayloadPath) {
        $payloadDll = [IO.Path]::GetFullPath($PayloadPath)
        if (!(Test-Path -LiteralPath $payloadDll -PathType Leaf)) {
            throw "External payload DLL was not found: $payloadDll"
        }
        $evidence.payload.kind = 'external-business-payload'
        $evidence.payload.external = $true
    }
    else {
        $payloadSource = Join-Path $PSScriptRoot 'mpnotify_advapi32_business_payload.c'
        $payloadDll = Join-Path $artifactRoot 'mpnotify_advapi32_business_payload.dll'
        $payloadObj = Join-Path $artifactRoot 'mpnotify_advapi32_business_payload.obj'
        & $cl /nologo /W4 /WX /O2 /LD $payloadSource "/Fe:$payloadDll" "/Fo:$payloadObj"
        if ($LASTEXITCODE -ne 0) {
            throw "Business payload compilation failed with exit code $LASTEXITCODE"
        }
        Remove-Item -LiteralPath $payloadObj -Force -ErrorAction SilentlyContinue
        $evidence.payload.kind = 'compiled-business-fixture'
    }
    $evidence.payload.sourcePath = $payloadDll

    $proxyDllBuild = Join-Path $artifactRoot 'advapi32.dll'
    $generateJson = Join-Path $artifactRoot 'wp2-a2-generate.json'
    $generateArgs = @(
        '-m', 'proxy', '-s', 'generate',
        '-p', $targetPath,
        '-d', 'advapi32.dll',
        '--original-dll', $originalDll,
        '--payload', $payloadDll,
        '--entry', 'StartW',
        '--out-dir', $artifactRoot,
        '--json', $generateJson
    )
    $generate = Invoke-Captured $phantomCtxBuild $generateArgs
    $evidence.generate.exitCode = $generate.ExitCode
    $evidence.generate.output = $generate.Output
    if ($generate.ExitCode -ne 0) {
        throw "Proxy generation failed:`n$($generate.Output)"
    }
    if ($generate.Output -notmatch 'Forwarding mode: target import closure') {
        throw "Proxy generation did not report closure mode:`n$($generate.Output)"
    }
    $proxyManifestPath = Join-Path $artifactRoot 'proxy-manifest.json'
    $proxyManifest = Get-Content -LiteralPath $proxyManifestPath -Raw -Encoding UTF8 |
        ConvertFrom-Json
    $evidence.generate.forwardingMode = $proxyManifest.forwardingMode
    $evidence.generate.closureExportCount = [int]$proxyManifest.closureExportCount
    $evidence.generate.fullExportCount = [int]$proxyManifest.fullExportCount
    $evidence.generate.originalModule = [string]$proxyManifest.original.moduleBase
    $evidence.generate.payloadResourceId = [int]$proxyManifest.payload.resourceId
    if ($evidence.generate.forwardingMode -ne 'closure' -or
        $evidence.generate.closureExportCount -ne 6 -or
        $evidence.generate.fullExportCount -ne 852 -or
        $evidence.generate.closureExportCount -ge $evidence.generate.fullExportCount) {
        throw "Unexpected generated proxy manifest: $($proxyManifest | ConvertTo-Json -Depth 6)"
    }
    $originalModuleBase = [string]$proxyManifest.original.moduleBase
    $payloadResourceId = [int]$proxyManifest.payload.resourceId
    $stagedOriginalBuild = [string]$proxyManifest.artifacts.stagedOriginal
    if ($originalModuleBase -notmatch '^advapi32_[a-z0-9]{8}$') {
        throw "Original module name was not randomized: $originalModuleBase"
    }
    if ($stagedOriginalBuild -notmatch "[\\/]$([regex]::Escape($originalModuleBase))\.dll$") {
        throw "Staged original path does not match the randomized module: $stagedOriginalBuild"
    }
    if ($payloadResourceId -lt 1000 -or $payloadResourceId -gt 65535 -or
        $payloadResourceId -eq 101) {
        throw "Payload resource ID is outside the randomized range: $payloadResourceId"
    }
    $bootstrapText = Get-Content -LiteralPath $proxyManifest.artifacts.source -Raw -Encoding UTF8
    $resourceText = Get-Content -LiteralPath $proxyManifest.artifacts.payloadResource -Raw -Encoding UTF8
    Assert-BinaryExcludesText -Path $proxyDllBuild -Text 'advapi32_orig'
    Assert-BinaryExcludesText -Path $proxyDllBuild -Text 'PC_PAYLOAD_RESOURCE_ID 101u'
    Assert-BinaryExcludesText -Path $proxyDllBuild -Text '101 RCDATA'
    if ($bootstrapText.IndexOf("#define PC_PAYLOAD_RESOURCE_ID ${payloadResourceId}u", [StringComparison]::Ordinal) -lt 0) {
        throw "Bootstrap source does not contain the manifest payload resource ID."
    }
    if ($resourceText.IndexOf("$payloadResourceId RCDATA", [StringComparison]::Ordinal) -lt 0) {
        throw "Payload resource source does not contain the manifest resource ID."
    }
    $rcdataIds = @([PeResourceProbe]::GetRcdataIds($proxyDllBuild))
    if ($rcdataIds -notcontains $payloadResourceId -or $rcdataIds -contains 101) {
        throw "Proxy RCDATA resource IDs do not match the randomized manifest: $($rcdataIds -join ',')"
    }
    $evidence.assertions.randomizedOrigName = $true
    $evidence.assertions.randomizedPayloadResourceId = $true
    $evidence.assertions.noFixedOriginalModuleStrings = $true
    $evidence.assertions.noFixedResourceIdStrings = $true
    $evidence.assertions.resourceIdMatchesManifest = $true
    $evidence.payload.packagedAsResource = (
        $generate.Output -match 'embedded RCDATA resource')
    if (!$evidence.payload.packagedAsResource) {
        throw 'Generated proxy did not report an embedded RCDATA payload.'
    }

    $manifestVerify = Invoke-Captured $phantomCtxBuild @(
        '-m', 'proxy', '-s', 'verify',
        '-p', $targetPath,
        '-d', 'advapi32.dll',
        '--original-dll', $originalDll,
        '--dll-path', $proxyDllBuild
    )
    $evidence.verify.manifestLookupExitCode = $manifestVerify.ExitCode
    $evidence.verify.manifestLookupOutput = $manifestVerify.Output
    if ($manifestVerify.ExitCode -ne 0) {
        throw "Manifest-based proxy verification failed:`n$($manifestVerify.Output)"
    }
    if ($manifestVerify.Output.IndexOf(
            "to $originalModuleBase", [StringComparison]::OrdinalIgnoreCase) -lt 0) {
        throw "Manifest-based verification did not use the randomized module name:`n$($manifestVerify.Output)"
    }

    New-Item -ItemType Directory -Path $deliveryRoot -Force | Out-Null
    $phantomCtx = Join-Path $deliveryRoot 'PhantomCtx.exe'
    $proxyDll = Join-Path $deliveryRoot 'advapi32.dll'
    $stagedOriginal = Join-Path $deliveryRoot "$originalModuleBase.dll"
    Copy-Item -LiteralPath $phantomCtxSource -Destination $phantomCtx -Force
    Copy-Item -LiteralPath $proxyDllBuild -Destination $proxyDll -Force
    Copy-Item -LiteralPath $stagedOriginalBuild -Destination $stagedOriginal -Force

    $deliveryFiles = @(Get-ChildItem -LiteralPath $deliveryRoot -File |
        Sort-Object Name | Select-Object -ExpandProperty Name)
    $expectedFiles = @('advapi32.dll', "$originalModuleBase.dll", 'PhantomCtx.exe')
    $actualSet = ($deliveryFiles -join '|')
    $expectedSet = ($expectedFiles -join '|')
    if ($deliveryFiles.Count -ne 3 -or
        $actualSet -ne $expectedSet) {
        throw "Delivery directory is not the required three-file package: $actualSet"
    }
    Assert-BinaryExcludesText -Path $proxyDll -Text 'advapi32_orig'
    Assert-BinaryExcludesText -Path $proxyDll -Text 'PC_PAYLOAD_RESOURCE_ID 101u'
    Assert-BinaryExcludesText -Path $proxyDll -Text '101 RCDATA'
    $evidence.assertions.deliveryProxyNoFixedStaticStrings = $true
    $evidence.delivery.onlyThreeFiles = $true
    $evidence.delivery.files = $deliveryFiles
    $evidence.assertions.deliveryExactlyThreeFiles = $true

    $verifyArgs = @(
        '-m', 'proxy', '-s', 'verify',
        '-p', $targetPath,
        '-d', 'advapi32.dll',
        '--original-dll', $originalDll,
        '--orig-name', $originalModuleBase,
        '--dll-path', $proxyDll
    )
    $verify = Invoke-Captured $phantomCtx $verifyArgs
    $evidence.verify.exitCode = $verify.ExitCode
    $evidence.verify.output = $verify.Output
    if ($verify.ExitCode -ne 0) {
        throw "Proxy verification failed:`n$($verify.Output)"
    }
    $verifyMatch = [regex]::Match(
        $verify.Output,
        "verified\s+(\d+)\s+forwarding exports to $([regex]::Escape($originalModuleBase))",
        [Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if (!$verifyMatch.Success) {
        throw "Proxy verification did not report the forwarding count:`n$($verify.Output)"
    }
    $evidence.verify.closureExportCount = [int]$verifyMatch.Groups[1].Value
    if ($evidence.verify.closureExportCount -ne $evidence.generate.closureExportCount) {
        throw "Default verification count does not match the closure manifest: verify=$($evidence.verify.closureExportCount) manifest=$($evidence.generate.closureExportCount)"
    }

    $fullProxyDir = Join-Path $artifactRoot 'full-surface'
    $fullGenerate = Invoke-Captured $phantomCtx @(
        '-m', 'proxy', '-s', 'generate',
        '-p', $targetPath,
        '-d', 'advapi32.dll',
        '--original-dll', $originalDll,
        '--out-dir', $fullProxyDir,
        '--all-exports', 'yes'
    )
    if ($fullGenerate.ExitCode -ne 0) {
        throw "Full-surface proxy generation failed:`n$($fullGenerate.Output)"
    }
    $fullManifest = Get-Content -LiteralPath (Join-Path $fullProxyDir 'proxy-manifest.json') `
        -Raw -Encoding UTF8 | ConvertFrom-Json
    $fullOriginalModule = [string]$fullManifest.original.moduleBase
    if ($fullOriginalModule -notmatch '^advapi32_[a-z0-9]{8}$') {
        throw "Full-surface original module was not randomized: $fullOriginalModule"
    }
    $fullProxyDll = Join-Path $fullProxyDir 'advapi32.dll'
    $fullVerify = Invoke-Captured $phantomCtx @(
        '-m', 'proxy', '-s', 'verify',
        '-p', $targetPath,
        '-d', 'advapi32.dll',
        '--original-dll', $originalDll,
        '--dll-path', $fullProxyDll,
        '--all-exports', 'yes'
    )
    $evidence.verify.allExportsExitCode = $fullVerify.ExitCode
    $evidence.verify.allExportsOutput = $fullVerify.Output
    if ($fullVerify.ExitCode -ne 0) {
        throw "Full-surface proxy verification failed:`n$($fullVerify.Output)"
    }
    $fullVerifyMatch = [regex]::Match(
        $fullVerify.Output,
        "verified\s+(\d+)\s+forwarding exports to $([regex]::Escape($fullOriginalModule))",
        [Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if (!$fullVerifyMatch.Success) {
        throw "Full-surface verification did not report the forwarding count:`n$($fullVerify.Output)"
    }
    $evidence.verify.forwardingExports = [int]$fullVerifyMatch.Groups[1].Value
    if ($evidence.verify.forwardingExports -ne $evidence.generate.fullExportCount -or
        $evidence.verify.closureExportCount -ge $evidence.verify.forwardingExports) {
        throw "Unexpected closure/full export counts: closure=$($evidence.verify.closureExportCount) full=$($evidence.verify.forwardingExports)"
    }

    $proxyMarker = Join-Path $artifactRoot 'proxy-execution.txt'
    $payloadMarker = Join-Path $artifactRoot 'business-payload.txt'
    $businessStopMarker = Join-Path $artifactRoot 'business-stop.signal'
    $evidence.markers.proxy = $proxyMarker
    $evidence.markers.payload = $payloadMarker
    $evidence.markers.businessStop = $businessStopMarker
    Remove-Item -LiteralPath $proxyMarker, $payloadMarker, $businessStopMarker `
        -Force -ErrorAction SilentlyContinue
    $env:PHANTOMCTX_PROXY_MARKER = $proxyMarker
    $env:PHANTOMCTX_BUSINESS_MARKER = $payloadMarker
    $env:PHANTOMCTX_BUSINESS_STOP = $businessStopMarker
    $env:PHANTOMCTX_ORIGINAL_MODULE = "$originalModuleBase.dll"

    Push-Location $deliveryRoot
    $spawnWorkingDirectoryPushed = $true
    $spawnArgs = @(
        '-m', 'spawn', '-s', 'steal-context',
        '-p', $targetPath,
        '--steal-from', 'explorer.exe',
        '-d', 'advapi32.dll',
        '--dll-path', $proxyDll
    )
    $spawn = Invoke-Captured $phantomCtx $spawnArgs
    $evidence.spawn.exitCode = $spawn.ExitCode
    $evidence.spawn.output = $spawn.Output
    if ($spawn.ExitCode -ne 0) {
        throw "steal-context spawn failed:`n$($spawn.Output)"
    }

    $pidMatch = [regex]::Match($spawn.Output, 'Target PID\s+(\d+)\s+resumed')
    if (!$pidMatch.Success) {
        throw "Spawn output did not contain the resumed target PID:`n$($spawn.Output)"
    }
    $targetPid = [int]$pidMatch.Groups[1].Value
    $evidence.spawn.targetPid = $targetPid

    $acMatch = [regex]::Match(
        $spawn.Output, 'Original PEB\.ActivationContextData\s*=\s*([0-9A-Fa-f]+)')
    if ($acMatch.Success) {
        $evidence.spawn.activationContextAddress = '0x' + $acMatch.Groups[1].Value
    }

    try {
        $targetProcess = [Diagnostics.Process]::GetProcessById($targetPid)
        $targetProcess.EnableRaisingEvents = $true
    }
    catch {
        throw "Target PID $targetPid exited before its result could be observed: $($_.Exception.Message)"
    }

    $payloadText = Wait-ForMarker $payloadMarker 'business-ready=1' 30
    $heartbeatDeadline = [DateTime]::UtcNow.AddSeconds(15)
    $heartbeatCount = 0
    do {
        $targetProcess.Refresh()
        if ($targetProcess.HasExited) {
            throw "Target PID $targetPid exited before business steady state"
        }
        $payloadText = Get-Content -LiteralPath $payloadMarker -Raw -Encoding UTF8
        $heartbeatCount = [regex]::Matches(
            $payloadText, '(?m)^business-heartbeat=\d+$').Count
        if ($heartbeatCount -ge 3) { break }
        Start-Sleep -Milliseconds 200
    } while ([DateTime]::UtcNow -lt $heartbeatDeadline)

    $targetProcess.Refresh()
    $evidence.observations.businessHeartbeatCount = $heartbeatCount
    $evidence.observations.businessSteadyStateAlive = !$targetProcess.HasExited
    $evidence.assertions.businessSteadyStateAlive =
        $evidence.observations.businessSteadyStateAlive
    $evidence.assertions.businessHeartbeatObserved = ($heartbeatCount -ge 3)
    if (!$evidence.observations.businessSteadyStateAlive -or $heartbeatCount -lt 3) {
        throw "Business payload did not reach a live steady state: heartbeats=$heartbeatCount"
    }

    $registryValueMatch = [regex]::Match(
        $payloadText, '(?m)^business-registry-value=(.+)$')
    if ($registryValueMatch.Success) {
        $evidence.observations.businessRegistryValue =
            $registryValueMatch.Groups[1].Value.Trim()
    }
    $evidence.assertions.businessRegistryReadPassed = (
        $payloadText.IndexOf('business-job=registry-read-ok',
                             [StringComparison]::OrdinalIgnoreCase) -ge 0 -and
        ![string]::IsNullOrWhiteSpace($evidence.observations.businessRegistryValue))
    if (!$evidence.assertions.businessRegistryReadPassed) {
        throw 'Business payload did not complete the registry-read job.'
    }

    [IO.File]::WriteAllText(
        $businessStopMarker, 'stop' + [Environment]::NewLine,
        [Text.UTF8Encoding]::new($false))
    $payloadText = Wait-ForMarker $payloadMarker 'business-stop=requested' 10
    $payloadText = Wait-ForMarker $payloadMarker 'business-cleanup=ok' 10
    $evidence.observations.businessStopRequested = $true
    $evidence.observations.businessCleanupCompleted = $true

    if ($targetProcess.WaitForExit(20000)) {
        $exitCode = $targetProcess.ExitCode
        $evidence.observations.targetExitCode = $exitCode
        $evidence.observations.targetNormalExit = ($exitCode -eq 0)
    }
    else {
        $evidence.observations.targetStoppedByTest = $true
        Stop-Process -Id $targetPid -Force -ErrorAction SilentlyContinue
        throw "Target PID $targetPid did not exit after business shutdown"
    }

    if (!$evidence.observations.targetNormalExit) {
        throw "Target PID $targetPid exited with code $exitCode"
    }
    $evidence.observations.targetDidNotCrash = (
        $evidence.observations.targetNormalExit -and
        !$evidence.observations.targetStoppedByTest)
    $evidence.assertions.targetDidNotCrash = $evidence.observations.targetDidNotCrash

    if (!(Test-Path -LiteralPath $proxyMarker -PathType Leaf)) {
        throw "Proxy execution marker was not written: $proxyMarker"
    }
    $proxyText = Get-Content -LiteralPath $proxyMarker -Raw -Encoding UTF8
    $payloadText = Get-Content -LiteralPath $payloadMarker -Raw -Encoding UTF8
    $finalHeartbeatCount = [regex]::Matches(
        $payloadText, '(?m)^business-heartbeat=\d+$').Count
    $evidence.observations.businessHeartbeatCount = $finalHeartbeatCount
    $evidence.assertions.businessHeartbeatObserved = ($finalHeartbeatCount -ge 3)
    $evidence.observations.payloadRequestedCleanExit = (
        $payloadText.IndexOf('business-exit=0',
                             [StringComparison]::OrdinalIgnoreCase) -ge 0)
    $evidence.assertions.payloadRequestedCleanExit =
        $evidence.observations.payloadRequestedCleanExit
    $evidence.observations.targetExitPath = if ($evidence.observations.payloadRequestedCleanExit) {
        'business-completion-clean-exit'
    }
    else {
        'unexpected-target-exit'
    }
    $evidence.assertions.businessShutdownCompleted = (
        $evidence.observations.businessStopRequested -and
        $evidence.observations.businessCleanupCompleted -and
        $evidence.observations.payloadRequestedCleanExit)

    $proxyModuleMatch = [regex]::Match($payloadText, '(?m)^proxy-module=(.+)$')
    if (!$proxyModuleMatch.Success) {
        throw 'Payload did not record the proxy module path.'
    }
    $evidence.observations.proxyModulePath = $proxyModuleMatch.Groups[1].Value.Trim()
    $evidence.observations.proxyLoadedFromArtifact = (
        [string]::Equals(
            [IO.Path]::GetFullPath($evidence.observations.proxyModulePath),
            [IO.Path]::GetFullPath($proxyDll),
            [StringComparison]::OrdinalIgnoreCase))

    $originalModuleMatch = [regex]::Match($payloadText, '(?m)^original-module=(.+)$')
    if ($originalModuleMatch.Success) {
        $evidence.observations.originalModulePath = $originalModuleMatch.Groups[1].Value.Trim()
    }
    if (!$PayloadPath -and
        (![string]::Equals(
            [IO.Path]::GetFullPath($evidence.observations.originalModulePath),
            [IO.Path]::GetFullPath($stagedOriginal),
            [StringComparison]::OrdinalIgnoreCase))) {
        throw "Payload observed an unexpected original module: $($evidence.observations.originalModulePath)"
    }

    $requiredForwarders = @(
        'CredIsProtectedW', 'RegOpenKeyExW', 'CheckTokenMembership',
        'CredUnprotectW', 'RegCloseKey', 'RegQueryValueExW')
    foreach ($name in $requiredForwarders) {
        $pattern = '(?m)^forward-' + [regex]::Escape($name) + '=(resolved|missing)'
        $match = [regex]::Match($payloadText, $pattern)
        $resolved = $match.Success -and $match.Groups[1].Value -eq 'resolved'
        $evidence.observations.forwardedExports[$name] = $resolved
        if (!$resolved) {
            throw "Required forwarding export did not resolve: $name"
        }
    }

    $evidence.observations.startWCallCount = (
        [regex]::Matches($payloadText, '(?m)^startw-call=\d+$')).Count
    $evidence.observations.proxyStartCalledCount = (
        [regex]::Matches($proxyText, '(?m)^payload-start-called$')).Count
    $evidence.observations.embeddedPayloadLoaded = (
        [regex]::IsMatch($proxyText, '(?m)^payload-loaded$'))
    $evidence.assertions.payloadLoadedFromResource =
        $evidence.observations.embeddedPayloadLoaded
    $evidence.observations.dllMainAttachCount = (
        [regex]::Matches($payloadText, '(?m)^dllmain-attach=1$')).Count
    $evidence.observations.tlsAttachCount = (
        [regex]::Matches($payloadText, '(?m)^tls-attach=1$')).Count
    $evidence.observations.doubleExecution = (
        $evidence.observations.startWCallCount -ne 1 -or
        $evidence.observations.proxyStartCalledCount -ne 1)
    $evidence.assertions.payloadExecutedExactlyOnce = (
        !$evidence.observations.doubleExecution)

    $protectMatch = [regex]::Match(
        $payloadText, 'actctx-protect=0x([0-9A-Fa-f]+)')
    if ($protectMatch.Success) {
        $evidence.observations.activationContextProtection =
            '0x' + $protectMatch.Groups[1].Value.ToUpperInvariant()
    }
    $protectNameMatch = [regex]::Match(
        $payloadText, 'actctx-protect-name=([A-Z_]+)')
    if ($protectNameMatch.Success) {
        $evidence.observations.activationContextProtectionName =
            $protectNameMatch.Groups[1].Value
    }

    if (!$evidence.observations.proxyLoadedFromArtifact) {
        throw "Proxy was not loaded from the artifact path: $($evidence.observations.proxyModulePath)"
    }
    $hostLoadedFromSystem32 = (
        $spawn.Output.IndexOf($targetPath, [StringComparison]::OrdinalIgnoreCase) -ge 0)
    $evidence.observations.proxyLoadedBySignedHost = (
        $evidence.hostSignature.valid -and
        $evidence.observations.proxyLoadedFromArtifact -and
        $hostLoadedFromSystem32)
    $evidence.assertions.proxyLoadedBySignedHost =
        $evidence.observations.proxyLoadedBySignedHost
    if (!$evidence.observations.proxyLoadedBySignedHost) {
        throw 'Proxy was not proven to load inside the Authenticode-signed host.'
    }
    if (!$evidence.observations.embeddedPayloadLoaded) {
        throw 'Embedded payload was not loaded from the proxy resource.'
    }
    if ($spawn.Output.IndexOf($proxyDll, [StringComparison]::OrdinalIgnoreCase) -lt 0) {
        throw "Spawn module list did not include the proxy path: $proxyDll"
    }
    if ($evidence.observations.startWCallCount -ne 1 -or
        $evidence.observations.proxyStartCalledCount -ne 1) {
        throw "StartW was not called exactly once: payload=$($evidence.observations.startWCallCount) proxy=$($evidence.observations.proxyStartCalledCount)"
    }
    if ($evidence.observations.activationContextProtectionName -ne 'PAGE_READONLY') {
        throw "Unexpected Activation Context protection: $($evidence.observations.activationContextProtectionName)"
    }

    $evidence.target.sha256 = (Get-FileHash -LiteralPath $targetPath -Algorithm SHA256).Hash
    $evidence.original.sha256 = (Get-FileHash -LiteralPath $originalDll -Algorithm SHA256).Hash
    $evidence.assertions.forwardingExportsResolved = (
        $evidence.verify.exitCode -eq 0 -and
        $evidence.verify.allExportsExitCode -eq 0 -and
        $evidence.verify.closureExportCount -eq 6 -and
        $evidence.verify.forwardingExports -eq 852 -and
        @($evidence.observations.forwardedExports.Values | Where-Object { !$_ }).Count -eq 0)
    if (!$evidence.assertions.forwardingExportsResolved) {
        throw 'Forwarding export acceptance assertion failed.'
    }
    Add-Artifact 'phantomCtx' $phantomCtx
    Add-Artifact 'proxyDll' $proxyDll
    Add-Artifact 'stagedOriginal' $stagedOriginal
    Add-Artifact 'businessPayload' $payloadDll
    Add-Artifact 'proxyDefinition' (Join-Path $artifactRoot 'advapi32.def')
    Add-Artifact 'proxyBootstrapSource' (Join-Path $artifactRoot 'advapi32_bootstrap.c')
    Add-Artifact 'proxyManifest' (Join-Path $artifactRoot 'proxy-manifest.json')
    Add-Artifact 'payloadResource' (Join-Path $artifactRoot 'advapi32_payload.rc')
    Add-Artifact 'payloadResourceObject' (Join-Path $artifactRoot 'advapi32_payload.res')
    Add-Artifact 'proxyMarker' $proxyMarker
    Add-Artifact 'payloadMarker' $payloadMarker

    $failedAssertions = @($evidence.assertions.GetEnumerator() |
        Where-Object { !$_.Value } | Select-Object -ExpandProperty Key)
    if ($failedAssertions.Count -ne 0) {
        throw "Acceptance assertions failed: $($failedAssertions -join ', ')"
    }
    $evidence.status = 'passed'
    Write-Evidence

    Write-Host "[PASS] Default closure proxy verified: $($evidence.verify.closureExportCount) forwarding exports"
    Write-Host "[PASS] Explicit all-exports proxy verified: $($evidence.verify.forwardingExports) forwarding exports"
    Write-Host "[PASS] Signed host: $($evidence.hostSignature.signerSubject)"
    Write-Host "[PASS] Proxy module: $($evidence.observations.proxyModulePath)"
    Write-Host "[PASS] Six required forwarders resolved"
    Write-Host "[PASS] Delivery package contains exactly three files under $deliveryRoot"
    Write-Host "[PASS] StartW calls: payload=$($evidence.observations.startWCallCount) proxy=$($evidence.observations.proxyStartCalledCount)"
    Write-Host "[PASS] TLS/DllMain attach markers: $($evidence.observations.tlsAttachCount)/$($evidence.observations.dllMainAttachCount); double execution=$($evidence.observations.doubleExecution)"
    Write-Host "[PASS] Activation Context mapping: $($evidence.observations.activationContextProtectionName) ($($evidence.observations.activationContextProtection))"
    Write-Host "[PASS] Business registry read: build=$($evidence.observations.businessRegistryValue); heartbeats=$($evidence.observations.businessHeartbeatCount)"
    Write-Host "[PASS] Business steady state remained alive; shutdown requested and cleanup completed"
    Write-Host "[PASS] mpnotify exited cleanly with code $exitCode ($($evidence.observations.targetExitPath))"
    Write-Host "[INFO] Evidence: $evidencePath"
}
catch {
    $evidence.status = 'failed'
    $evidence.error = $_.Exception.Message
    if ($targetProcess -and !$targetProcess.HasExited) {
        $evidence.observations.targetStoppedByTest = $true
        Stop-Process -Id $targetProcess.Id -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $deliveryRoot -PathType Container) {
        Add-Artifact 'phantomCtx' (Join-Path $deliveryRoot 'PhantomCtx.exe')
        Add-Artifact 'proxyDll' (Join-Path $deliveryRoot 'advapi32.dll')
        if ($stagedOriginal) {
            Add-Artifact 'stagedOriginal' $stagedOriginal
        }
    }
    if ($payloadDll) {
        Add-Artifact 'businessPayload' $payloadDll
    }
    Write-Evidence
    Write-Error $_ -ErrorAction Continue
    exit 1
}
finally {
    if ($spawnWorkingDirectoryPushed) {
        Pop-Location
    }
}
