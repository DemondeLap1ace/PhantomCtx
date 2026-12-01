[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Target,
    [Parameter(Mandatory = $true)]
    [string]$ReplacedDll,
    [Parameter(Mandatory = $true)]
    [string]$OriginalDll,
    [Parameter(Mandatory = $true)]
    [string]$OutputDef
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$targetPath = [IO.Path]::GetFullPath($Target)
$replacedName = [IO.Path]::GetFileName($ReplacedDll)
$originalName = [IO.Path]::GetFileNameWithoutExtension($OriginalDll)
$outputPath = [IO.Path]::GetFullPath($OutputDef)

if ($replacedName -notmatch '\.(dll|drv)$') {
    throw "Replaced DLL must end in .dll or .drv: $ReplacedDll"
}
if (!$originalName) {
    throw "Original DLL name is empty: $OriginalDll"
}

$dumpbin = Get-Command dumpbin.exe -ErrorAction Stop
$dumpOutput = & $dumpbin.Source /nologo /imports $targetPath 2>&1
if ($LASTEXITCODE -ne 0) {
    throw "dumpbin failed for '$targetPath' with exit code $LASTEXITCODE"
}

$inImports = $false
$delayImports = $false
$currentDll = $null
$matchedDll = $false
$names = New-Object 'System.Collections.Generic.List[string]'
$seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)

foreach ($rawLine in $dumpOutput) {
    $line = [string]$rawLine

    if ($line -match '^\s*Section contains the following delay load imports:\s*$') {
        $inImports = $true
        $delayImports = $true
        $currentDll = $null
        continue
    }
    if ($line -match '^\s*Section contains the following imports:\s*$') {
        $inImports = $true
        $delayImports = $false
        $currentDll = $null
        continue
    }
    if ($line -match '^\s*Summary\s*$') {
        $inImports = $false
        $currentDll = $null
        continue
    }
    if (!$inImports) {
        continue
    }

    if ($line -match '^\s{4}(\S.*?\.(?:dll|drv))\s*$') {
        $currentDll = [IO.Path]::GetFileName($Matches[1])
        if ([string]::Equals($currentDll, $replacedName,
                             [StringComparison]::OrdinalIgnoreCase)) {
            $matchedDll = $true
        }
        continue
    }
    if (!$currentDll -or
        ![string]::Equals($currentDll, $replacedName,
                          [StringComparison]::OrdinalIgnoreCase)) {
        continue
    }

    if ($line -match '^\s+Ordinal\s+(\d+)\s*$') {
        throw "Ordinal-only import '$replacedName!#$($Matches[1])' is not supported by this generator."
    }

    $name = $null
    if ($delayImports -and
        $line -match '^\s*[0-9A-Fa-f]{16}\s+[0-9A-Fa-f]+\s+(\S+)\s*$') {
        $name = $Matches[1]
    }
    elseif (!$delayImports -and
            $line -match '^\s*[0-9A-Fa-f]+\s+([A-Za-z_?@$][^\s]*)\s*$') {
        $name = $Matches[1]
    }

    if ($name -and $seen.Add($name)) {
        $names.Add($name)
    }
}

if (!$matchedDll) {
    throw "Target '$targetPath' has no static or delay import edge for '$replacedName'."
}
if ($names.Count -eq 0) {
    throw "No named imports for '$replacedName' were found in '$targetPath'."
}

$directory = Split-Path -Parent $outputPath
if ($directory -and !(Test-Path -LiteralPath $directory)) {
    New-Item -ItemType Directory -Path $directory -Force | Out-Null
}

$lines = New-Object 'System.Collections.Generic.List[string]'
$libraryName = [IO.Path]::GetFileNameWithoutExtension($replacedName)
$lines.Add("LIBRARY $libraryName")
$lines.Add('EXPORTS')

$ordinal = 1
foreach ($name in $names) {
    $lines.Add("    $name=$originalName.$name @$ordinal")
    $ordinal++
}

[IO.File]::WriteAllLines($outputPath, $lines, [Text.Encoding]::ASCII)
Write-Output "Generated $outputPath with $($names.Count) forwarded export(s)."
