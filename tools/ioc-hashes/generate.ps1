param(
    [string]$ThreatFox = 'threatfox/full.csv',
    [string]$GenRepo = '',
    [string]$GenCommitId = '',
    [string]$Output = 'third_party/ioc-hashes',
    [int]$MinConfidence = 50
)

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if (-not [IO.Path]::IsPathRooted($ThreatFox)) { $ThreatFox = Join-Path $root $ThreatFox }
if (-not [IO.Path]::IsPathRooted($Output)) { $Output = Join-Path $root $Output }
if (-not (Test-Path $ThreatFox)) { throw "ThreatFox CSV not found: $ThreatFox" }
if ($GenRepo -and -not (Test-Path $GenRepo)) { throw "Gen repo not found: $GenRepo" }

New-Item -ItemType Directory -Path $Output -Force | Out-Null

$hashes = @{}
$threatFoxCount = 0
$genCount = 0
$threatFoxSourceUtc = $null
$genCommit = $null

function Add-HashEntry(
    [string]$sha256,
    [string]$source,
    [string]$family,
    [string]$threatType,
    [int]$confidence,
    [string]$reference) {

    if ($sha256 -notmatch '^[0-9a-f]{64}$') { return }

    if ($hashes.ContainsKey($sha256)) {
        $existing = $hashes[$sha256]
        if ($existing.Source -eq 'threatfox' -or $source -ne 'threatfox') { return }
    }

    $hashes[$sha256] = [pscustomobject]@{
        Sha256 = $sha256
        Source = $source
        Family = $family
        ThreatType = $threatType
        Confidence = $confidence
        Reference = $reference
    }
}

# ---- ThreatFox ----
$header = 'first_seen_utc', 'ioc_id', 'ioc_value', 'ioc_type', 'threat_type',
    'fk_malware', 'malware_alias', 'malware_printable', 'last_seen_utc',
    'confidence_level', 'is_compromised', 'reference', 'tags', 'anonymous', 'reporter'

$lines = [IO.File]::ReadLines($ThreatFox) | Where-Object {
    $_ -notmatch '^\s*#' -and $_.Trim().Length -gt 0
}

$rows = $lines | ConvertFrom-Csv -Header $header

foreach ($line in [IO.File]::ReadLines($ThreatFox)) {
    if ($line -match '(?i)Last updated:\s*(.+)$') {
        $threatFoxSourceUtc = $Matches[1].Trim().TrimEnd('#').Trim()
        break
    }
}

foreach ($row in $rows) {
    if ($row.ioc_type -ne 'sha256_hash') { continue }

    $value = $row.ioc_value.Trim().ToLowerInvariant()
    if ($value -notmatch '^[0-9a-f]{64}$') { continue }

    $confidence = 0
    if (-not [int]::TryParse($row.confidence_level, [ref]$confidence)) { continue }
    if ($confidence -lt $MinConfidence) { continue }

    $family = if ($row.malware_printable -and $row.malware_printable -ne 'None') {
        $row.malware_printable
    } elseif ($row.fk_malware) {
        $row.fk_malware
    } else {
        'Unknown'
    }

    $reference = if ($row.ioc_id) {
        "https://threatfox.abuse.ch/ioc/$($row.ioc_id)/"
    } else {
        'https://threatfox.abuse.ch/'
    }

    Add-HashEntry $value 'threatfox' $family $row.threat_type $confidence $reference
    $threatFoxCount++
}

# ---- Gen Threat Labs (samples.sha256 only) ----
if ($GenRepo) {
    if (-not [string]::IsNullOrWhiteSpace($GenCommitId)) {
        $genCommit = $GenCommitId.Trim()
    } else {
        $gitHead = & git -C $GenRepo rev-parse HEAD 2>$null
        $genCommit = if ($gitHead) { $gitHead.Trim() } else { 'unknown' }
    }

    $files = Get-ChildItem $GenRepo -Recurse -File -Filter 'samples.sha256'
    foreach ($file in $files) {
        $relative = $file.FullName.Substring($GenRepo.Length).TrimStart([char[]]@('\', '/'))
        $family = ($relative -split '[\\/]')[0]
        if (-not $family) { $family = 'Unknown' }

        $reference = "https://github.com/gendigitalinc/ioc/tree/master/$family"

        foreach ($line in [IO.File]::ReadLines($file.FullName, [Text.Encoding]::UTF8)) {
            $value = ($line.Trim() -split '\s+')[0].ToLowerInvariant()
            if ($value -notmatch '^[0-9a-f]{64}$') { continue }

            Add-HashEntry $value 'gen' $family 'other' 60 $reference
            $genCount++
        }
    }
}

$entries = @($hashes.Values | Sort-Object Sha256)
$tsvPath = Join-Path $Output 'hashes.tsv'
$gzPath = Join-Path $Output 'hashes.tsv.gz'
$manifestPath = Join-Path $Output 'manifest.json'

$utf8 = New-Object Text.UTF8Encoding($false)
$linesOut = New-Object 'System.Collections.Generic.List[string]'
$linesOut.Add("sha256`tsource`tfamily`tthreat_type`tconfidence`treference")

foreach ($entry in $entries) {
    $family = $entry.Family -replace "[`t`r`n]", ' '
    $linesOut.Add(
        "$($entry.Sha256)`t$($entry.Source)`t$family`t$($entry.ThreatType)`t$($entry.Confidence)`t$($entry.Reference)")
}

[IO.File]::WriteAllLines($tsvPath, $linesOut, $utf8)

$inputStream = [IO.File]::OpenRead($tsvPath)
try {
    $outputStream = [IO.File]::Create($gzPath)
    try {
        $gzip = New-Object IO.Compression.GZipStream(
            $outputStream, [IO.Compression.CompressionLevel]::Optimal)
        try {
            $inputStream.CopyTo($gzip)
        } finally {
            $gzip.Dispose()
        }
    } finally {
        $outputStream.Dispose()
    }
} finally {
    $inputStream.Dispose()
}

$threatFoxUnique = @($entries | Where-Object Source -eq 'threatfox').Count
$genUnique = @($entries | Where-Object Source -eq 'gen').Count
$gzInfo = Get-Item $gzPath
$gzHash = (Get-FileHash $gzPath -Algorithm SHA256).Hash

$manifest = [ordered]@{
    formatVersion = 1
    generatedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')
    threatFoxSourceUtc = $threatFoxSourceUtc
    threatFoxMinConfidence = $MinConfidence
    genCommit = $genCommit
    total = $entries.Count
    threatfox = $threatFoxUnique
    gen = $genUnique
    file = 'hashes.tsv.gz'
    bytes = $gzInfo.Length
    sha256 = $gzHash
}

[IO.File]::WriteAllText(
    $manifestPath,
    (ConvertTo-Json $manifest -Depth 4),
    $utf8)

Remove-Item $tsvPath -Force

Write-Host 'IOC hash database:'
Write-Host "  total     = $($entries.Count)"
Write-Host "  threatfox = $threatFoxUnique"
Write-Host "  gen       = $genUnique"
Write-Host "  bytes     = $($gzInfo.Length)"
Write-Host "  sha256    = $gzHash"
Write-Host "  output    = $Output"
