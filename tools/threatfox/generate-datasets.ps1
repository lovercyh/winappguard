param(
    [string]$Csv = "threatfox/full.csv",
    [string]$Output = "third_party/threatfox",
    [int]$MinConfidence = 50
)

$ErrorActionPreference = "Stop"

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$csvPath = if ([IO.Path]::IsPathRooted($Csv)) { $Csv } else { Join-Path $root $Csv }
$outputDir = if ([IO.Path]::IsPathRooted($Output)) { $Output } else { Join-Path $root $Output }

if (-not (Test-Path $csvPath)) {
    throw "找不到 ThreatFox CSV：$csvPath"
}

New-Item -ItemType Directory -Path $outputDir -Force | Out-Null

$header = "first_seen_utc", "ioc_id", "ioc_value", "ioc_type", "threat_type",
    "fk_malware", "malware_alias", "malware_printable", "last_seen_utc",
    "confidence_level", "is_compromised", "reference", "tags", "anonymous", "reporter"

$lines = [IO.File]::ReadLines($csvPath) |
    Where-Object { $_ -notmatch '^\s*#' -and $_.Trim().Length -gt 0 }

$rows = $lines | ConvertFrom-Csv -Header $header

$ips = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$domains = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)

$allowlistPath = Join-Path $PSScriptRoot "..\..\third_party\threatfox\allowlist.json"

if (-not (Test-Path $allowlistPath)) {
    throw "Missing allowlist: $allowlistPath"
}

$ipExclusionsPath = Join-Path $PSScriptRoot "ip-exclusions.txt"
$ipExclusions = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)

if (Test-Path $ipExclusionsPath) {
    foreach ($line in [IO.File]::ReadLines($ipExclusionsPath)) {
        if ([string]::IsNullOrWhiteSpace($line) -or $line.StartsWith('#')) { continue }
        $ip = ($line -split "`t")[0].Trim()
        if ($ip.Length -gt 0) { [void]$ipExclusions.Add($ip) }
    }
}

if ($ipExclusions.Count -eq 0) {
    throw "Missing or empty IP exclusion list: $ipExclusionsPath"
}

# 6.5.0：allowlist 的唯一来源；C# 运行时也从同一份 JSON 读取。
$allowlist = @(
    (Get-Content $allowlistPath -Raw -Encoding UTF8 | ConvertFrom-Json) |
        ForEach-Object { $_ }
)

function Test-Allowlisted([string]$domain) {
    foreach ($suffix in $allowlist) {
        if ($domain.Equals($suffix, [StringComparison]::OrdinalIgnoreCase) -or
            $domain.EndsWith("." + $suffix, [StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }
    return $false
}

function Test-PrivateIp([System.Net.IPAddress]$address) {
    if ($address.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
        return $true
    }

    $b = $address.GetAddressBytes()

    if ($b[0] -in 0, 10, 127 -or
        ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or
        ($b[0] -eq 192 -and $b[1] -eq 168) -or
        ($b[0] -eq 169 -and $b[1] -eq 254) -or
        $b[0] -ge 224) {
        return $true
    }

    return $false
}

function Add-Domain([string]$value) {
    $domain = $value.Trim().TrimEnd('.').ToLowerInvariant()

    if ($domain.StartsWith("*.")) { $domain = $domain.Substring(2) }

    if ($domain.Length -eq 0 -or $domain.Length -gt 253) { return }
    if ($domain.Contains("/") -or $domain.Contains(" ") -or $domain.Contains(":")) { return }
    if (Test-Allowlisted $domain) { return }

    [void]$domains.Add($domain)
}

$ipCount = 0
$domainCount = 0

foreach ($row in $rows) {
    $confidence = 0

    if (-not [int]::TryParse($row.confidence_level, [ref]$confidence)) { continue }
    if ($confidence -lt $MinConfidence) { continue }

    $value = $row.ioc_value
    $type = $row.ioc_type

    switch ($type) {
        "ip:port" {
            $text = $value.Trim()
            $colon = $text.LastIndexOf(':')

            if ($colon -le 0) { continue }

            $hostText = $text.Substring(0, $colon)

            $parsedAddress = $null
            if ([System.Net.IPAddress]::TryParse($hostText, [ref]$parsedAddress)) {
                $address = $parsedAddress
                $addressText = $address.ToString()

                if ((-not (Test-PrivateIp $address)) -and (-not $ipExclusions.Contains($addressText))) {
                    if ($ips.Add($addressText)) { $ipCount++ }
                }
            }
        }
        "domain" {
            $before = $domains.Count
            Add-Domain $value

            if ($domains.Count -gt $before) { $domainCount++ }
        }
        "url" {
            $uri = $null

            if ([Uri]::TryCreate($value, [UriKind]::Absolute, [ref]$uri)) {
                $hostName = $uri.Host
                $address = $null

                $parsedHost = $null
                if ([System.Net.IPAddress]::TryParse($hostName, [ref]$parsedHost)) {
                    $address = $parsedHost
                    $addressText = $address.ToString()
                    if ((-not (Test-PrivateIp $address)) -and (-not $ipExclusions.Contains($addressText))) {
                        if ($ips.Add($addressText)) { $ipCount++ }
                    }
                }
                else {
                    $before = $domains.Count
                    Add-Domain $hostName

                    if ($domains.Count -gt $before) { $domainCount++ }
                }
            }
        }
    }
}

$ipsPath = Join-Path $outputDir "threatfox-ips.txt"
$domainsPath = Join-Path $outputDir "threatfox-domains.b64"

$utf8 = New-Object System.Text.UTF8Encoding($false)
[IO.File]::WriteAllLines($ipsPath, ($ips | Sort-Object), $utf8)

$encoded = foreach ($domain in ($domains | Sort-Object)) {
    [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($domain))
}

[IO.File]::WriteAllLines($domainsPath, $encoded, (New-Object System.Text.ASCIIEncoding))

$manifest = [ordered]@{
    source          = "threatfox/full.csv"
    minConfidence   = $MinConfidence
    ips             = $ips.Count
    domains         = $domains.Count
    excludedIps     = $ipExclusions.Count
    generatedUtc    = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss")
}

[IO.File]::WriteAllText(
    (Join-Path $outputDir "datasets.json"),
    (ConvertTo-Json $manifest -Depth 4),
    $utf8)

Write-Host "ThreatFox datasets:"
Write-Host "  IPs     = $($ips.Count)"
Write-Host "  Domains = $($domains.Count)"
Write-Host "  IP exclusions = $($ipExclusions.Count)"
