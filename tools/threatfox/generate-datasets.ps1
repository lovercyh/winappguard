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

$allowlist = @(
    "microsoft.com", "windows.com", "windowsupdate.com", "microsoftonline.com",
    "msedge.net", "azureedge.net", "live.com", "msn.com", "bing.com",
    "office.com", "office365.com", "sharepoint.com", "apple.com", "icloud.com",
    "mzstatic.com", "google.com", "gstatic.com", "googleapis.com", "gvt1.com",
    "gvt2.com", "mozilla.org", "mozilla.net", "digicert.com", "letsencrypt.org",
    "globalsign.com", "sectigo.com", "verisign.com", "symantec.com",
    "adobe.com", "java.com",
    # 共享平台：URL 型 IOC 只代表某个路径，不能把整个主机当成恶意域名。
    # 与 ThreatFoxIocStore.AllowlistedSuffixes 保持一致。
    "github.com", "githubusercontent.com", "github.io",
    "gitlab.com", "bitbucket.org", "gitee.com", "sourceforge.net",
    "jsdelivr.net", "unpkg.com", "npmjs.com", "pypi.org", "pythonhosted.org",
    "nuget.org", "crates.io", "docker.io", "ghcr.io",
    "t.me", "telegram.me", "telegram.org",
    "pastebin.com",
    "discord.com", "discordapp.com", "discord.gg",
    "steamcommunity.com", "steampowered.com", "steamstatic.com",
    "dropbox.com", "dropboxusercontent.com", "mediafire.com", "mega.nz", "1drv.ms",
    "bit.ly", "tinyurl.com"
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

                if (-not (Test-PrivateIp $address)) {
                    if ($ips.Add($address.ToString())) { $ipCount++ }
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
                    if (-not (Test-PrivateIp $address)) {
                        if ($ips.Add($address.ToString())) { $ipCount++ }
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
    generatedUtc    = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss")
}

[IO.File]::WriteAllText(
    (Join-Path $outputDir "datasets.json"),
    (ConvertTo-Json $manifest -Depth 4),
    $utf8)

Write-Host "ThreatFox datasets:"
Write-Host "  IPs     = $($ips.Count)"
Write-Host "  Domains = $($domains.Count)"
