# WinAppGuard 6.5.0: ThreatFox dataset / allowlist verification.
#
# 用法（在仓库根目录）：
#   pwsh -NoProfile -ExecutionPolicy Bypass -File .\tools\threatfox\verify.ps1
#   pwsh -NoProfile -ExecutionPolicy Bypass -File .\tools\threatfox\verify.ps1 -Suricata
#
# 默认只做离线静态检查；带 -Suricata 时额外检查本机是否有 Suricata，
# 并提示如何做完整 pcap 回放。完整回放依赖 VM/验收机，不放进普通 CI。

param(
    [switch]$Suricata
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$dataDir = Join-Path $root 'third_party\threatfox'
$allowlistPath = Join-Path $dataDir 'allowlist.json'
$manifestPath = Join-Path $dataDir 'datasets.json'
$ipsPath = Join-Path $dataDir 'threatfox-ips.txt'
$domainsPath = Join-Path $dataDir 'threatfox-domains.b64'
$ipExclusionsPath = Join-Path $root 'tools\threatfox\ip-exclusions.txt'

function Fail([string]$message) {
    Write-Host "[FAIL] $message" -ForegroundColor Red
    exit 1
}

foreach ($path in @($allowlistPath, $manifestPath, $ipsPath, $domainsPath)) {
    if (-not (Test-Path $path)) {
        Fail "missing file: $path"
    }
}

$allowlist = @(
    (Get-Content $allowlistPath -Raw -Encoding UTF8 | ConvertFrom-Json) |
        ForEach-Object { $_ }
)
$manifest = Get-Content $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
$ips = @(Get-Content $ipsPath -Encoding UTF8)
$encoded = @(Get-Content $domainsPath -Encoding ASCII)
$domains = @($encoded | ForEach-Object {
    if ([string]::IsNullOrWhiteSpace($_)) { return }
    [Text.Encoding]::ASCII.GetString([Convert]::FromBase64String($_))
})

if ($ips.Count -ne [int]$manifest.ips) {
    Fail "IP count mismatch: manifest=$($manifest.ips), file=$($ips.Count)"
}

if ($domains.Count -ne [int]$manifest.domains) {
    Fail "domain count mismatch: manifest=$($manifest.domains), file=$($domains.Count)"
}

foreach ($domain in $domains) {
    foreach ($suffix in $allowlist) {
        if ($domain.Equals($suffix, [StringComparison]::OrdinalIgnoreCase) -or
            $domain.EndsWith("." + $suffix, [StringComparison]::OrdinalIgnoreCase)) {
            Fail "allowlisted domain is still in dataset: $domain"
        }
    }
}

if (Test-Path $ipExclusionsPath) {
    $excludedIps = @(Get-Content $ipExclusionsPath -Encoding UTF8 | Where-Object {
        -not [string]::IsNullOrWhiteSpace($_) -and -not $_.TrimStart().StartsWith('#')
    } | ForEach-Object { ($_ -split "`t")[0].Trim() })

    $ipSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($ip in $ips) { [void]$ipSet.Add($ip.Trim()) }

    foreach ($excluded in $excludedIps) {
        if ($ipSet.Contains($excluded)) {
            Fail "excluded IP is still in dataset: $excluded"
        }
    }

    Write-Host "[OK] IP exclusion entries = $($excludedIps.Count)" -ForegroundColor Green
}

Write-Host "[OK] allowlist entries = $($allowlist.Count)" -ForegroundColor Green
Write-Host "[OK] dataset IPs        = $($ips.Count)" -ForegroundColor Green
Write-Host "[OK] dataset domains    = $($domains.Count)" -ForegroundColor Green
Write-Host "[OK] manifest min conf  = $($manifest.minConfidence)" -ForegroundColor Green

if ($Suricata) {
    $command = Get-Command suricata -ErrorAction SilentlyContinue

    if ($null -eq $command) {
        Write-Host "[WARN] suricata not found in PATH; static checks passed, pcap replay skipped." -ForegroundColor Yellow
    }
    else {
        Write-Host "[INFO] suricata = $($command.Source)" -ForegroundColor Cyan
        Write-Host "[INFO] run the full DNS replay on a VM with Npcap/Suricata installed:" -ForegroundColor Cyan
        Write-Host "       - generate a DNS query for a domain in threatfox-domains.b64"
        Write-Host "       - assert eve.json contains signature 9300002"
        Write-Host "       - see docs/6.5-dataset链路.md"
    }
}

Write-Host 'verify: OK'
