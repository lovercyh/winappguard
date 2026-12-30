param(
    [string]$Source = "et open/rules",
    [string]$Target = "third_party/et-open"
)

$ErrorActionPreference = "Stop"

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$sourceDir = if ([IO.Path]::IsPathRooted($Source)) { $Source } else { Join-Path $root $Source }
$targetDir = if ([IO.Path]::IsPathRooted($Target)) { $Target } else { Join-Path $root $Target }

if (-not (Test-Path $sourceDir)) {
    throw "找不到 ET Open 规则目录：$sourceDir"
}

$exclusionsPath = Join-Path $PSScriptRoot 'false-positive-exclusions.tsv'
$excludedSids = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)

if (Test-Path $exclusionsPath) {
    foreach ($line in [IO.File]::ReadLines($exclusionsPath)) {
        if ([string]::IsNullOrWhiteSpace($line) -or $line.StartsWith('#')) { continue }
        $sid = ($line -split "`t")[0].Trim()
        if ($sid -match '^\d+$') { [void]$excludedSids.Add($sid) }
    }
}

function Get-RuleSid([string]$ruleLine) {
    $match = [regex]::Match($ruleLine, '\bsid\s*:\s*(\d+)\s*;')
    if ($match.Success) { return $match.Groups[1].Value }
    return ''
}

$sourceFiles = @(
    "emerging-malware.rules",
    "emerging-exploit.rules",
    "emerging-exploit_kit.rules",
    "emerging-attack_response.rules",
    "emerging-web_client.rules",
    "emerging-user_agents.rules",
    "emerging-ta_abused_services.rules",
    "emerging-file_sharing.rules",
    "emerging-ja3.rules",
    "emerging-coinminer.rules",
    "emerging-dns.rules",
    "emerging-current_events.rules",
    "emerging-phishing.rules"
)

$categories = [ordered]@{
    malware    = "ET MALWARE"
    exploit    = "ET EXPLOIT"
    dns        = "ET DNS"
    ja3        = "ET JA3"
    coinminer  = "ET COINMINER"
    phishing   = "ET PHISHING"
    web_client = "ET WEB_CLIENT"
    other      = ""
}

$counts = @{}
$standard = New-Object System.Collections.Generic.List[string]
$buckets = @{}
foreach ($name in $categories.Keys) {
    $buckets[$name] = New-Object System.Collections.Generic.List[string]
    $counts[$name] = 0
}

function Get-Category([string]$line) {
    $match = [regex]::Match($line, 'msg:"([^"]*)"')
    if (-not $match.Success) { return "other" }
    $msg = $match.Groups[1].Value

    foreach ($pair in @(
        @("ET MALWARE", "malware"),
        @("ET EXPLOIT", "exploit"),
        @("ET DNS", "dns"),
        @("ET JA3", "ja3"),
        @("ET COINMINER", "coinminer"),
        @("ET PHISHING", "phishing"),
        @("ET WEB_CLIENT", "web_client")
    )) {
        if ($msg.StartsWith($pair[0])) { return $pair[1] }
    }

    return "other"
}

$filtered = 0
$magic = 0

foreach ($file in $sourceFiles) {
    $path = Join-Path $sourceDir $file
    if (-not (Test-Path $path)) { throw "缺少来源规则文件：$path" }

    foreach ($line in [IO.File]::ReadLines($path)) {
        if (-not $line.StartsWith("alert ")) { continue }
        if ($line -match "file\.magic") { $magic++; continue }
        if ($line -notmatch "signature_severity (Critical|Major)") { continue }
        if ($line -notmatch "attack_target Client_Endpoint") { continue }
        if ($line -match "affected_product " -and $line -notmatch "affected_product Windows") { continue }

        $sid = Get-RuleSid $line
        if ($sid.Length -gt 0 -and $excludedSids.Contains($sid)) { continue }

        $category = Get-Category $line
        $buckets[$category].Add($line)
        $counts[$category]++
        $filtered++

        if ($category -ne "phishing") {
            $standard.Add($line)
        }
    }
}

# 删除旧文件，避免旧分类残留。
if (Test-Path $targetDir) {
    Remove-Item $targetDir -Recurse -Force
}

$standardDir = Join-Path $targetDir "standard"
New-Item -ItemType Directory -Path $standardDir -Force | Out-Null

$utf8 = New-Object System.Text.UTF8Encoding($false)

function Write-Rules([string]$path, [System.Collections.Generic.List[string]]$lines) {
    [IO.File]::WriteAllLines($path, $lines, $utf8)
}

Write-Rules (Join-Path $targetDir "standard.rules") $standard

foreach ($name in $categories.Keys) {
    Write-Rules (Join-Path $standardDir "$name.rules") $buckets[$name]
}

# all.rules：全部来源规则，剔除 file.magic。
$all = New-Object System.Collections.Generic.List[string]

foreach ($file in Get-ChildItem $sourceDir -Filter "*.rules" | Sort-Object Name) {
    foreach ($line in [IO.File]::ReadLines($file.FullName)) {
        if (-not $line.StartsWith("alert ")) { continue }
        if ($line -match "file\.magic") { continue }
        $sid = Get-RuleSid $line
        if ($sid.Length -gt 0 -and $excludedSids.Contains($sid)) { continue }
        $all.Add($line)
    }
}

Write-Rules (Join-Path $targetDir "all.rules") $all

# 分类清单：不写日期，避免界面/文档出现“规则过期”的暗示。
$categoryList = @()
foreach ($name in $categories.Keys) {
    $categoryList += [ordered]@{
        id      = $name
        file    = "$name.rules"
        count   = $counts[$name]
        default = ($name -ne "phishing")
    }
}

$manifest = [ordered]@{
    version    = "ET Open"
    categories = $categoryList
}

[IO.File]::WriteAllText(
    (Join-Path $standardDir "categories.json"),
    (ConvertTo-Json $manifest -Depth 5),
    $utf8)

# 原始包与许可证：完整替换。
foreach ($name in @("LICENSE", "BSD-License.txt", "gpl-2.0.txt", "classification.config")) {
    $from = Join-Path $sourceDir $name
    if (Test-Path $from) {
        Copy-Item $from (Join-Path $targetDir $name) -Force
    }
}

$zip = Join-Path $targetDir "emerging.rules.zip"
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path $sourceDir -DestinationPath $zip -Force

# 生成脚本写入 README，说明来源与替换方式（不含日期）。
$readme = @"
# ET Open 规则快照

来源：https://rules.emergingthreats.net/open/
生成：tools/et-open/generate.ps1

- ``emerging.rules.zip``：原始 ET Open 规则包（保留许可证文件）。
- ``standard.rules``：标准档，按以下条件生成：
  - ``signature_severity = Critical / Major``
  - ``attack_target = Client_Endpoint``
  - 仅保留 ``affected_product Windows*`` 或未标注平台的规则
  - 来源：malware / exploit / exploit_kit / attack_response / web_client /
    user_agents / ta_abused_services / file_sharing / ja3 / coinminer / dns /
    current_events / phishing
  - 不含 phishing
- ``all.rules``：全量合并，剔除 Suricata 8 不支持的 ``file.magic`` 规则。
- ``tools/et-open/false-positive-exclusions.tsv``：经人工批准的误报 SID 清单；这些 SID 不进入标准档、分类文件和全量档，原始规则包保持不变。

许可证：

- ET 规则 sids ``2000000–2799999``：BSD-3-Clause，见 ``BSD-License.txt``
- sids ``1–3464``、``100000000–100000908``：GPL-2.0，见 ``gpl-2.0.txt``
- ET Pro 规则不随包

更新方式：用新的官方规则包运行 ``tools/et-open/generate.ps1``，整目录替换，不做增量合并。
"@

[IO.File]::WriteAllText((Join-Path $targetDir "README.md"), $readme, $utf8)

Write-Host "ET Open 生成完成"
Write-Host "  标准档      = $($standard.Count)"
Write-Host "  all.rules   = $($all.Count)"
foreach ($name in $categories.Keys) {
    Write-Host ("  {0,-10} = {1}" -f $name, $counts[$name])
}
Write-Host "  过滤 file.magic = $magic"
Write-Host "  排除清单 SID = $($excludedSids.Count)"
