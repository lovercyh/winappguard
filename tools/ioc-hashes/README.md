# IOC hash database（Phase 1）

生成文件信誉功能使用的本地 SHA256 库：

```
third_party/ioc-hashes/hashes.tsv.gz
third_party/ioc-hashes/manifest.json
```

## 用法

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .\tools\ioc-hashes\generate.ps1 `
    -ThreatFox threatfox\full.csv `
    -GenRepo C:\path\to\gendigitalinc-ioc `
    -GenCommitId <commit> `
    -Output third_party\ioc-hashes
```

- `-ThreatFox`：ThreatFox 全量 CSV（默认 `threatfox/full.csv`）。
- `-GenRepo`：可选的 Gen Threat Labs 只读目录；只读取 `samples.sha256`，不读取样本/源码/二进制。
- `-GenCommitId`：可选；当 `-GenRepo` 不是 git checkout（例如只下载了 `samples.sha256` 文件）时手动指定来源 commit。
- `-MinConfidence`：默认 50。
- 输出为 gzip TSV，列为：
  `sha256  source  family  threat_type  confidence  reference`
- 同哈希优先 ThreatFox；Gen 只在 ThreatFox 没有时补充。

## 当前数据

| 来源 | SHA256 |
|---|---:|
| ThreatFox | 65,029 |
| Gen Threat Labs | 3,530 |
| 合计 | 68,559 |

## 许可

- ThreatFox：见 `threatfox/NOTICE.txt` 与 `THIRD-PARTY-NOTICES.md`。
- Gen Threat Labs：DRL-1.1；保留作者/仓库链接。只派生哈希文本，不 vendor 整库。
- 不要在本仓库或 CI 中 clone 整个 Gen 仓库：它包含恶意二进制、源码、PCAP 和 IDA 数据库。
