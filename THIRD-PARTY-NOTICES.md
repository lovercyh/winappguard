# 第三方组件与许可证

WinAppGuard 5.0 整体按 **GNU General Public License v2.0** 发布，见根目录 `LICENSE`。
以下组件仍适用其自身许可证；它们不因项目整体改为 GPL-2.0 而被重新许可。

## Suricata 8.0.9

- 项目：https://github.com/OISF/suricata
- 许可证：GPL-2.0
- 随包文件：`Suricata-8.0.9-1-64bit.msi`（未修改的官方 Windows 安装包）
- 源码获取：见 `SURICATA-SOURCE-OFFER.txt`

## ET Open（Emerging Threats Open）

- 项目：https://rules.emergingthreats.net/open/
- 规则：ET Open（随包快照，整目录替换，不自动更新）
- 许可证：混合
  - sids `2000000–2799999`：BSD-3-Clause，见 `ET-BSD-License.txt`
  - sids `1–3464`、`100000000–100000908`：GPL-2.0，见 `ET-GPL-2.0.txt`
  - ET Pro 规则不随包
- 随包文件：`standard.rules`、`all.rules`、`emerging.rules.zip`、`ET-classification.config`

## ThreatFox（abuse.ch）

- 项目：https://threatfox.abuse.ch/
- 快照日期：2026-12-30
- 随包文件：`threatfox/full.csv`（IOC 全量 CSV）、`third_party/threatfox/`（过滤后的 IP/域名数据集与 notice）
- 用途：本地 IOC 匹配（只告警、不阻断）与 Suricata 域名 dataset 规则（不含纯 IP 规则）
- 条款：
  - https://threatfox.abuse.ch/faq/#tos
  - https://abuse.ch/terms-of-use/
- 说明：
  - Feodo Tracker / SSL Blacklist / YARAify 为 CC0；
  - ThreatFox（以及 URLhaus / MalwareBazaar）受 abuse.ch 条款约束，商用或再分发
    可能需要由 Spamhaus 管理的订阅；发布前请核对条款与授权；
  - 安装后随包说明位于 `%ProgramData%\WinAppGuard\threatfox\NOTICE.txt`。

## Gen Threat Labs（IOC 哈希）

- 项目：https://github.com/gendigitalinc/ioc
- 用途：本地文件 SHA256 信誉库（`third_party/ioc-hashes/hashes.tsv.gz`）
- 内容：从 `samples.md5/sha1/sha256` 派生的哈希文本，不包含样本、源码或二进制
- 许可证：Detection Rule License 1.1（DRL-1.1）
  - https://github.com/SigmaHQ/Detection-Rule-License
- 署名：Gen Threat Labs；分发或告警命中时保留来源名称和仓库链接
- 说明：Gen 数据作为可选来源，本地命中时显示 `Gen Threat Labs` / 家族名

## abuse.ch YARAify / MalwareBazaar

- YARAify：https://yaraify.abuse.ch/ ，API：https://yaraify-api.abuse.ch/
- MalwareBazaar：https://bazaar.abuse.ch/ ，API：https://mb-api.abuse.ch/
- 用途：可选的文件 SHA256 信誉查询（YARA/ClamAV 命中、样本元数据）；只发哈希，不上传文件
- 认证：abuse.ch Auth-Key（用户自备；构建可选用内置 key）
- 条款：
  - 社区 API 按 fair use 提供；查询量应合理，超量可能被限制
  - MalwareBazaar 商业使用可能需要 Spamhaus 付费订阅
  - YARAify 数据按 CC0；API 仍按 fair use
  - https://abuse.ch/terms-of-use/
- 说明：内置 key 会进入公开二进制并可被提取；建议用户使用自己的 Auth-Key。

## Microsoft.Data.Sqlite / SQLitePCLRaw / SQLite

- 用途：6.4 起本地文件信誉缓存（`%LOCALAPPDATA%\WinAppGuard\reputation-cache.db`）
- Microsoft.Data.Sqlite：https://github.com/dotnet/efcore ，许可证 MIT
- SQLitePCLRaw：https://github.com/ericsink/SQLitePCL.raw ，许可证 Apache-2.0
- SQLite：https://sqlite.org/ ，Public Domain
- 随包方式：原生 `e_sqlite3.dll` 通过 .NET 单文件发布内置，用户无需安装 SQLite 或数据库服务
- 说明：只使用嵌入式数据库文件，不启动后台服务，不需要管理员安装

## IEEE OUI（厂商前缀表）
- 来源：https://standards-oui.ieee.org/oui/oui.csv（MA-L 公开注册表）
- 随包文件：`oui.csv`
- 用途：局域网设备扫描时离线显示厂商名，不联网查询。
- 数据按原样随包，仅用于 MAC 前缀匹配。

## Npcap

- 官方安装包：`npcap-1.90.exe`
- 许可证：见安装目录 `Npcap-LICENSE.txt`
- Npcap 不由 GPL-2.0 覆盖，仍适用其自身许可。

## 说明

- WinAppGuard 与 OISF、Proofpoint、Emerging Threats、Npcap 的开发方没有隶属或背书关系。
- 规则包和 Suricata 均为本地数据/程序，不会自动联网更新。
- Suricata 解包到 `WinAppGuard\suricata`，不注册独立服务，也不创建桌面快捷方式；
  卸载 WinAppGuard 时会随安装目录一起删除。
- 如需再分发本安装包，请保留本文件及上述许可证文本。
