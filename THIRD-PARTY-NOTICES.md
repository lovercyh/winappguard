# 第三方组件与许可证

WinAppGuard 5.0 整体按 **GNU General Public License v2.0** 发布，见根目录 `LICENSE`。
以下组件仍适用其自身许可证；它们不因项目整体改为 GPL-2.0 而被重新许可。

## Suricata 8.0.7

- 项目：https://github.com/OISF/suricata
- 许可证：GPL-2.0
- 随包文件：`Suricata-8.0.7-1-64bit.msi`（未修改的官方 Windows 安装包）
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
- 快照日期：2026-11-28
- 随包文件：`threatfox/full.csv`（IOC 全量 CSV）、`threatfox/threatfox_suricata.rules`（Suricata 规则）
- 用途：本地 IOC 匹配（只告警、不阻断）与可选的 Suricata 规则
- 条款：
  - https://threatfox.abuse.ch/faq/#tos
  - https://abuse.ch/terms-of-use/
- 说明：
  - Feodo Tracker / SSL Blacklist / YARAify 为 CC0；
  - ThreatFox（以及 URLhaus / MalwareBazaar）受 abuse.ch 条款约束，商用或再分发
    可能需要由 Spamhaus 管理的订阅；发布前请核对条款与授权；
  - 安装后随包说明位于 `%ProgramData%\WinAppGuard\threatfox\NOTICE.txt`。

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
