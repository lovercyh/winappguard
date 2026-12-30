# WinAppGuard

**看清谁在联网，两次点击把它拦掉。**

开源简易防火墙 · 基于 WFP · 源码公开，可自行审计与构建

简体中文 · [English](README.en.md)

> 源码与许可证：[github.com/lovercyh/winappguard](https://github.com/lovercyh/winappguard)（GPL-2.0）

WinAppGuard 不让你翻程序列表，而是直接展示**当前正在联网的连接**：从「现在是哪个程序在联网」出发，到「已阻止」结束。

> **当前版本 6.7.3**
>
> - 刷新规则与情报数据：过滤误报后的 ET Open 2026-12-30（标准档 12,608 / 全量档 35,872）、ThreatFox 2026-12-30（53,513 IP / 33,797 域名）、IOC 哈希库 68,559 条、IEEE OUI；移除 ThreatFox 纯 IP 规则与旧逐条规则；Npcap 保持 1.90。
> - 随包 Suricata 升级到 8.0.9，安装/修复支持旧版检测并替换。
> - 构建与验收文档统一使用 PowerShell 7（`pwsh`）执行脚本。
> - 6.7.2 的事件链引擎修复、6.7.1 的策略/统计/诊断修复及 6.7.0 功能继续保留。
> - 6.6.1 的界面修复与默认字体统一保持。
> - 新增事件链：把进程、网络、DNS、告警和阻断串成可解释的攻击链。
> - 新增深色模式和可交互 Windows Toast；深色模式重启后生效。
> - 三条 Story：脚本/宏投递、LOLBin C2、阻止规避；支持标记误报、拦截程序、加入信任和临时阻断。
> - 稳定性修复：局域网运行时字典有上限、画像合并落盘、进程淘汰不再先杀系统进程、DNS TTL 不再受采样影响。
> - 信任设备、IOC 旧库、进程归因和 SQLite 历史全面加固；迁移/损坏不再丢数据。
> - 记录页和 DNS 页各有独立的保留设置：1 / 3 / 7 / 30 天，或「直到 5000 条上限」。
> - 流量累计和「统计自」时间跨重启保留，不再按时间自动删除；5 分钟曲线重启后重新开始。
> - Npcap 缺失时顶部显示安装提示；每页右上角「本页说明」只显示当前页面的用法。
> - 默认只展示和记录，不自动拦截；不修改 Windows 防火墙的其他规则。

[![License: GPL-2.0](https://img.shields.io/badge/License-GPL--2.0-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011%20x64-lightgrey.svg)](#环境要求)
[![Release](https://img.shields.io/github/v/release/lovercyh/winappguard)](https://github.com/lovercyh/winappguard/releases/latest)

![联网连接页](docs/screenshots/01-connections.png)

## 核心功能

- **看连接**：程序、路径、PID、本地/远端地址、端口、状态、协议、签名；支持搜索、排序和按程序汇总。
- **拦程序**：阻止 / 允许，支持永久、30 分钟、2 小时或到下次重启；限时规则自动解除。
- **严格模式**：只放行白名单程序，会话级生效；关闭严格模式、退出或服务停止后自动恢复网络。
- **流量**：Npcap 按网卡统计 TCP/UDP 字节、包数和实时速率；累计值持久化，曲线只保留 5 分钟。
- **记录 / DNS**：记录连接、拦截和域名查询，可离线查看；分页保留设置互不影响。
- **新程序提醒**：记录首次联网的程序，可阻止、加白名单；自动阻止默认关闭。
- **反网络攻击 / IDS**：Suricata + ET Open + ThreatFox 被动检测，只告警，由你手动临时阻断。
- **事件链**：把进程启动、外联、DNS、告警和阻断串成可解释的链；支持标记误报、拦截、信任和临时阻断。
- **局域网 / 配置检测**：ARP、DHCP、IPv6 邻接、DNS 服务器、hosts/代理和名称解析变化告警。
- **诊断与 CLI**：一键诊断包；状态、连接、DNS、规则等只读查询支持 `--json`。

## 边界与隐私

- **不**修改 Windows 防火墙的其他设置，只管理自己的 WFP 子层。
- **默认不自动拦截**；IDS 和反网络攻击只告警，阻断必须手动触发。
- **不**保存数据包、HTTPS 正文或 URL；流量只读 IP/TCP/UDP 头计数，DNS 只记域名。
- **不**新增内核驱动、不自动更新规则、无遥测。
- IP 归属、证书吊销、域名推测、VirusTotal 和 abuse.ch 文件信誉可分别关闭；五处全关后不产生任何网络流量。
- 6.4 起，联网连接页当前可见、本地库未命中的 exe 会自动查询 abuse.ch（只发 SHA256，最多 10 次/分钟）；设置里提供「自动信誉查询」总开关。
- 需要 Windows 10/11 x64 和 Npcap 1.80+；HTTPS 正文始终不可见。

## 安装

从 [Releases](https://github.com/lovercyh/winappguard/releases) 下载：

| 文件 | 用途 |
|---|---|
| `WinAppGuardSetup.exe` | 安装 / 修复（界面和服务已打包） |
| `WinAppGuardUninstall.exe` | 完整卸载 |

双击 Setup 安装，完成后自动启动界面；界面以普通权限运行，改规则时再弹一次 UAC。
安装包未签名，SmartScreen 首次运行会提示「未知发布者」，可用发布说明里的 SHA-256 校验。

## 界面

| 联网连接 | 流量 |
|---|---|
| ![联网连接](docs/screenshots/01-connections.png) | ![流量](docs/screenshots/07-traffic.png) |
| **DNS** | **反网络攻击** |
| ![DNS](docs/screenshots/08-dns.png) | ![反网络攻击](docs/screenshots/15-anti-network-attack.png) |
| **IDS** | **局域网** |
| ![IDS](docs/screenshots/06-ids.png) | ![局域网](docs/screenshots/10-lan.png) |
| **黑名单** | **设置** |
| ![黑名单](docs/screenshots/02-rules.png) | ![设置](docs/screenshots/03-settings.png) |

更多界面截图见 [`docs/screenshots`](docs/screenshots)。

## 环境要求

- Windows 10 / 11 x64
- Npcap 1.80+（安装器随包 1.90，通过官方 GUI 安装）
- 安装与 CLI 写操作需要管理员；运行发布包不需要 .NET
- 从源码构建需要 .NET SDK 10

## 文档与构建

```powershell
git clone https://github.com/lovercyh/winappguard.git
cd winappguard
dotnet build WinAppGuard.sln -c Debug
pwsh -NoProfile -ExecutionPolicy Bypass -File .\build\publish.ps1
```

- [CHANGELOG](CHANGELOG.md) · [安全说明](docs/安全说明.md) · [CLI](docs/5.3-CLI.md) · [验收清单](docs/验收清单.md)
- 构建必须 **0 警告 0 错误**；提交信息用中文，行为改动要配断言。

## 许可证

[GPL-2.0](LICENSE)。
