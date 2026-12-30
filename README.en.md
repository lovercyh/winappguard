# WinAppGuard

**See what is online. Block it in two clicks.**

Open-source firewall · built on WFP · source available for audit and self-build

[简体中文](README.md) · English

> Source and license: [github.com/lovercyh/winappguard](https://github.com/lovercyh/winappguard) (GPL-2.0)

WinAppGuard does not make you browse a program list. It shows the **connections that are online right now**: start from "which program is online", end at "blocked".

> **Current release: 6.7.1**
>
> - Fixes policy baseline backup, incremental filter application, hidden disabled rules and failure rollback; the rules page is truly read-only while a policy is active.
> - Fixes audit attribution, rule hit statistics accounting and recent-block filtering; recent blocks now include a direction column.
> - Diagnosis now considers protocol/port scope, allow rules and IP rules, and follows the requested language; CLI previews, `--limit` and exit codes are consistent.
> - Adds policy planner, hit-stat, diagnosis and permission-guard tests, plus policy/diagnosis/security documentation.
> - All 6.7.0 diagnosis, policy, hit-statistics, recent-block and CLI commands remain; 6.6.1 UI fixes and the unified default UI font remain included.
> - Incident chains link processes, network flows, DNS, alerts and blocks into an explainable attack story.
> - Dark mode and interactive Windows Toast notifications; dark mode applies after a restart.
> - Three stories: script/macro delivery, LOLBin C2 and block evasion; verdict, block, trust and temporary block actions.
> - Stability fixes: bounded LAN runtime state, batched profile writes, safer process eviction, and DNS TTL now survives traffic sampling.
> - Trusted devices, IOC reloads, process attribution and SQLite history are hardened; migration or corruption no longer drops data.
> - Audit and DNS have independent retention settings: 1/3/7/30 days, or "up to 5000 rows".
> - Traffic totals and the start time survive restarts and are never age-deleted; the 5-minute chart starts over after a service restart.
> - A missing Npcap shows an install banner; the per-page Help button shows only the current page's features and usage.
> - Display and recording only by default; Windows Firewall rules are not modified.

[![License: GPL-2.0](https://img.shields.io/badge/License-GPL--2.0-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011%20x64-lightgrey.svg)](#requirements)
[![Release](https://img.shields.io/github/v/release/lovercyh/winappguard)](https://github.com/lovercyh/winappguard/releases/latest)

![Connections](docs/screenshots/01-connections.png)

## Core features

- **Connections**: program, path, PID, local/remote endpoint, state, protocol and signature; search, sort and group by program.
- **Block a program**: block/allow permanently, for 30 minutes, 2 hours or until next restart; timed rules expire automatically.
- **Strict mode**: only whitelisted programs can connect, session-scoped; turning it off, exiting or stopping the service restores networking.
- **Traffic**: Npcap TCP/UDP bytes, packet counts and live rate per adapter; totals persist, the chart keeps 5 minutes.
- **Audit / DNS**: connections, blocks and DNS queries with independent retention; readable offline.
- **New-program alerts**: first-seen programs, block or whitelist; automatic blocking is off by default.
- **Network attack detection / IDS**: passive Suricata + ET Open + ThreatFox, alert-only with manual temporary blocks.
- **Incident chains**: link process starts, outbound flows, DNS, alerts and blocks into an explainable story; mark false positives, block, trust or temporarily block.
- **LAN / config checks**: ARP, DHCP, IPv6 neighbors, DNS servers, hosts/proxy and name-resolution changes.
- **Diagnostics and CLI**: one-click diagnostic bundle; read-only status/connection/DNS/rule queries with `--json`.

## Boundaries and privacy

- **Does not** modify other Windows Firewall rules; it manages only its own WFP sublayer.
- **No automatic blocking by default**; IDS and network attack detection alert only.
- **No packet payload, HTTPS body or URL storage**; traffic counts IP/TCP/UDP headers, DNS stores domain names only.
- **No kernel driver, no automatic rule updates, no telemetry.**
- IP ownership, certificate revocation, domain guessing, VirusTotal and abuse.ch reputation can be disabled independently; with all five off, the app makes no network requests.
- Since 6.4, visible executables with no local reputation hit are queried automatically against abuse.ch (SHA256 only, at most 10 requests/min); Settings provides a master "automatic reputation queries" switch.
- Requires Windows 10/11 x64 and Npcap 1.80+; HTTPS payloads are never visible.

## Install

Download from [Releases](https://github.com/lovercyh/winappguard/releases):

| File | Purpose |
|---|---|
| `WinAppGuardSetup.exe` | Install / repair (UI and service included) |
| `WinAppGuardUninstall.exe` | Full uninstall |

Run Setup; the UI starts when installation finishes. The UI runs as a normal user and asks for elevation only when rules change.
The installer is not code-signed; SmartScreen may warn about an unknown publisher. Verify the SHA-256 from the release notes if needed.

## Screenshots

| Connections | Traffic |
|---|---|
| ![Connections](docs/screenshots/01-connections.png) | ![Traffic](docs/screenshots/07-traffic.png) |
| **DNS** | **Network attack detection** |
| ![DNS](docs/screenshots/08-dns.png) | ![Network attack detection](docs/screenshots/15-anti-network-attack.png) |
| **IDS** | **LAN** |
| ![IDS](docs/screenshots/06-ids.png) | ![LAN](docs/screenshots/10-lan.png) |
| **Blacklist** | **Settings** |
| ![Blacklist](docs/screenshots/02-rules.png) | ![Settings](docs/screenshots/03-settings.png) |

More screenshots: [`docs/screenshots`](docs/screenshots).

## Requirements

- Windows 10 / 11 x64
- Npcap 1.80+ (1.90 is bundled; installed through the official GUI)
- Administrator for installation and CLI writes; the published build does not require .NET
- .NET SDK 10 to build from source

## Docs and build

```powershell
git clone https://github.com/lovercyh/winappguard.git
cd winappguard
dotnet build WinAppGuard.sln -c Debug
powershell -ExecutionPolicy Bypass -File .\build\publish.ps1
```

- [CHANGELOG](CHANGELOG.md) · [Security notes](docs/安全说明.md) · [CLI](docs/5.3-CLI.md) · [Acceptance checklist](docs/验收清单.md)
- Builds must have **0 warnings and 0 errors**; commit messages are in Chinese and behavior changes need assertions.

## License

[GPL-2.0](LICENSE).
