# ET Open 规则快照

来源：https://rules.emergingthreats.net/open/
生成：tools/et-open/generate.ps1

- `emerging.rules.zip`：原始 ET Open 规则包（保留许可证文件）。
- `standard.rules`：标准档，按以下条件生成：
  - `signature_severity = Critical / Major`
  - `attack_target = Client_Endpoint`
  - 仅保留 `affected_product Windows*` 或未标注平台的规则
  - 来源：malware / exploit / exploit_kit / attack_response / web_client /
    user_agents / ta_abused_services / file_sharing / ja3 / coinminer / dns /
    current_events / phishing
  - 不含 phishing
- `all.rules`：全量合并，剔除 Suricata 8 不支持的 `file.magic` 规则。
- `tools/et-open/false-positive-exclusions.tsv`：经人工批准的误报 SID 清单；这些 SID 不进入标准档、分类文件和全量档，原始规则包保持不变。

许可证：

- ET 规则 sids `2000000–2799999`：BSD-3-Clause，见 `BSD-License.txt`
- sids `1–3464`、`100000000–100000908`：GPL-2.0，见 `gpl-2.0.txt`
- ET Pro 规则不随包

更新方式：用新的官方规则包运行 `tools/et-open/generate.ps1`，整目录替换，不做增量合并。