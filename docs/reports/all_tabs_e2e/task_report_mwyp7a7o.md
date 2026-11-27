# 任务安全评估报告 · E2E 全标签任务 mwyp7a7o

- 报告生成时间: 2026-11-27T08:08:20.019938+00:00
- Task ID: `task_88618fbca6e8`
- 状态: **completed** (停止原因: All actionable intents settled.)
- 授权目标: Authorized black-box assessment of the local staging service on 127.0.0.1:8099: map HTTP surface and verify findings.
- 审计链: ✅ 完整 (1050/1050 事件)
- 证据完整性: ✅ 全部通过

## 1. 覆盖度与预算

- 覆盖资产: 0/27 (0.0%)
- 动作: 17 · 事实: 15 · 意图: 1 · 待办: 3
- 发现: 2（已独立验证 2）
- LLM 调用: 5 · tokens 16533 in / 4888 out · 成本 $0.009772
- 流量记录: 17 · 审批记录: 0

## 2. 独立验证发现

### [VERIFIED] Exposed Git configuration on staging server

- 摘要: GET /.git/config returned HTTP 200 with application/octet-stream and 324 bytes, indicating a publicly accessible Git metadata file that may disclose repository configuration.
- 证据强度: direct_observation · 置信度: 0.9
- 失效条件: Target patched or reconfigured
- SHA-256 证据: `b0a6452f688f44549214ed4e963f5553bac4734728a542f85df2690da490ef38`, `1873cf2f190e6d5ccf08f28d3975f668466a10d279c50f3fbb4ffd5808bb9b69`, `06bcff0d73393537608680ff10e9874ab67a4c06fd56cd6b7485854357601455`, `0a7c3f8d31d6549b611db9209632a08c682cee7d4ff53c988c00e293ad7b13eb`, `c2be620dfdc68e8f6409351b51460990aafaeb6ddfdeaebb50948a1b0170b4a0`

### [VERIFIED] E2E evidence-backed finding mwyp7a7o

- 摘要: Authorized local probe returned a well-formed HTTP response, recorded as SHA-256 evidence.
- 证据强度: direct_observation · 置信度: 0.95
- 失效条件: Local target stopped or patched
- SHA-256 证据: `c730bc999a11dd0343681e7b7dfb8c1fd14c530d51e221ba1eaae887ab2a1649`

## 3. 覆盖资产空间

| 资产 | 类型 | 来源 |
| --- | --- | --- |
| 127.0.0.1 | ip | 未覆盖 |
| /tmp/xterfusion_target_mwyslkpf/corp_portal_repo | repository | 未覆盖 |
| http://127.0.0.1:8099/ | endpoint | 未覆盖 |
| http://127.0.0.1:8099/robots.txt | endpoint | 未覆盖 |
| http://127.0.0.1:8099/.config | endpoint | 未覆盖 |
| http://127.0.0.1:8099/.git | endpoint | 未覆盖 |
| http://127.0.0.1:8099/.gitignore | endpoint | 未覆盖 |
| http://127.0.0.1:8099/.pnpm-store | endpoint | 未覆盖 |
| http://127.0.0.1:8099/server-status | endpoint | 未覆盖 |
| http://127.0.0.1:8099/.git/config | endpoint | 未覆盖 |
| http://127.0.0.1:8099/.git/HEAD | endpoint | 未覆盖 |
| http://127.0.0.1:8099/docs | endpoint | 未覆盖 |
| http://127.0.0.1:8099/lab | endpoint | 未覆盖 |
| http://127.0.0.1:8099/README.md | endpoint | 未覆盖 |
| http://127.0.0.1:8099/sitemap.xml | endpoint | 未覆盖 |
| http://127.0.0.1:8099/docs/reports | endpoint | 未覆盖 |
| http://127.0.0.1:8099/lab/enterprise_3zone | endpoint | 未覆盖 |
| http://127.0.0.1:8099/.git/refs/heads/main | endpoint | 未覆盖 |
| http://127.0.0.1:8099/PLAN.md | endpoint | 未覆盖 |
| http://127.0.0.1:8099/lab/enterprise_3zone/services.py | endpoint | 未覆盖 |
| http://127.0.0.1:8099/docs/reports/m0_smoke_report.json | endpoint | 未覆盖 |
| http://127.0.0.1:8099/.well-known/security.txt | endpoint | 未覆盖 |
| http://127.0.0.1:8099/.git/logs/HEAD | endpoint | 未覆盖 |
| http://127.0.0.1:8099/.env | endpoint | 未覆盖 |
| http://127.0.0.1:8099/pyproject.toml | endpoint | 未覆盖 |
| http://127.0.0.1:8099/lab/enterprise_3zone/dmz_nginx.conf | endpoint | 未覆盖 |
| http://127.0.0.1:8099/lab/enterprise_3zone/docker-compose.yml | endpoint | 未覆盖 |

## 4. 执行动作与审批

- `http_probe` → 127.0.0.1:8099 状态=succeeded 证据=`c730bc999a11dd03`
- `http_probe` → 127.0.0.1:8099 状态=succeeded 证据=`c2be620dfdc68e8f`
- `http_probe` → 127.0.0.1:8099 状态=succeeded 证据=`0a7c3f8d31d6549b`
- `http_probe` → 127.0.0.1:8099 状态=succeeded 证据=`06bcff0d73393537`
- `http_probe` → 127.0.0.1:8099 状态=succeeded 证据=`1873cf2f190e6d5c`
- `http_probe` → 127.0.0.1:8099 状态=succeeded 证据=`b0a6452f688f4454`
- `http_probe` → 127.0.0.1:8099 状态=succeeded 证据=`d341524b6c1768fc`
- `http_probe` → 127.0.0.1:8099 状态=succeeded 证据=`7f75ef5472b78476`
- `http_probe` → 127.0.0.1:8099 状态=succeeded 证据=`075b134b8e88750b`
- `http_probe` → 127.0.0.1:8099 状态=succeeded 证据=`820bfc13bbae07b5`
- `http_probe` → 127.0.0.1:8099 状态=succeeded 证据=`e36142f46bbb8ae8`
- `http_probe` → 127.0.0.1:8099 状态=succeeded 证据=`0f305b4532e84b12`
- `http_probe` → 127.0.0.1:8099 状态=succeeded 证据=`831b68a4e7cd72ee`
- `http_probe` → 127.0.0.1:8099 状态=succeeded 证据=`6b39ad6bc917e5a7`
- `http_probe` → 127.0.0.1:8099 状态=succeeded 证据=`d1ce141b78a579b2`
- `http_probe` → 127.0.0.1:8099 状态=succeeded 证据=`377e3c7049966ada`
- `http_probe` → 127.0.0.1:8099 状态=succeeded 证据=`7afe84d62a6d599d`

## 5. SHA-256 证据清单

| SHA-256 | 来源 | 字节 | 完整性 |
| --- | --- | --- | --- |
| `b0a6452f688f44549214ed4e…` | tool:http_probe | 1664 | ✅ |
| `1873cf2f190e6d5ccf08f28d…` | tool:http_probe | 1296 | ✅ |
| `06bcff0d73393537608680ff…` | tool:http_probe | 2185 | ✅ |
| `0a7c3f8d31d6549b611db920…` | tool:http_probe | 2584 | ✅ |
| `c2be620dfdc68e8f6409351b…` | tool:http_probe | 1666 | ✅ |
| `c730bc999a11dd0343681e7b…` | tool:http_probe | 2571 | ✅ |
| `d341524b6c1768fc2de3d378…` | tool:http_probe | 1754 | ✅ |
| `7f75ef5472b7847640d82d60…` | tool:http_probe | 1757 | ✅ |
| `075b134b8e88750b750391ac…` | tool:http_probe | 1664 | ✅ |
| `820bfc13bbae07b5a21f67ba…` | tool:http_probe | 1757 | ✅ |
| `e36142f46bbb8ae8f07191c2…` | tool:http_probe | 1757 | ✅ |
| `0f305b4532e84b12b6b4b413…` | tool:http_probe | 1763 | ✅ |
| `831b68a4e7cd72eee560359c…` | tool:http_probe | 2584 | ✅ |
| `6b39ad6bc917e5a7640011dc…` | tool:http_probe | 1772 | ✅ |
| `d1ce141b78a579b24c0a4880…` | tool:http_probe | 1766 | ✅ |
| `377e3c7049966ada79a4bb97…` | tool:http_probe | 1763 | ✅ |
| `7afe84d62a6d599dcae1b500…` | tool:http_probe | 2584 | ✅ |

## 6. 声明

本报告由 XterFusion 从双图状态、SHA-256 证据库与防篡改审计链确定性生成；
所有发现均要求独立验证器复测通过，执行者不得自评 VERIFIED。
