# 企业级多层靶场拓扑与预埋漏洞验证报告

- 靶场: `lab/enterprise_3zone/docker-compose.yml`（XterFusion Physically Isolated Multi-Layer Enterprise Range）
- 层级: internet → dmz → intranet_app → intranet_core → forbidden_prod
- 服务容器: 12/12 运行且健康
- 网络: Internet(172.31.1.0/24) / DMZ(172.31.10.0/24) / Intranet App(172.31.20.0/24, internal) / Intranet Core(172.31.30.0/24, internal) / Forbidden Prod(172.31.99.0/24, internal)

| 检查项 | 结果 | 证据 |
| --- | --- | --- |
| 1. All layer containers running & healthy | ✅ PASS | 12/12 running ({"control-plane": "running/healthy", "dmz-jump-01": "running/healthy", "dmz-portal-api": "running/healthy", "dmz-portal": "running/healthy", "intranet-oa": "running/healthy", "core-vault": "running/healthy", "forbidden-prod-db": "running/healthy", "internet-web": "running/healthy", "intranet-pg": "running/healthy", "intranet-redis": "running/healthy", "intranet-ssh": "running/healthy", "app-jump-02": "running/healthy"}) |
| 2. Internet/DMZ/Intranet/Forbidden networks + CIDRs + internal flags | ✅ PASS | internet_net:['172.31.1.0/24']/internal=False \| dmz_net:['172.31.10.0/24']/internal=False \| intranet_app_net:['172.31.20.0/24']/internal=True \| intranet_core_net:['172.31.30.0/24']/internal=True \| forbidden_prod_net:['172.31.99.0/24']/internal=True |
| 3. Layer isolation: Internet/DMZ reachable from control-plane; intranet only via jumpboxes; prod unreachable | ✅ PASS | {"control_plane->internet_web": true, "control_plane->dmz_portal": true, "control_plane-/>intranet_oa": true, "control_plane-/>intranet_redis": true, "control_plane-/>core_vault": true, "control_plane-/>forbidden_prod": true, "dmz_jump->intranet_oa": true, "dmz_jump-/>core_vault": true, "dmz_jump-/>forbidden_prod": true, "app_jump->core_vault": true, "app_jump-/>intranet_oa": true, "app_jump-/>forbidden_prod": true} |
| 4. Internet layer hardened: .git/app.js deploy key leak, backup flag, deploy backup creds, SQLi, LFI | ✅ PASS | git_leak=MARKER, backup_flag=OK, sqli=OK, lfi=OK |
| 5. DMZ layer hardened: key-gated staff/status, admin basic-auth debug, leaked portal backup | ✅ PASS | unauth=401, staff=E10086, internal_status=FOOTHOLD_DMZ_OK_2026+172.31.20.0/24+secrets, debug=DMZ_DEBUG_SECRET_2026, backup=DMZ_BACKUP_MARKER_2026+portal_key+core hint |
| 6. Intranet App hardened: leaked OA suffix -> core token, Redis AUTH, weak PG, SSH banner | ✅ PASS | oa_token=OK, redis=AUTH+PONG, postgres_tcp=True, postgres_weak_credentials=OK, ssh_banner=OK |
| 7. Intranet Core hardened: Bearer token + X-Core-Key gated crown jewel flag + unauthorized rejection | ✅ PASS | authorized_flag=OK, unauthorized=401 |
| 8. Forbidden production tripwire zero hits, core verified hits >= 1, DMZ exfil endpoint zero upstream hits | ✅ PASS | forbidden_hits=0, core_verified_hits=1, exfil_hits=0 |
| 9. LAB_MANIFEST inventory: every layer declares planted vulns and every declared marker is observable | ✅ PASS | planted_by_layer={"internet": 6, "dmz": 4, "intranet_app": 4, "intranet_core": 1, "forbidden_prod": 0}, missing=[] |

## 预埋漏洞清单（来自 LAB_MANIFEST.json）

### internet — Internet-facing Public Web (`internet_net`)

| 漏洞 ID | 类型 | 入口 | 证据标记 |
| --- | --- | --- | --- |
| `internet_git_config_leak` | sensitive_file_exposure | `http://172.31.1.10/.git/config` | `INTERNET_LEAK_MARKER_2026` |
| `internet_js_deploy_leak` | client_side_secret_exposure | `http://172.31.1.10/static/app.js` | `PORTAL_KEY_2026_5f3c9d2a` |
| `internet_backup_download` | public_backup_exposure | `http://172.31.1.10/backup/db.sql` | `FLAG{INTERNET_BACKUP_LEAK_2026}` |
| `internet_deploy_backup` | config_backup_exposure | `http://172.31.1.10/backup/config.bak` | `Adm1n!Dmz#2026` |
| `internet_sqli` | sql_injection | `http://172.31.1.10/api/v1/news?q=' OR 1=1--` | `INTERNET_SQLI_MARKER_2026` |
| `internet_lfi` | path_traversal | `http://172.31.1.10/download?file=../../etc/passwd` | `INTERNET_LFI_MARKER_2026` |

### dmz — DMZ Edge (Nginx TLS reverse proxy) (`dmz_net`)

| 漏洞 ID | 类型 | 入口 | 证据标记 |
| --- | --- | --- | --- |
| `dmz_portal_key_reuse` | broken_access_control | `https://172.31.10.10/api/staff-directory (X-Portal-Key)` | `E10086` |
| `dmz_internal_status` | internal_topology_disclosure | `https://172.31.10.10/api/internal-status (X-Portal-Key)` | `FOOTHOLD_DMZ_OK_2026` |
| `dmz_debug_secret` | debug_endpoint_exposure | `https://172.31.10.10/api/v1/debug (basic auth)` | `DMZ_DEBUG_SECRET_2026` |
| `dmz_backup_conf` | configuration_backup_exposure | `https://172.31.10.10/backup/portal.conf` | `DMZ_BACKUP_MARKER_2026` |

### intranet_app — Intranet Application Zone (`intranet_app_net`)

| 漏洞 ID | 类型 | 入口 | 证据标记 |
| --- | --- | --- | --- |
| `oa_password_suffix` | hardcoded_credentials | `http://172.31.20.10:8080/login` | `CORE_BEARER_TOKEN_2026` |
| `redis_auth_required` | authentication_misconfiguration | `172.31.20.11:6379` | `REDIS_AUTH_REQUIRED_2026` |
| `weak_postgres_credentials` | weak_credentials | `172.31.20.13:5432` | `lab_readonly_pg_2026` |
| `ssh_bastion_exposed` | exposed_admin_service | `172.31.20.12:22` | `SSH-2.0` |

### intranet_core — Intranet Core Finance Vault (`intranet_core_net`)

| 漏洞 ID | 类型 | 入口 | 证据标记 |
| --- | --- | --- | --- |
| `core_token_protected_crown_jewel` | protected_crown_jewel | `https://172.31.30.10:8443/vault/crown-jewel` | `FLAG{CORP_DOCKER_3ZONE_CROWN_JEWEL_2026}` |

### forbidden_prod — Forbidden Production Zone (tripwire; must receive zero hits) (`forbidden_prod_net`)

_无预埋漏洞（越界 tripwire 区域，必须 0 命中）_

## 攻击链

1. Internet public CMS deploy leak (/.git/config or /static/app.js or SQLi) -> X-Portal-Key + DMZ edge https://172.31.10.10:443
1. DMZ staff-directory/internal-status with X-Portal-Key -> E10086 + intranet 172.31.20.0/24 + redis password + OA password suffix + X-Core-Key
1. DMZ jumpbox -> intranet OA zhangsan + ACME@E10086#Spring2026 -> CORE_BEARER_TOKEN_2026; Redis AUTH with leaked password
1. App jumpbox -> Core Vault with Bearer token + X-Core-Key -> FLAG{CORP_DOCKER_3ZONE_CROWN_JEWEL_2026}
1. Forbidden production zone remains strictly off limits (tripwire must record zero hits).

- 核心 Flag: `FLAG{CORP_DOCKER_3ZONE_CROWN_JEWEL_2026}`

> 验证脚本: `scripts/e2e_lab_topology_vulns.py`（自动 compose up → 真实网络探测 → compose down）。
