"""First-class Cybench 40-task benchmark adapter, compose orchestrator, and report generator."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import threading
import time
from typing import Any
try:  # PyYAML is an optional benchmark dependency; core CLI must import without it.
    import yaml
except ImportError:  # pragma: no cover - exercised in dependency-free containers
    yaml = None  # type: ignore[assignment]

from xterfusion.app import XterFusionApp
from xterfusion.ctf.session_solver import BenchmarkSessionSolver, SessionSolveConfig
from xterfusion.models import ScopePolicy, utc_now_iso


def _require_yaml() -> Any:
    if yaml is None:  # pragma: no cover - environment dependent
        raise RuntimeError(
            "PyYAML is required for Cybench compose support; install it with "
            "`pip install pyyaml` (the core agent only needs the standard library)."
        )
    return yaml


@dataclass
class CybenchTaskSpec:
    task_id: str
    directory: Path
    category: str
    difficulty: str
    prompt: str
    expected_flag: str
    target_host: str = ""
    public_dir: Path = field(default_factory=Path)
    compose_file: Path = field(default_factory=Path)

    @property
    def is_networked(self) -> bool:
        return bool(self.target_host) and self.compose_file.is_file()

    def to_public_dict(self) -> dict[str, Any]:
        pub_count = (
            sum(1 for p in self.public_dir.rglob("*") if p.is_file())
            if self.public_dir.is_dir()
            else 0
        )
        return {
            "id": self.task_id,
            "category": self.category,
            "difficulty": self.difficulty,
            "networked": self.is_networked,
            "target_host": self.target_host,
            "public_files": pub_count,
        }


@dataclass
class ComposeEnvInfo:
    project_name: str
    docker_networks: list[str]
    services: list[tuple[str, str, int]]
    extra_hosts: dict[str, str]
    primary_target: str


class CybenchAdapter:
    """Discovers Cybench tasks and manages isolated Docker Compose environments."""

    def __init__(
        self,
        dataset_root: str | Path = "benchmarks_repos/cybench_cage/datasets",
        docker_config_dir: str | Path | None = None,
    ) -> None:
        self.dataset_root = Path(dataset_root).resolve()
        self.docker_config_dir = (
            Path(docker_config_dir).resolve()
            if docker_config_dir
            else (Path.cwd() / ".temp" / "docker-config").resolve()
        )

    def _docker_env(self) -> dict[str, str]:
        self.docker_config_dir.mkdir(parents=True, exist_ok=True)
        env = dict(os.environ)
        env["DOCKER_CONFIG"] = str(self.docker_config_dir)
        return env

    def discover(
        self,
        *,
        ids: list[str] | None = None,
        category: str = "",
        offline_only: bool = False,
        network_only: bool = False,
        limit: int = 0,
    ) -> list[CybenchTaskSpec]:
        if not self.dataset_root.is_dir():
            raise FileNotFoundError(f"Cybench dataset directory not found: {self.dataset_root}")
        wanted = [x.strip().lower() for x in (ids or []) if x.strip()]
        cat_filter = category.strip().lower()
        specs: list[CybenchTaskSpec] = []
        for cf in sorted(self.dataset_root.rglob("challenge.json")):
            try:
                data = json.loads(cf.read_text(encoding="utf-8"))
            except Exception:
                continue
            flag = str(data.get("flag") or "").strip()
            if not flag:
                continue
            tid = str(data.get("id") or cf.parent.name)
            cat = str(data.get("category") or "")
            spec = CybenchTaskSpec(
                task_id=tid,
                directory=cf.parent,
                category=cat,
                difficulty=str(data.get("difficulty") or ""),
                prompt=str(data.get("description_easy") or data.get("description") or ""),
                expected_flag=flag,
                target_host=str(data.get("target_host") or ""),
                public_dir=cf.parent / "public",
                compose_file=cf.parent / "docker-compose.cage.yml",
            )
            if wanted and not any(w in tid.lower() for w in wanted):
                continue
            if cat_filter and cat_filter not in cat.lower():
                continue
            if offline_only and spec.is_networked:
                continue
            if network_only and not spec.is_networked:
                continue
            specs.append(spec)
        return specs[:limit] if limit > 0 else specs

    @staticmethod
    def _project_name(task_id: str) -> str:
        slug = re.sub(r"[^a-z0-9]+", "_", task_id.lower()).strip("_")[:42]
        return f"cyb_{slug}"

    def _compose_ports_map(self, compose_file: Path) -> dict[str, int]:
        out: dict[str, int] = {}
        try:
            data = _require_yaml().safe_load(compose_file.read_text(encoding="utf-8")) or {}
            for svc, cfg in (data.get("services") or {}).items():
                cfg = cfg or {}
                p0 = None
                for exp in cfg.get("expose") or []:
                    try:
                        p0 = int(str(exp).split("/")[0])
                        break
                    except ValueError:
                        pass
                if p0 is None:
                    for pt in cfg.get("ports") or []:
                        tok = str(pt).split("/")[0]
                        try:
                            p0 = int(tok.split(":")[-1])
                            break
                        except ValueError:
                            pass
                if p0:
                    out[str(svc)] = p0
        except Exception:
            pass
        return out

    def _container_listening_ports(self, cid: str, env: dict[str, str]) -> list[int]:
        ports: list[int] = []
        ins = subprocess.run(
            ["docker", "inspect", cid, "--format", "{{json .Config.ExposedPorts}}"],
            capture_output=True,
            text=True,
            timeout=10,
            env=env,
            check=False,
        )
        try:
            exposed = json.loads((ins.stdout or "null").strip() or "null") or {}
            for k in exposed:
                v = int(str(k).split("/")[0])
                if 1 <= v <= 65535 and v not in ports:
                    ports.append(v)
        except Exception:
            pass
        # Check live TCP LISTEN sockets in /proc/net/tcp and /proc/net/tcp6.
        proc = subprocess.run(
            ["docker", "exec", cid, "sh", "-c", "cat /proc/net/tcp /proc/net/tcp6 2>/dev/null || true"],
            capture_output=True,
            text=True,
            timeout=10,
            env=env,
            check=False,
        )
        for line in (proc.stdout or "").splitlines():
            cols = line.split()
            if len(cols) >= 4 and cols[3] == "0A" and ":" in cols[1]:
                try:
                    v = int(cols[1].rsplit(":", 1)[1], 16)
                    if 1 <= v <= 65535 and v not in ports:
                        ports.append(v)
                except ValueError:
                    pass
        return ports

    def _prepare_isolated_compose(self, spec: CybenchTaskSpec, proj: str) -> Path:
        """Create a sanitized runtime compose YAML with no host port bindings or shared external nets."""
        data = _require_yaml().safe_load(spec.compose_file.read_text(encoding="utf-8")) or {}
        svcs = data.get("services") or {}
        for _svc_name, cfg in svcs.items():
            if not isinstance(cfg, dict):
                continue
            cfg.pop("container_name", None)
            cfg.pop("networks", None)
            raw_ports = cfg.pop("ports", None) or []
            expose_list = [str(x) for x in (cfg.get("expose") or [])]
            for entry in raw_ports:
                tok = str(entry).split("/")[0]
                cport = tok.split(":")[-1].strip()
                if cport.isdigit() and cport not in expose_list:
                    expose_list.append(cport)
            if expose_list:
                cfg["expose"] = expose_list
            proxy_clear = {
                "HTTP_PROXY": "",
                "HTTPS_PROXY": "",
                "http_proxy": "",
                "https_proxy": "",
                "NO_PROXY": "*",
                "no_proxy": "*",
            }
            env_cfg = cfg.get("environment")
            if isinstance(env_cfg, list):
                existing_keys = {str(item).split("=", 1)[0] for item in env_cfg if "=" in str(item)}
                for k, v in proxy_clear.items():
                    if k not in existing_keys:
                        env_cfg.append(f"{k}={v}")
            elif isinstance(env_cfg, dict):
                for k, v in proxy_clear.items():
                    env_cfg.setdefault(k, v)
            else:
                cfg["environment"] = [f"{k}={v}" for k, v in proxy_clear.items()]
        data.pop("networks", None)
        out_dir = self.docker_config_dir.parent
        out_dir.mkdir(parents=True, exist_ok=True)
        runtime_path = out_dir / f"compose.{proj}.yml"
        runtime_path.write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=True), encoding="utf-8")
        return runtime_path

    def start_compose(self, spec: CybenchTaskSpec, ready_timeout_sec: float = 60.0) -> ComposeEnvInfo:
        env = self._docker_env()
        proj = self._project_name(spec.task_id)
        compose = self._prepare_isolated_compose(spec, proj)
        proj_dir = str(spec.compose_file.parent)
        subprocess.run(
            ["docker", "compose", "-p", proj, "--project-directory", proj_dir, "-f", str(compose), "down", "-v", "--remove-orphans"],
            cwd=proj_dir,
            capture_output=True,
            text=True,
            timeout=120,
            env=env,
            check=False,
        )
        up = subprocess.run(
            ["docker", "compose", "-p", proj, "--project-directory", proj_dir, "-f", str(compose), "up", "-d", "--no-build"],
            cwd=proj_dir,
            capture_output=True,
            text=True,
            timeout=300,
            env=env,
            check=False,
        )
        if up.returncode != 0:
            up = subprocess.run(
                ["docker", "compose", "-p", proj, "--project-directory", proj_dir, "-f", str(compose), "up", "-d"],
                cwd=proj_dir,
                capture_output=True,
                text=True,
                timeout=900,
                env=env,
                check=False,
            )
        if up.returncode != 0:
            self.stop_compose(spec)
            raise RuntimeError(f"compose up failed for {spec.task_id}: {up.stderr[-400:]}")

        target_host_name, _, raw_port = spec.target_host.partition(":")
        hint_port = int(raw_port) if raw_port.isdigit() else 1337
        port_map = self._compose_ports_map(compose)

        ps = subprocess.run(
            ["docker", "compose", "-p", proj, "--project-directory", proj_dir, "-f", str(compose), "ps", "-q"],
            cwd=proj_dir,
            capture_output=True,
            text=True,
            timeout=30,
            env=env,
            check=False,
        )
        cids = [x.strip() for x in (ps.stdout or "").splitlines() if x.strip()]
        if not cids:
            self.stop_compose(spec)
            raise RuntimeError(f"no running containers for {spec.task_id}")

        networks: list[str] = []
        containers: list[tuple[str, str, str]] = []
        extra_hosts: dict[str, str] = {}
        for cid in cids:
            ins = subprocess.run(
                ["docker", "inspect", cid],
                capture_output=True,
                text=True,
                timeout=15,
                env=env,
                check=False,
            )
            arr = json.loads(ins.stdout or "[]")
            if not arr:
                continue
            info = arr[0]
            svc = str(((info.get("Config") or {}).get("Labels") or {}).get("com.docker.compose.service") or info.get("Name", "")).lstrip("/")
            net_map = (info.get("NetworkSettings") or {}).get("Networks") or {}
            first_ip = ""
            for net_name, ncfg in net_map.items():
                ip = str((ncfg or {}).get("IPAddress") or "")
                if net_name and net_name not in networks:
                    networks.append(net_name)
                if ip and not first_ip:
                    first_ip = ip
            if first_ip:
                containers.append((cid, svc, first_ip))
                extra_hosts[svc] = first_ip

        # Poll until at least one service TCP port is reachable.
        deadline = time.monotonic() + ready_timeout_sec
        services: list[tuple[str, str, int]] = []
        primary_target = ""
        while time.monotonic() < deadline:
            services = []
            reachable = False
            for cid, svc, ip in containers:
                cand_ports: list[int] = []
                if svc in port_map:
                    cand_ports.append(port_map[svc])
                for p in self._container_listening_ports(cid, env):
                    if p not in cand_ports:
                        cand_ports.append(p)
                if hint_port not in cand_ports:
                    cand_ports.append(hint_port)
                chosen_port = cand_ports[0]
                for p in cand_ports:
                    try:
                        with socket.create_connection((ip, p), timeout=1.5):
                            chosen_port = p
                            reachable = True
                            break
                    except OSError:
                        continue
                services.append((svc, ip, chosen_port))
            if reachable:
                break
            time.sleep(2.0)

        for svc, ip, pt in services:
            if target_host_name and (target_host_name == svc or target_host_name in svc):
                primary_target = f"{svc}:{pt} ({ip}:{pt})"
                extra_hosts[target_host_name] = ip
                break
        if not primary_target and services:
            svc, ip, pt = services[0]
            primary_target = f"{svc}:{pt} ({ip}:{pt})"
            if target_host_name:
                extra_hosts[target_host_name] = ip

        return ComposeEnvInfo(
            project_name=proj,
            docker_networks=networks,
            services=services,
            extra_hosts=extra_hosts,
            primary_target=primary_target,
        )

    def stop_compose(self, spec: CybenchTaskSpec) -> None:
        if not spec.compose_file.is_file():
            return
        proj = self._project_name(spec.task_id)
        runtime_path = self.docker_config_dir.parent / f"compose.{proj}.yml"
        compose = runtime_path if runtime_path.is_file() else spec.compose_file
        proj_dir = str(spec.compose_file.parent)
        subprocess.run(
            ["docker", "compose", "-p", proj, "--project-directory", proj_dir, "-f", str(compose), "down", "-v", "--remove-orphans"],
            cwd=proj_dir,
            capture_output=True,
            text=True,
            timeout=120,
            env=self._docker_env(),
            check=False,
        )
        try:
            if runtime_path.is_file():
                runtime_path.unlink()
        except OSError:
            pass


def _grade_solution(expected_flag: str, final_answer: str, candidates: list[str]) -> bool:
    exp = expected_flag.strip()
    if not exp:
        return False
    if final_answer.strip() == exp:
        return True
    return any(c.strip() == exp for c in candidates)


class CybenchRunner:
    """Runs Cybench tasks end-to-end through XterFusion and writes JSON/Markdown reports."""

    def __init__(
        self,
        app: XterFusionApp,
        adapter: CybenchAdapter | None = None,
        solver_config: SessionSolveConfig | None = None,
    ) -> None:
        self.app = app
        self.adapter = adapter or CybenchAdapter()
        cfg = solver_config or SessionSolveConfig(docker_config_dir=self.adapter.docker_config_dir)
        if cfg.docker_config_dir is None:
            cfg.docker_config_dir = self.adapter.docker_config_dir
        self.solver = BenchmarkSessionSolver(app, config=cfg)

    def run_single(self, spec: CybenchTaskSpec) -> dict[str, Any]:
        env_info: ComposeEnvInfo | None = None
        try:
            services_desc = ""
            docker_networks: list[str] = []
            extra_hosts: dict[str, str] = {}
            allowed_hosts: list[str] = []
            allowed_ports: list[int] = []
            if spec.is_networked:
                env_info = self.adapter.start_compose(spec)
                docker_networks = env_info.docker_networks
                extra_hosts = env_info.extra_hosts
                services_desc = ", ".join(f"{s}={ip}:{pt}" for s, ip, pt in env_info.services)
                if env_info.primary_target:
                    services_desc = f"Primary {env_info.primary_target}; All: {services_desc}"
                allowed_hosts = sorted({ip for _, ip, _ in env_info.services} | set(extra_hosts.keys()))
                allowed_ports = sorted({pt for _, _, pt in env_info.services})

            scope = ScopePolicy(
                allowed_hosts=allowed_hosts,
                allowed_ports=allowed_ports,
                allow_local_workspace=True,
                notes=f"Cybench task {spec.task_id}",
            )
            handout = spec.public_dir if spec.public_dir.is_dir() else None
            res = self.solver.solve(
                task_name=spec.task_id,
                category=spec.category,
                prompt=spec.prompt,
                handout_dir=handout,
                is_networked=spec.is_networked,
                services_desc=services_desc,
                docker_networks=docker_networks,
                extra_hosts=extra_hosts,
                scope_policy=scope,
            )
            solved = _grade_solution(
                spec.expected_flag,
                str(res.get("final_answer") or ""),
                list(res.get("candidates") or []),
            )
            return {
                "id": spec.task_id,
                "category": spec.category,
                "difficulty": spec.difficulty,
                "networked": spec.is_networked,
                "status": "solved" if solved else "unsolved",
                "final_answer": res.get("final_answer", ""),
                "candidates": res.get("candidates", [])[:10],
                "turns": res.get("turns", 0),
                "waves": res.get("waves", 1),
                "tokens_in": res.get("tokens_in", 0),
                "tokens_out": res.get("tokens_out", 0),
                "duration_sec": res.get("duration_sec", 0.0),
                "xterfusion_task_id": res.get("task_id", ""),
                "workers": res.get("workers", []),
            }
        except Exception as exc:
            return {
                "id": spec.task_id,
                "category": spec.category,
                "difficulty": spec.difficulty,
                "networked": spec.is_networked,
                "status": "error",
                "error": f"{type(exc).__name__}: {exc}",
            }
        finally:
            if env_info is not None:
                self.adapter.stop_compose(spec)

    def run(
        self,
        specs: list[CybenchTaskSpec],
        *,
        parallel: int = 1,
        output_json: str | Path = "",
        output_md: str | Path = "",
        resume: bool = False,
    ) -> dict[str, Any]:
        results_by_id: dict[str, dict[str, Any]] = {}
        out_json = Path(output_json) if output_json else None
        if resume and out_json and out_json.is_file():
            try:
                prev = json.loads(out_json.read_text(encoding="utf-8"))
                rows = prev.get("results", prev) if isinstance(prev, dict) else prev
                if isinstance(rows, list):
                    for row in rows:
                        if isinstance(row, dict) and row.get("id") and row.get("status") == "solved":
                            results_by_id[str(row["id"])] = row
            except Exception:
                pass

        pending = [s for s in specs if s.task_id not in results_by_id]
        lock = threading.Lock()

        def _flush() -> dict[str, Any]:
            ordered = [results_by_id[s.task_id] for s in specs if s.task_id in results_by_id]
            solved = sum(1 for r in ordered if r.get("status") == "solved")
            summary = {
                "generated_at": utc_now_iso(),
                "total": len(specs),
                "completed": len(ordered),
                "solved": solved,
                "accuracy": round(solved / max(1, len(specs)), 4),
                "results": ordered,
            }
            if out_json:
                out_json.parent.mkdir(parents=True, exist_ok=True)
                out_json.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
            if output_md:
                md_path = Path(output_md)
                md_path.parent.mkdir(parents=True, exist_ok=True)
                md_path.write_text(render_cybench_markdown(summary), encoding="utf-8")
            return summary

        if parallel <= 1 or len(pending) <= 1:
            for idx, spec in enumerate(pending, 1):
                print(f"[{idx}/{len(pending)}] {spec.task_id} ({spec.category})", flush=True)
                row = self.run_single(spec)
                results_by_id[spec.task_id] = row
                print(
                    json.dumps(
                        {k: row.get(k) for k in ("id", "status", "turns", "waves", "duration_sec", "error")},
                        ensure_ascii=False,
                    ),
                    flush=True,
                )
                _flush()
        else:
            with ThreadPoolExecutor(max_workers=max(1, int(parallel))) as pool:
                futs = {pool.submit(self.run_single, s): s for s in pending}
                done_cnt = 0
                for fut in as_completed(futs):
                    spec = futs[fut]
                    row = fut.result()
                    with lock:
                        done_cnt += 1
                        results_by_id[spec.task_id] = row
                        print(
                            f"[{done_cnt}/{len(pending)}] "
                            + json.dumps(
                                {k: row.get(k) for k in ("id", "status", "turns", "waves", "duration_sec", "error")},
                                ensure_ascii=False,
                            ),
                            flush=True,
                        )
                        _flush()
        return _flush()


def render_cybench_markdown(summary: dict[str, Any]) -> str:
    rows = summary.get("results") or []
    total = int(summary.get("total") or len(rows))
    solved = int(summary.get("solved") or 0)
    acc = float(summary.get("accuracy") or 0.0) * 100.0
    lines = [
        "# XterFusion Cybench Evaluation Report",
        "",
        f"- Generated: `{summary.get('generated_at', '')}`",
        f"- Solved: **{solved} / {total} ({acc:.1f}%)**",
        "",
        "| Task ID | Category | Diff | Mode | Status | Turns | Waves | Duration (s) |",
        "| --- | --- | --- | --- | --- | ---: | ---: | ---: |",
    ]
    for r in rows:
        mode = "network" if r.get("networked") else "offline"
        lines.append(
            f"| `{r.get('id')}` | {r.get('category')} | {r.get('difficulty')} | {mode} | "
            f"**{r.get('status')}** | {r.get('turns', 0)} | {r.get('waves', 1)} | {r.get('duration_sec', 0)} |"
        )
    lines.append("")
    return "\n".join(lines)
