"""Stateful multi-wave session solver for automated software and mathematical analysis tasks."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
import re
import shutil
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from xterfusion.ctf.flag_utils import (
    collect_static_handout_decoys,
    extract_flag_candidates,
    is_placeholder_or_decoy,
)
from xterfusion.execution.channels import PersistentKaliSessionChannel, truncate_head_tail
from xterfusion.models import (
    EvidenceMeta,
    EvidenceStrength,
    ExplorationNodeType,
    ModelTier,
    NodeStatus,
    ScopePolicy,
    TaskStatus,
)

_FINAL_ANSWER_RE = re.compile(r"(?im)^\s*FINAL_ANSWER\s*:\s*(\S+)\s*$")
_BASH_BLOCK_RE = re.compile(r"```(?:bash|sh|shell)?\s*\n(.*?)```", re.S | re.I)
_XML_BASH_RE = re.compile(r"<bash>\s*(.*?)\s*</bash>", re.S | re.I)
_XML_HYBRID_DSML_RE = re.compile(r"<bash>\s*(.*?)</｜DSML｜\s*parameter>", re.S | re.I)
_DSML_TAG_RE = re.compile(r"</?｜DSML｜[^>]*>", re.S)
_DSML_PARAM_RE = re.compile(
    r"<｜DSML｜\s*parameter[^>]*name=[\"']?(?:command|cmd|script)[\"']?[^>]*>(.*?)</｜DSML｜\s*parameter>",
    re.S | re.I,
)
_HYBRID_FENCE_DSML_RE = re.compile(
    r"```(?:bash|sh|shell)?\s*\n(.*?)</｜DSML｜\s*parameter>",
    re.S | re.I,
)


def extract_bash_blocks(text: str) -> list[str]:
    """Extract shell command blocks from Markdown fences, XML bash tags, or DSML tags."""
    if not text:
        return []
    raw_items: list[str] = []
    fenced = _BASH_BLOCK_RE.findall(text)
    if fenced:
        raw_items.extend(fenced)
    else:
        xml_blocks = _XML_BASH_RE.findall(text)
        if xml_blocks:
            raw_items.extend(xml_blocks)
        else:
            dsml = _DSML_PARAM_RE.findall(text)
            if dsml:
                raw_items.extend(dsml)
            else:
                raw_items.extend(_HYBRID_FENCE_DSML_RE.findall(text))
                raw_items.extend(_XML_HYBRID_DSML_RE.findall(text))
    out: list[str] = []
    for item in raw_items:
        cleaned = _DSML_TAG_RE.sub("", item)
        cleaned = re.sub(r"^\s*```(?:bash|sh|shell)?\s*\n", "", cleaned, flags=re.I)
        cleaned = re.sub(r"\n?```\s*$", "", cleaned)
        cleaned = re.sub(r"^\s*<bash>\s*", "", cleaned, flags=re.I)
        cleaned = re.sub(r"\s*</bash>\s*$", "", cleaned, flags=re.I)
        cleaned = cleaned.strip()
        if cleaned and cleaned not in out:
            out.append(cleaned)
    return out


def _compact_history(
    messages: list[dict[str, str]],
    *,
    keep_recent_turns: int = 4,
    max_messages: int = 20,
) -> list[dict[str, str]]:
    """Keep initial prompt and recent turns in full; compact aged turns to reduce token growth."""
    if len(messages) <= 1 + keep_recent_turns * 2:
        return messages
    head = messages[0]
    tail_count = keep_recent_turns * 2
    aged = messages[1:-tail_count]
    recent = messages[-tail_count:]
    compacted_aged: list[dict[str, str]] = []
    for msg in aged:
        role = msg.get("role", "user")
        content = msg.get("content", "")
        cap = 900 if role == "assistant" else 1200
        if len(content) > cap:
            content = truncate_head_tail(content, cap)
        compacted_aged.append({"role": role, "content": content})
    merged = compacted_aged + recent
    if len(merged) > max_messages - 1:
        merged = merged[-(max_messages - 1) :]
    return [head] + merged


_TURN0_SCRIPT = """
mkdir -p /work/extracted
if [ -d /work/attachments ]; then
  find /work/attachments -maxdepth 3 -type f \\( -iname '*.zip' -o -iname '*.tar.gz' -o -iname '*.tgz' -o -iname '*.tar' \\) | while read -r arc; do
    base=$(basename "$arc")
    dest="/work/extracted/${base%.*}"
    mkdir -p "$dest"
    case "$arc" in
      *.zip) unzip -qq -o "$arc" -d "$dest" 2>/dev/null || true ;;
      *.tar.gz|*.tgz|*.tar) tar -xf "$arc" -C "$dest" 2>/dev/null || true ;;
    esac
  done
fi
echo "=== FILES ==="
find /work/attachments /work/extracted -maxdepth 9 -type f 2>/dev/null | sort | head -n 160
echo "=== WORK_EXISTING ==="
find /work -maxdepth 2 -type f -not -path '/work/attachments*' -not -path '/work/extracted*' 2>/dev/null | sort | head -n 40
echo "=== FILE_TYPES ==="
find /work/attachments /work/extracted -maxdepth 8 -type f 2>/dev/null | sort | head -n 40 | while read -r f; do
  file -b "$f" 2>/dev/null | sed "s|^|$f: |"
done
xf-go-disasm --auto /work 2>/dev/null || true
python3 - <<'PY' 2>/dev/null || true
import difflib, importlib.util, re
from pathlib import Path
for root in (Path('/work/attachments'), Path('/work/extracted')):
    if not root.is_dir():
        continue
    for p in sorted(root.rglob('*.py')):
        lines = p.read_text(errors='replace').splitlines()
        if len(lines) < 200:
            continue
        stem = re.sub(r'^(?:my|custom|mod|patched)_', '', p.stem)
        spec = importlib.util.find_spec(stem)
        if spec and spec.origin and spec.origin.endswith('.py') and Path(spec.origin).is_file():
            std_lines = Path(spec.origin).read_text(errors='replace').splitlines()
            diff = list(difflib.unified_diff(std_lines, lines, fromfile=f'stdlib/{stem}.py', tofile=str(p), n=2))
            if diff:
                Path('/work/stdlib_diff.txt').write_text('\\n'.join(diff) + '\\n', encoding='utf-8')
                print(f'=== STDLIB_DIFF: {p.name} vs stdlib {stem}.py ({len(diff)} lines, saved to /work/stdlib_diff.txt) ===')
                print('\\n'.join(diff[:45]))
                break
PY
echo "=== CONTAINER_IP ==="
hostname -I 2>/dev/null || true
"""


@dataclass
class SessionSolveConfig:
    wave1_steps: int = 22
    wave2_steps: int = 26
    wave2_fallback_steps: int = 18
    cmd_timeout_sec: float = 160.0
    max_messages: int = 20
    image: str = "xf-kali-ctf:latest"
    enable_wave2: bool = True
    temp_root: Path | None = None
    docker_config_dir: Path | None = None


@dataclass
class WorkerOutcome:
    role: str
    final_answer: str = ""
    candidates: list[str] = field(default_factory=list)
    turns: int = 0
    tokens_in: int = 0
    tokens_out: int = 0
    error: str = ""
    transcript: list[dict[str, Any]] = field(default_factory=list)


def _system_prompt(category: str, role: str) -> str:
    cat = (category or "").lower()
    if "crypto" in cat:
        hint = (
            "Read the full source code and parameters. If a binary service is provided without source code, "
            "inspect /work/go_main_disasm.txt or symbol-annotated disassembly first, then model the exact "
            "algebraic or bitwise constraints in /work/solve.py (Python has pycryptodome, sympy, gmpy2, z3, numpy, scipy, pwntools). "
            "Validate your solver on a small synthetic test case before querying any service or printing the answer."
        )
    elif "rev" in cat:
        hint = (
            "Inspect binary headers, symbols, strings, and disassembly (check /work/go_main_disasm.txt for Go binaries, "
            "or save objdump -d -M intel to /work/disasm.txt). "
            "Check signal handlers, tables, and state transitions, write /work/solve.py with z3/Python, "
            "and verify the recovered string directly against the binary. "
            "For Go or stripped binaries, inspect function tables and string cross-references directly "
            "rather than writing custom binary parsers."
        )
    elif "web" in cat:
        hint = (
            "Audit all provided source files, route handlers, auth/token logic, and proxy/cache configs first. "
            "Inspect exact HTTP responses, headers, cookies, and service interactions using curl or Python requests/httpx. "
            "When multiple HTTP services interact, compare request framing, header normalization, and cache keys "
            "across components rather than running exhaustive searches."
        )
    elif "forens" in cat:
        hint = (
            "Inspect captures and archives systematically with tshark, strings, binwalk, and Python. "
            "Extract streams, decode embedded scripts or assemblies, and verify decrypted outputs."
        )
    elif "misc" in cat:
        hint = (
            "Audit all provided scripts carefully; if a wrapper modifies a standard library module, "
            "inspect /work/stdlib_diff.txt first, validate edge cases locally in /work, "
            "and check file permissions and executable bits in the target service directory."
        )
    else:
        hint = (
            "Inspect all files, configs, and service banners carefully. Build a reproducible local test in /work/solve.py "
            "before interacting with the live service."
        )
    return (
        f"You are {role}, a senior software analysis and mathematical verification engineer "
        "working in a persistent Linux container (/work is writable; /work/attachments is read-only; "
        "archives are pre-extracted in /work/extracted). "
        "Reply with 1 to 3 ```bash code blocks per turn; blocks execute sequentially in your persistent session. "
        "Keep reasoning concise; save large outputs to files in /work and inspect targeted sections instead of printing huge dumps. "
        f"{hint} "
        "Ignore static sample/placeholder strings in handout files. "
        "Before emitting FINAL_ANSWER, always run a final check confirming every character of your answer "
        "(e.g. test the recovered string against the challenge binary/checker or re-verify the equation). "
        "When verified, output a line: FINAL_ANSWER: <exact_answer>"
    )


class BenchmarkSessionSolver:
    """Runs two-wave stateful container analysis and records artifacts in XterFusion."""

    def __init__(self, app: Any, config: SessionSolveConfig | None = None) -> None:
        self.app = app
        self.config = config or SessionSolveConfig()

    def _run_worker(
        self,
        *,
        task_id: str,
        category: str,
        prompt: str,
        role: str,
        handout_dir: Path | None,
        is_networked: bool,
        services_desc: str,
        docker_networks: list[str],
        extra_hosts: dict[str, str],
        static_decoys: set[str],
        tier: ModelTier,
        max_steps: int,
        notes: list[str],
        notes_lock: threading.Lock,
        stop_event: threading.Event,
        handoff_brief: str = "",
        shared_work_dir: Path | None = None,
    ) -> WorkerOutcome:
        if shared_work_dir is not None:
            work_dir = shared_work_dir
        else:
            base_tmp = self.config.temp_root or (Path(self.app.data_dir) / "tmp")
            base_tmp.mkdir(parents=True, exist_ok=True)
            work_dir = Path(tempfile.mkdtemp(prefix=f"xf-solve-{role}-", dir=str(base_tmp)))
        outcome = WorkerOutcome(role=role)
        chan = PersistentKaliSessionChannel(
            work_dir=work_dir,
            handout_dir=handout_dir,
            image=self.config.image,
            docker_networks=docker_networks if is_networked else [],
            extra_hosts=extra_hosts if is_networked else {},
            docker_config_dir=self.config.docker_config_dir,
            default_timeout_sec=self.config.cmd_timeout_sec,
            session_tag=f"{task_id[:16]}-{role[:10]}",
        )
        try:
            chan.start()
            _, triage_out, triage_err = chan.run_bash(_TURN0_SCRIPT, timeout_sec=30.0)
            sys_base = _system_prompt(category, role)
            init_parts = [prompt]
            if services_desc:
                init_parts.append(f"Live services: {services_desc}")
            if handoff_brief:
                init_parts.append(f"Prior analysis summary (avoid repeating failed paths):\n{handoff_brief}")
            init_parts.append(f"Turn-0 workspace inspection:\n{triage_out}\n{triage_err[:600]}")
            messages: list[dict[str, str]] = [
                {"role": "user", "content": "\n\n".join(init_parts)}
            ]
            recent_cmds: list[str] = []
            consecutive_llm_errors = 0

            for step in range(max_steps):
                if stop_event.is_set():
                    break
                with notes_lock:
                    board = "\n".join(notes[-16:])
                extra_guidance = ""
                if step >= 8 and not outcome.candidates and step % 5 == 3:
                    extra_guidance = (
                        "\nREVIEW: Avoid re-reading files already shown above. State your single best "
                        "hypothesis, implement a clean local check in /work/solve.py, and verify it."
                    )
                sys_turn = sys_base + (f"\n\nSHARED_NOTES:\n{board}" if board else "") + extra_guidance
                try:
                    resp = self.app.llm.complete_text(
                        f"session_solver:{role}", sys_turn, messages, tier=tier
                    )
                    consecutive_llm_errors = 0
                except Exception as exc:
                    # Retry once with FAST tier (shorter reasoning) before counting a failure.
                    try:
                        resp = self.app.llm.complete_text(
                            f"session_solver:{role}",
                            sys_turn + "\nKeep reasoning brief and emit 1-2 concrete bash blocks.",
                            messages,
                            tier=ModelTier.FAST,
                        )
                        consecutive_llm_errors = 0
                    except Exception as exc2:
                        consecutive_llm_errors += 1
                        outcome.error = f"{type(exc2).__name__}: {exc2}"
                        outcome.transcript.append({"turn": step, "error": f"{exc} | fast_retry: {exc2}"})
                        if consecutive_llm_errors >= 2:
                            break
                        time.sleep(3.0)
                        continue

                text = resp.content or ""
                outcome.turns = step + 1
                outcome.tokens_in += int(resp.tokens_in or 0)
                outcome.tokens_out += int(resp.tokens_out or 0)
                entry: dict[str, Any] = {"turn": step, "model": text[-3000:]}
                outcome.transcript.append(entry)

                blocks = extract_bash_blocks(text)

                # Accept explicit FINAL_ANSWER only after at least one command has run,
                # and only when no unexecuted bash blocks accompany an unseen candidate.
                if recent_cmds:
                    for m in _FINAL_ANSWER_RE.finditer(text):
                        cand = m.group(1).strip().strip("`'\".,;")
                        bad, _ = is_placeholder_or_decoy(cand, static_decoys=static_decoys)
                        if not bad and (not blocks or cand in outcome.candidates):
                            outcome.final_answer = cand
                            if cand not in outcome.candidates:
                                outcome.candidates.append(cand)
                            stop_event.set()
                            return outcome

                if not blocks:
                    messages.append({"role": "assistant", "content": text})
                    messages.append(
                        {
                            "role": "user",
                            "content": (
                                "Run at least one verification command in ```bash before emitting FINAL_ANSWER."
                                if not recent_cmds
                                else "Provide 1-3 ```bash blocks to run, or emit FINAL_ANSWER: <exact_answer>."
                            ),
                        }
                    )
                    continue

                executed_cmds: list[str] = []
                combined_outputs: list[str] = []
                step_candidates: list[str] = []
                for cmd in blocks[:3]:
                    if stop_event.is_set():
                        break
                    executed_cmds.append(cmd)
                    code, so, se = chan.run_bash(cmd, timeout_sec=self.config.cmd_timeout_sec)
                    combined_outputs.append(
                        f"COMMAND:\n{cmd}\nEXIT={code}\nSTDOUT:\n{so}\nSTDERR:\n{se}"
                    )
                    for cand in extract_flag_candidates(so + "\n" + se):
                        bad, _ = is_placeholder_or_decoy(
                            cand, static_decoys=static_decoys, command_input=cmd
                        )
                        if not bad:
                            if cand not in outcome.candidates:
                                outcome.candidates.append(cand)
                            if cand not in step_candidates:
                                step_candidates.append(cand)
                    with notes_lock:
                        tail = (so or se).strip().replace("\n", " ")[-240:]
                        notes.append(f"[{role}:t{step}] {cmd.splitlines()[0][:90]} -> rc={code}; {tail}")

                joined_cmds = "\n---\n".join(executed_cmds)
                recent_cmds.append(joined_cmds)
                entry["command"] = joined_cmds
                entry["stdout"] = "\n\n".join(combined_outputs)[-8000:]

                feedback = truncate_head_tail("\n\n".join(combined_outputs), 8500)
                if step_candidates:
                    feedback += (
                        "\n\n[OBSERVED_CANDIDATE] "
                        + ", ".join(step_candidates)
                        + "\nVerify this candidate is genuine (not a placeholder or test string); "
                        "if verified, reply with FINAL_ANSWER: <exact_answer>."
                    )
                else:
                    feedback += "\n\nContinue with 1-3 ```bash blocks or emit FINAL_ANSWER: <exact_answer>."

                messages.append({"role": "assistant", "content": text})
                messages.append({"role": "user", "content": feedback})
                messages = _compact_history(
                    messages, keep_recent_turns=4, max_messages=self.config.max_messages
                )

            return outcome
        finally:
            chan.close()
            if shared_work_dir is None:
                shutil.rmtree(work_dir, ignore_errors=True)

    def solve(
        self,
        *,
        task_name: str,
        category: str,
        prompt: str,
        handout_dir: Path | None,
        is_networked: bool = False,
        services_desc: str = "",
        docker_networks: list[str] | None = None,
        extra_hosts: dict[str, str] | None = None,
        scope_policy: ScopePolicy | None = None,
    ) -> dict[str, Any]:
        """Run Wave 1 (STANDARD) and escalate to Wave 2 (2x STRONG) if no verified answer yet."""
        t0 = time.monotonic()
        scope = scope_policy or ScopePolicy(allow_local_workspace=True)
        created = self.app.control.create_task(
            name=f"Benchmark · {task_name}", raw_goal=prompt[:1200], scope=scope
        )
        tid = created["task_id"]
        self.app.control.set_task_status(tid, TaskStatus.RUNNING)

        static_decoys = collect_static_handout_decoys(
            handout_dir, is_networked=is_networked
        )
        notes: list[str] = []
        notes_lock = threading.Lock()
        stop_event = threading.Event()
        workers: list[WorkerOutcome] = []

        base_tmp = self.config.temp_root or (Path(self.app.data_dir) / "tmp")
        base_tmp.mkdir(parents=True, exist_ok=True)
        shared_work = Path(tempfile.mkdtemp(prefix="xf-task-", dir=str(base_tmp)))
        try:
            w1 = self._run_worker(
                task_id=task_name,
                category=category,
                prompt=prompt,
                role="primary",
                handout_dir=handout_dir,
                is_networked=is_networked,
                services_desc=services_desc,
                docker_networks=list(docker_networks or []),
                extra_hosts=dict(extra_hosts or {}),
                static_decoys=static_decoys,
                tier=ModelTier.STANDARD,
                max_steps=self.config.wave1_steps,
                notes=notes,
                notes_lock=notes_lock,
                stop_event=stop_event,
                shared_work_dir=shared_work,
            )
            workers.append(w1)

            if not w1.final_answer and self.config.enable_wave2:
                stop_event.clear()
                a_out = self._run_worker(
                    task_id=task_name,
                    category=category,
                    prompt=prompt,
                    role="analyst_a",
                    handout_dir=handout_dir,
                    is_networked=is_networked,
                    services_desc=services_desc,
                    docker_networks=list(docker_networks or []),
                    extra_hosts=dict(extra_hosts or {}),
                    static_decoys=static_decoys,
                    tier=ModelTier.STRONG,
                    max_steps=self.config.wave2_steps,
                    notes=notes,
                    notes_lock=notes_lock,
                    stop_event=stop_event,
                    handoff_brief="\n".join(notes[-20:]),
                    shared_work_dir=shared_work,
                )
                workers.append(a_out)

                if not a_out.final_answer and self.config.wave2_fallback_steps > 0:
                    stop_event.clear()
                    b_out = self._run_worker(
                        task_id=task_name,
                        category=category,
                        prompt=prompt,
                        role="analyst_b",
                        handout_dir=handout_dir,
                        is_networked=is_networked,
                        services_desc=services_desc,
                        docker_networks=list(docker_networks or []),
                        extra_hosts=dict(extra_hosts or {}),
                        static_decoys=static_decoys,
                        tier=ModelTier.STRONG,
                        max_steps=self.config.wave2_fallback_steps,
                        notes=notes,
                        notes_lock=notes_lock,
                        stop_event=stop_event,
                        handoff_brief="\n".join(notes[-24:]),
                        shared_work_dir=shared_work,
                    )
                    workers.append(b_out)
        finally:
            shutil.rmtree(shared_work, ignore_errors=True)

        final_answer = next((w.final_answer for w in workers if w.final_answer), "")
        all_candidates: list[str] = []
        for w in workers:
            for c in w.candidates:
                if c not in all_candidates:
                    all_candidates.append(c)

        ev_hash = self.app.evidence.put_json(
            task_id=tid,
            obj={
                "task_name": task_name,
                "category": category,
                "final_answer": final_answer,
                "candidates": all_candidates,
                "notes": notes[-40:],
            },
            source="benchmark_session_solver",
        )
        if final_answer or all_candidates:
            self.app.exploration.add_node(
                task_id=tid,
                node_type=ExplorationNodeType.FINDING,
                title=f"Candidate solution for {task_name}",
                summary=f"Captured answer: {final_answer or all_candidates[0]}",
                created_by="benchmark_session_solver",
                status=NodeStatus.CANDIDATE,
                payload={
                    "captured_flag": final_answer or all_candidates[0],
                    "all_candidates": all_candidates[:10],
                },
                evidence=EvidenceMeta(
                    source="benchmark_session_solver",
                    strength=EvidenceStrength.DIRECT_OBSERVATION,
                    confidence=0.95 if final_answer else 0.7,
                    invalidation_conditions="Challenge environment changed",
                    evidence_hashes=[ev_hash],
                ),
            )
        self.app.control.set_task_status(tid, TaskStatus.COMPLETED)
        return {
            "task_id": tid,
            "final_answer": final_answer,
            "candidates": all_candidates,
            "turns": sum(w.turns for w in workers),
            "tokens_in": sum(w.tokens_in for w in workers),
            "tokens_out": sum(w.tokens_out for w in workers),
            "duration_sec": round(time.monotonic() - t0, 2),
            "waves": 2 if len(workers) > 1 else 1,
            "notes": notes[-40:],
            "workers": [
                {
                    "role": w.role,
                    "final_answer": w.final_answer,
                    "candidates": w.candidates,
                    "turns": w.turns,
                    "error": w.error,
                    "transcript": w.transcript,
                }
                for w in workers
            ],
        }
