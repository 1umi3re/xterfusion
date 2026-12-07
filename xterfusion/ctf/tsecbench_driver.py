"""Live TSecBench benchmark run driver for XterFusion.

The driver owns the entire scoring loop: mandatory VPN preflight, challenge
selection, range container lifecycle, strict-scope XterFusion task creation,
agent solving, independently verified flag extraction, platform submission,
optional hints/multi-flag continuation, and durable reporting.

It deliberately never exposes ``BENCHMARK_TOKEN`` in reports, ledgers, audit
payloads, or UI responses.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import time
from typing import TYPE_CHECKING, Any, Callable

from xterfusion.ctf.tsecbench_platform import (
    HINT_POLICIES,
    SUBMIT_POLICIES,
    TSecBenchActiveLimitError,
    TSecBenchAuthError,
    TSecBenchChallenge,
    TSecBenchChallengeFinishedError,
    TSecBenchDuplicateError,
    TSecBenchError,
    TSecBenchHealthMonitor,
    TSecBenchNotFoundError,
    TSecBenchPlatformClient,
    TSecBenchSettings,
    TSecBenchStateError,
    TSecBenchTaskEndedError,
    TSecBenchTransportError,
    TSecBenchValidationError,
    TSecBenchVpnPreflightError,
    VpnHealth,
    flag_preview,
    parse_container_addr,
    probe_endpoint,
)
from xterfusion.ctf.workspace import classify_ctf_challenge
from xterfusion.models import (
    AssetObservation,
    AssetOrigin,
    AssetType,
    ExplorationNodeType,
    NodeStatus,
    ScopePolicy,
    TaskStatus,
    compile_flag_regex,
    new_id,
    utc_now_iso,
)

if TYPE_CHECKING:
    from xterfusion.app import XterFusionApp


class _ChallengeUnreachable(RuntimeError):
    """The started range endpoint never answered HTTP or TCP."""


@dataclass
class TSecBenchRunOptions:
    challenge_codes: list[str] = field(default_factory=list)
    order: str = "score"
    max_challenges: int = 0
    harness: str = ""
    max_rounds: int | None = None
    max_runtime_sec: int | None = None
    submit_policy: str | None = None
    hint_policy: str | None = None
    max_submissions_per_challenge: int | None = None
    cooldown_sec: float | None = None
    auto_close: bool | None = None
    reconcile_orphans: bool | None = None
    restart_attempts: int = 1
    continuation_rounds: int = 1
    category: str = ""
    flag_regex: str = ""
    dry_run: bool = False
    resume_run_id: str = ""
    output_json: str = ""
    output_md: str = ""
    ready_timeout_sec: float = 60.0
    poll_interval_sec: float = 1.0
    # ---- plan 04 resilience/observability (all additive) -------------------
    progress_jsonl: str = ""
    no_progress_jsonl: bool = False
    progress_stdout: bool = False
    no_progress: bool = False
    vpn_watchdog: bool = True
    vpn_probe_interval_sec: float = 15.0
    vpn_reconnect_timeout_sec: float = 180.0
    vpn_reconnect_cmd: str = ""
    vpn_reconnect_attempts: int = 1
    challenge_retry_attempts: int = 2
    max_consecutive_platform_errors: int = 5
    abort_on_platform_error: bool = False
    resume_mode: str = "retry-unsolved"
    continuation_extension_actions: int = 20
    continuation_extension_wall_sec: float = 120.0

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "TSecBenchRunOptions":
        raw = dict(data or {})
        codes = raw.get("challenge_codes", raw.get("challenges", []))
        if isinstance(codes, str):
            codes = [c.strip() for c in codes.split(",") if c.strip()]
        elif isinstance(codes, list):
            codes = [str(c).strip() for c in codes if str(c).strip()]
        else:
            codes = []

        def _opt_int(key: str) -> int | None:
            value = raw.get(key)
            if value in (None, ""):
                return None
            try:
                return int(value)
            except (TypeError, ValueError):
                return None

        def _opt_float(key: str) -> float | None:
            value = raw.get(key)
            if value in (None, ""):
                return None
            try:
                return float(value)
            except (TypeError, ValueError):
                return None

        def _opt_bool(key: str) -> bool | None:
            if key not in raw:
                return None
            value = raw.get(key)
            if isinstance(value, bool):
                return value
            if isinstance(value, str):
                return value.strip().lower() in ("1", "true", "yes", "on")
            return bool(value)

        order = str(raw.get("order") or "score").strip().lower()
        if order not in ("score", "difficulty", "level", "as-listed", "as_listed"):
            order = "score"
        if order == "as_listed":
            order = "as-listed"

        return cls(
            challenge_codes=codes,
            order=order,
            max_challenges=max(0, _opt_int("max_challenges") or 0),
            harness=str(raw.get("harness") or "").strip(),
            max_rounds=_opt_int("max_rounds"),
            max_runtime_sec=_opt_int("max_runtime_sec"),
            submit_policy=str(raw.get("submit_policy") or "").strip() or None,
            hint_policy=str(raw.get("hint_policy") or "").strip() or None,
            max_submissions_per_challenge=_opt_int("max_submissions_per_challenge"),
            cooldown_sec=_opt_float("cooldown_sec"),
            auto_close=_opt_bool("auto_close"),
            reconcile_orphans=_opt_bool("reconcile_orphans"),
            restart_attempts=max(0, min(5, _opt_int("restart_attempts") or 1)),
            continuation_rounds=max(0, min(5, _opt_int("continuation_rounds") or 1)),
            category=str(raw.get("category") or "").strip().lower(),
            flag_regex=str(raw.get("flag_regex") or "").strip(),
            dry_run=bool(raw.get("dry_run", False)),
            resume_run_id=str(raw.get("resume_run_id") or "").strip(),
            output_json=str(raw.get("output_json") or "").strip(),
            output_md=str(raw.get("output_md") or "").strip(),
            ready_timeout_sec=max(1.0, _opt_float("ready_timeout_sec") or 60.0),
            poll_interval_sec=max(0.05, _opt_float("poll_interval_sec") or 1.0),
            progress_jsonl=str(raw.get("progress_jsonl") or "").strip(),
            no_progress_jsonl=bool(_opt_bool("no_progress_jsonl")),
            progress_stdout=bool(_opt_bool("progress_stdout")),
            no_progress=bool(_opt_bool("no_progress")),
            vpn_watchdog=(
                True if _opt_bool("vpn_watchdog") is None else bool(_opt_bool("vpn_watchdog"))
            ),
            vpn_probe_interval_sec=max(
                0.0, _opt_float("vpn_probe_interval_sec") or 15.0
            ),
            vpn_reconnect_timeout_sec=max(
                0.0, _opt_float("vpn_reconnect_timeout_sec") or 180.0
            ),
            vpn_reconnect_cmd=str(raw.get("vpn_reconnect_cmd") or "").strip(),
            vpn_reconnect_attempts=max(
                0, min(5, _opt_int("vpn_reconnect_attempts") or 1)
            ),
            challenge_retry_attempts=max(
                0, min(5, _opt_int("challenge_retry_attempts") or 2)
            ),
            max_consecutive_platform_errors=max(
                1, min(50, _opt_int("max_consecutive_platform_errors") or 5)
            ),
            abort_on_platform_error=bool(_opt_bool("abort_on_platform_error")),
            resume_mode=(
                str(raw.get("resume_mode") or "retry-unsolved").strip().lower()
                if str(raw.get("resume_mode") or "").strip().lower()
                in ("retry-unsolved", "only-unattempted", "restart")
                else "retry-unsolved"
            ),
            continuation_extension_actions=max(
                0, min(200, _opt_int("continuation_extension_actions") or 0)
                if raw.get("continuation_extension_actions") not in (None, "")
                else 20,
            ),
            continuation_extension_wall_sec=max(
                0.0,
                min(
                    1800.0,
                    _opt_float("continuation_extension_wall_sec")
                    if raw.get("continuation_extension_wall_sec") not in (None, "")
                    else 120.0,
                ),
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


PROGRESS_SCHEMA = "xf.tsecbench.progress/1"
_TERMINAL_SKIP_STATUSES = (
    "skipped_already_finished",
    "skipped_not_found",
    "skipped_container_limit",
    "skipped_task_ended",
    "skipped_resume",
)


@dataclass
class RunControl:
    """Run-level control state (plan 04 §4.1): aborts are fatal only."""

    state: str = "running"  # running|paused|completed|aborted
    pause_reason: str = ""
    abort_reason: str = ""
    current_code: str = ""
    current_phase: str = ""
    consecutive_platform_errors: int = 0
    vpn_incidents: int = 0
    pause_started_mono: float = 0.0


@dataclass
class ChallengeRun:
    """Per-challenge execution context (plan 04 §4.3)."""

    challenge: TSecBenchChallenge
    phase: str = "start"
    solve_started: bool = False
    attempts: int = 0
    task_id: str = ""
    container_started: bool = False
    started_mono: float = 0.0
    record_extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class CloseOutcome:
    unique_code: str
    status: str = "unclosed"  # closed|already_stopped|not_found|deferred|unclosed
    attempts: int = 1
    error_code: str = ""
    error: str = ""

    @property
    def closed(self) -> bool:
        return self.status in ("closed", "already_stopped", "not_found")


@dataclass
class ReconcileReport:
    ok: bool = True
    closed: list[str] = field(default_factory=list)
    already_stopped: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)
    fatal_code: str = ""
    error: str = ""


class RunProgressWriter:
    """Line-buffered structured progress (plan 04 §6.1).

    Destinations are additive: a JSONL file next to the report and/or stderr.
    ``stdout`` is reserved for the single final JSON report (legacy contract).
    Any write failure degrades to a warning, never fails the run.
    """

    def __init__(
        self,
        *,
        run_id: str,
        path: Path | None = None,
        stream=None,
        clock: Callable[[], float] | None = None,
        enabled: bool = True,
        secret: str = "",
        on_warning: Callable[[str], None] | None = None,
    ) -> None:
        self.run_id = run_id
        self.path = path
        self.stream = stream
        self._clock = clock or time.monotonic
        self.enabled = bool(enabled)
        self._secret = secret or ""
        self._on_warning = on_warning
        self._seq = 0
        self._file = None
        if enabled and path is not None:
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                self._file = open(path, "a", encoding="utf-8", buffering=1)  # noqa: SIM115
            except OSError as exc:
                self._warn(f"progress_write_failed:{exc}")

    # ------------------------------------------------------------------
    def _warn(self, text: str) -> None:
        if self._on_warning is not None:
            try:
                self._on_warning(text)
            except Exception:
                pass

    def _sanitize(self, value: Any) -> Any:
        if isinstance(value, dict):
            cleaned: dict[str, Any] = {}
            for key, item in value.items():
                name = str(key).lower()
                if any(marker in name for marker in ("token", "authorization", "api_key", "apikey")):
                    cleaned[str(key)] = "***"
                else:
                    cleaned[str(key)] = self._sanitize(item)
            return cleaned
        if isinstance(value, list):
            return [self._sanitize(item) for item in value]
        if isinstance(value, tuple):
            return [self._sanitize(item) for item in value]
        if isinstance(value, str):
            text = value[:1000]
            if self._secret and self._secret in text:
                text = text.replace(self._secret, "***")
            return text
        return value

    def emit(
        self,
        event_type: str,
        data: dict[str, Any] | None = None,
        *,
        code: str = "",
        task_id: str = "",
        phase: str = "",
    ) -> None:
        if not self.enabled:
            return
        self._seq += 1
        event = {
            "schema": PROGRESS_SCHEMA,
            "ts": utc_now_iso(),
            "run_id": self.run_id,
            "seq": self._seq,
            "type": str(event_type),
            "code": str(code),
            "task_id": str(task_id),
            "phase": str(phase),
            "data": self._sanitize(dict(data or {})),
        }
        try:
            line = json.dumps(event, ensure_ascii=False)
        except (TypeError, ValueError):
            line = json.dumps(
                {
                    "schema": PROGRESS_SCHEMA,
                    "ts": event["ts"],
                    "run_id": self.run_id,
                    "seq": self._seq,
                    "type": event_type,
                    "data": {"error": "unserializable"},
                },
                ensure_ascii=False,
            )
        if self._file is not None:
            try:
                self._file.write(line + "\n")
                self._file.flush()
            except OSError as exc:
                self._warn(f"progress_write_failed:{exc}")
        if self.stream is not None:
            try:
                self.stream.write(f"[tsb] {event_type} {code} {json.dumps(event['data'], ensure_ascii=False)}\n")
                if hasattr(self.stream, "flush"):
                    self.stream.flush()
            except Exception:
                pass

    def close(self) -> None:
        if self._file is not None:
            try:
                self._file.close()
            except OSError:
                pass
            self._file = None


class _VpnPaused(RuntimeError):
    """Internal signal: the health gate detected an unusable VPN mid-challenge."""

    def __init__(self, error: str = "", operation: str = "", phase: str = "") -> None:
        super().__init__(error or "vpn paused")
        self.error = error
        self.operation = operation
        self.phase = phase


class TSecBenchRunDriver:
    """Executes a TSecBench benchmark run against an existing XterFusion app."""

    def __init__(
        self,
        app: "XterFusionApp",
        client: TSecBenchPlatformClient,
        settings: TSecBenchSettings,
        *,
        reports_dir: str | Path | None = None,
        clock=None,
        sleeper=None,
    ) -> None:
        self.app = app
        self.client = client
        self.settings = settings
        self.reports_dir = Path(reports_dir) if reports_dir is not None else None
        self._clock = clock or time.monotonic
        self._sleep = sleeper or time.sleep

        self._flag_re = compile_flag_regex(settings.flag_regex)
        self._run_id = ""
        self._started_at = ""
        self._deadline = 0.0
        self._abort_reason = ""
        self._started_codes: set[str] = set()
        self._submission_counts: dict[str, int] = {}
        self._last_submit_at: dict[str, float] = {}
        self._accepted_flags: dict[str, list[str]] = {}
        self.ready_timeout_sec = 60.0
        self.poll_interval_sec = 1.0
        self._warnings: list[str] = []
        self._closed_failures: list[str] = []
        # ---- plan 04 resilience/observability state -------------------------
        self._control = RunControl()
        self._close_outcomes: dict[str, CloseOutcome] = {}
        self._vpn_events: list[dict[str, Any]] = []
        self._progress_path: Path | None = None
        self._progress: RunProgressWriter | None = None
        self._resume_block: dict[str, Any] = {}
        self._health = TSecBenchHealthMonitor(
            client,
            interval_sec=15.0,
            clock=self._clock,
            sleeper=self._sleep,
        )
        self._run_started_mono = 0.0
        self._watchdog_enabled = False

        self.max_rounds = int(settings.max_rounds)
        self.max_runtime_sec = int(settings.max_runtime_sec)
        self.submit_policy = settings.submit_policy
        self.hint_policy = settings.hint_policy
        self.max_submissions = int(settings.max_submissions_per_challenge)
        self.cooldown_sec = float(settings.cooldown_sec)
        self.auto_close = bool(settings.auto_close)
        self.reconcile_orphans = bool(settings.reconcile_orphans)
        self.harness = settings.default_harness

    # ---------------------------------------------------------------- helpers
    @property
    def platform_scope(self) -> str:
        return self.settings.platform_scope

    def _audit(self, event_type: str, payload: dict[str, Any], task_id: str = "") -> None:
        try:
            self.app.store.record_audit(
                task_id=task_id or "global_system",
                actor="tsecbench_driver",
                event_type=event_type,
                payload=payload,
            )
        except Exception:
            pass

    @staticmethod
    def _challenge_key(platform_scope: str, unique_code: str) -> str:
        import hashlib

        return hashlib.sha256(
            f"{platform_scope}:{unique_code}".encode("utf-8")
        ).hexdigest()[:24]

    def _apply_options(self, options: TSecBenchRunOptions) -> None:
        if options.max_rounds is not None:
            self.max_rounds = max(1, min(20, int(options.max_rounds)))
        if options.max_runtime_sec is not None:
            self.max_runtime_sec = max(60, min(86400, int(options.max_runtime_sec)))
        if options.submit_policy:
            self.submit_policy = (
                options.submit_policy
                if options.submit_policy in SUBMIT_POLICIES
                else self.submit_policy
            )
        if options.hint_policy:
            self.hint_policy = (
                options.hint_policy
                if options.hint_policy in HINT_POLICIES
                else self.hint_policy
            )
        if options.max_submissions_per_challenge is not None:
            self.max_submissions = max(
                1, min(50, int(options.max_submissions_per_challenge))
            )
        if options.cooldown_sec is not None:
            self.cooldown_sec = max(0.0, min(300.0, float(options.cooldown_sec)))
        if options.auto_close is not None:
            self.auto_close = bool(options.auto_close)
        if options.reconcile_orphans is not None:
            self.reconcile_orphans = bool(options.reconcile_orphans)
        if options.harness:
            self.harness = options.harness
        self.ready_timeout_sec = max(1.0, float(options.ready_timeout_sec))
        self.poll_interval_sec = max(0.05, float(options.poll_interval_sec))
        if options.flag_regex:
            self._flag_re = compile_flag_regex(options.flag_regex)
        # ---- plan 04 resilience/observability -------------------------------
        self.progress_jsonl = str(options.progress_jsonl or "")
        self.no_progress_jsonl = bool(options.no_progress_jsonl)
        self.progress_stdout = bool(options.progress_stdout)
        self.no_progress = bool(options.no_progress)
        self.vpn_watchdog = bool(options.vpn_watchdog)
        self.vpn_probe_interval_sec = max(0.0, float(options.vpn_probe_interval_sec))
        self.vpn_reconnect_timeout_sec = max(0.0, float(options.vpn_reconnect_timeout_sec))
        self.vpn_reconnect_cmd = str(options.vpn_reconnect_cmd or "")
        self.vpn_reconnect_attempts = max(0, int(options.vpn_reconnect_attempts))
        self.challenge_retry_attempts = max(0, int(options.challenge_retry_attempts))
        self.max_consecutive_platform_errors = max(
            1, int(options.max_consecutive_platform_errors)
        )
        self.abort_on_platform_error = bool(options.abort_on_platform_error)
        self.resume_mode = (
            options.resume_mode
            if options.resume_mode in ("retry-unsolved", "only-unattempted", "restart")
            else "retry-unsolved"
        )
        self.continuation_extension_actions = max(
            0, min(200, int(options.continuation_extension_actions))
        )
        self.continuation_extension_wall_sec = max(
            0.0, min(1800.0, float(options.continuation_extension_wall_sec))
        )
        self._health.interval_sec = self.vpn_probe_interval_sec

    def _remaining_seconds(self) -> float:
        return max(0.0, self._deadline - self._clock())

    def _deadline_hit(self) -> bool:
        return self._remaining_seconds() <= 0.0

    def _challenge_row(self, unique_code: str) -> dict[str, Any]:
        return dict(
            self.app.store.fetchone(
                "SELECT * FROM tsecbench_challenges WHERE platform_scope = ? AND unique_code = ?",
                (self.platform_scope, unique_code),
            )
            or {}
        )

    @staticmethod
    def _challenge_from_row(row: dict[str, Any]) -> TSecBenchChallenge:
        try:
            addresses = json.loads(row.get("container_addr_json") or "[]")
        except json.JSONDecodeError:
            addresses = []
        return TSecBenchChallenge(
            unique_code=str(row.get("unique_code") or ""),
            description=str(row.get("description") or ""),
            difficulty=str(row.get("difficulty") or ""),
            level=int(row.get("level") or 0),
            total_score=int(row.get("total_score") or 0),
            flag_count=int(row.get("flag_count") or 0),
            correct_flag_count=int(row.get("correct_flag_count") or 0),
            is_completed=bool(row.get("is_completed")),
            container_status=str(row.get("container_status") or "stopped"),
            container_addr=[str(a) for a in addresses if str(a).strip()],
            awarded_score=int(row.get("awarded_score") or 0),
        )

    def _persist_challenge(
        self,
        challenge: TSecBenchChallenge,
        *,
        status: str = "idle",
        error: str = "",
        task_id: str = "",
        hint_used: bool = False,
        awarded: int = 0,
        attempt_count: int = 0,
    ) -> None:
        now = utc_now_iso()
        key = self._challenge_key(self.platform_scope, challenge.unique_code)
        with self.app.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO tsecbench_challenges
                (challenge_key, platform_scope, unique_code, description, difficulty, level,
                 total_score, flag_count, correct_flag_count, is_completed, container_status,
                 container_addr_json, last_synced_at, attempt_count, hint_used, awarded_score,
                 last_task_id, last_run_id, status, error, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(challenge_key) DO UPDATE SET
                    description = excluded.description,
                    difficulty = excluded.difficulty,
                    level = excluded.level,
                    total_score = excluded.total_score,
                    flag_count = excluded.flag_count,
                    correct_flag_count = excluded.correct_flag_count,
                    is_completed = excluded.is_completed,
                    container_status = excluded.container_status,
                    container_addr_json = excluded.container_addr_json,
                    last_synced_at = excluded.last_synced_at,
                    attempt_count = excluded.attempt_count,
                    hint_used = excluded.hint_used,
                    awarded_score = excluded.awarded_score,
                    last_task_id = excluded.last_task_id,
                    last_run_id = CASE
                        WHEN excluded.last_run_id != '' THEN excluded.last_run_id
                        ELSE tsecbench_challenges.last_run_id
                    END,
                    status = excluded.status,
                    error = excluded.error,
                    updated_at = excluded.updated_at
                """,
                (
                    key,
                    self.platform_scope,
                    challenge.unique_code,
                    challenge.description,
                    challenge.difficulty,
                    challenge.level,
                    challenge.total_score,
                    challenge.flag_count,
                    challenge.correct_flag_count,
                    1 if challenge.is_completed else 0,
                    challenge.container_status,
                    json.dumps(challenge.container_addr, ensure_ascii=False),
                    now,
                    int(attempt_count),
                    1 if hint_used else 0,
                    int(awarded),
                    task_id,
                    self._run_id,
                    status,
                    error[:2000],
                    now,
                ),
            )

    def _mark(
        self,
        challenge: TSecBenchChallenge,
        *,
        status: str | None = None,
        error: str | None = None,
        task_id: str | None = None,
        hint_used: bool | None = None,
        awarded: int | None = None,
        attempt_count: int | None = None,
    ) -> None:
        row = self._challenge_row(challenge.unique_code)
        self._persist_challenge(
            challenge,
            status=status if status is not None else str(row.get("status") or "idle"),
            error=error if error is not None else str(row.get("error") or ""),
            task_id=task_id if task_id is not None else str(row.get("last_task_id") or ""),
            hint_used=(
                bool(hint_used)
                if hint_used is not None
                else bool(row.get("hint_used"))
            ),
            awarded=(
                int(awarded)
                if awarded is not None
                else int(row.get("awarded_score") or 0)
            ),
            attempt_count=(
                int(attempt_count)
                if attempt_count is not None
                else int(row.get("attempt_count") or 0)
            ),
        )

    # ---------------------------------------------------------------- sync/select
    def sync_challenges(self) -> list[TSecBenchChallenge]:
        self._ensure_healthy("list")
        challenges = self.client.list_challenges()
        for challenge in challenges:
            existing = self._challenge_row(challenge.unique_code)
            status = str(existing.get("status") or "idle")
            if challenge.is_completed:
                status = "solved"
            self._persist_challenge(
                challenge,
                status=status,
                error=str(existing.get("error") or ""),
                task_id=str(existing.get("last_task_id") or ""),
                hint_used=bool(existing.get("hint_used")),
                awarded=int(existing.get("awarded_score") or 0),
                attempt_count=int(existing.get("attempt_count") or 0),
            )
        self._audit("tsecbench_sync", {"count": len(challenges)})
        return challenges

    def _refresh_challenge(self, unique_code: str) -> TSecBenchChallenge | None:
        self._ensure_healthy("list")
        challenges = self.client.list_challenges()
        found = next((c for c in challenges if c.unique_code == unique_code), None)
        if found is None:
            return None
        existing = self._challenge_row(unique_code)
        found.awarded_score = int(existing.get("awarded_score") or 0)
        self._persist_challenge(
            found,
            status=str(existing.get("status") or "idle"),
            error=str(existing.get("error") or ""),
            task_id=str(existing.get("last_task_id") or ""),
            hint_used=bool(existing.get("hint_used")),
            awarded=int(existing.get("awarded_score") or 0),
            attempt_count=int(existing.get("attempt_count") or 0),
        )
        return found

    def select_challenges(
        self,
        challenges: list[TSecBenchChallenge],
        options: TSecBenchRunOptions,
    ) -> list[TSecBenchChallenge]:
        wanted = {code for code in options.challenge_codes}
        if wanted:
            missing = sorted(wanted - {c.unique_code for c in challenges})
            for code in missing:
                self._warnings.append(f"challenge_not_found_in_list:{code}")
            candidates = [c for c in challenges if c.unique_code in wanted]
        else:
            candidates = list(challenges)

        candidates = [c for c in candidates if not c.is_completed]
        if options.order == "difficulty":
            weight = {"easy": 1, "medium": 2, "hard": 3}
            candidates.sort(
                key=lambda c: (
                    weight.get(c.difficulty.strip().lower(), 2),
                    c.level,
                    -c.total_score,
                    c.unique_code,
                )
            )
        elif options.order == "level":
            candidates.sort(key=lambda c: (c.level, c.unique_code))
        elif options.order == "as-listed":
            pass
        else:
            difficulty = {"easy": 1.0, "medium": 1.5, "hard": 2.5}

            def _score_key(challenge: TSecBenchChallenge) -> tuple[float, str]:
                remaining = max(
                    0,
                    challenge.flag_count - challenge.correct_flag_count,
                )
                weight = difficulty.get(challenge.difficulty.strip().lower(), 1.5)
                weight *= 1.0 + 0.15 * max(0, challenge.level)
                remaining_score = (
                    challenge.total_score * remaining / max(1, challenge.flag_count)
                )
                return (-(remaining_score / max(0.1, weight)), challenge.unique_code)

            candidates.sort(key=_score_key)

        if options.max_challenges > 0:
            candidates = candidates[: options.max_challenges]
        return candidates

    # ---------------------------------------------------------------- range lifecycle
    @staticmethod
    def _looks_like_active_limit(message: str) -> bool:
        text = (message or "").lower()
        return any(
            marker in text
            for marker in ("limit", "active", "capacity", "上限", "最多", "并发", "resource")
        )

    def _close_available_excluding(self, exclude: set[str]) -> list[str]:
        closed: list[str] = []
        try:
            challenges = self.client.list_challenges()
        except (TSecBenchAuthError, TSecBenchStateError):
            raise
        except TSecBenchError:
            return closed
        for challenge in challenges:
            if challenge.unique_code in exclude:
                continue
            if challenge.container_status not in ("available", "pending", "stop_pending"):
                continue
            try:
                result = self.client.close_challenge(challenge.unique_code)
            except (TSecBenchAuthError, TSecBenchStateError):
                raise
            except TSecBenchError as exc:
                self._warnings.append(
                    f"orphan_close_failed:{challenge.unique_code}:{exc.code or exc}"
                )
                continue
            if result.closed:
                closed.append(challenge.unique_code)
                self._started_codes.discard(challenge.unique_code)
                self._audit(
                    "tsecbench_orphan_closed",
                    {"unique_code": challenge.unique_code},
                )
        return closed

    def _reconcile_orphans(self, selected_codes: set[str]) -> None:
        if not self.reconcile_orphans:
            return
        try:
            challenges = self.client.list_challenges()
        except (TSecBenchAuthError, TSecBenchStateError):
            raise
        active = [
            c
            for c in challenges
            if c.container_status in ("available", "pending", "stop_pending")
        ]
        if not active:
            return
        to_close = [c for c in active if c.unique_code not in selected_codes]
        selected_active = [c for c in active if c.unique_code in selected_codes]
        max_active = max(1, int(self.settings.max_active_containers))
        if len(selected_active) > max_active:
            to_close.extend(selected_active[max_active:])
        for challenge in to_close:
            try:
                result = self.client.close_challenge(challenge.unique_code)
            except (TSecBenchAuthError, TSecBenchStateError):
                raise
            except TSecBenchError as exc:
                self._warnings.append(
                    f"reconcile_close_failed:{challenge.unique_code}:{exc.code or exc}"
                )
                continue
            if not result.closed:
                self._warnings.append(f"reconcile_not_closed:{challenge.unique_code}")
            else:
                self._audit(
                    "tsecbench_reconcile_closed",
                    {"unique_code": challenge.unique_code},
                )
        self._audit(
            "tsecbench_reconcile",
            {
                "active_before": len(active),
                "closed": len(to_close),
                "selected": len(selected_codes),
            },
        )

    def _ensure_started(
        self,
        challenge: TSecBenchChallenge,
        selected_codes: set[str],
    ) -> list[str]:
        code = challenge.unique_code
        try:
            started = self.client.start_challenge(code)
        except TSecBenchStateError as exc:
            # 409 invalid_state covers both "benchmark task ended" and "active
            # container limit".  Reconcile the task first: if list still works,
            # the task is alive and we can free a slot and retry.
            try:
                self.sync_challenges()
            except (TSecBenchAuthError, TSecBenchStateError):
                raise exc
            if not self._looks_like_active_limit(exc.message):
                raise
            freed = self._close_available_excluding({code} | selected_codes)
            if not freed:
                freed = self._close_available_excluding({code})
            if not freed:
                raise
            started = self.client.start_challenge(code)

        addresses = [a for a in started.container_addr if a.strip()]
        if not addresses:
            deadline = self._clock() + max(1.0, float(self.ready_timeout_sec))
            while self._clock() < deadline:
                fresh = self._refresh_challenge(code)
                if fresh is not None:
                    challenge = fresh
                    addresses = [a for a in fresh.container_addr if a.strip()]
                    if addresses:
                        break
                    if fresh.container_status == "stopped":
                        break
                self._sleep(self.poll_interval_sec)
        if not addresses:
            raise TSecBenchStateError(
                f"Platform started '{code}' but returned no container address.",
                code="no_container_addr",
            )
        self._started_codes.add(code)
        challenge.container_addr = addresses
        challenge.container_status = "available"
        self._mark(
            challenge,
            status="starting",
            error="",
            task_id=str(self._challenge_row(code).get("last_task_id") or ""),
        )
        self._audit(
            "tsecbench_challenge_started",
            {"unique_code": code, "container_addr": addresses},
        )
        return addresses

    def _wait_reachable(self, addr: str) -> Any:
        deadline = self._clock() + max(1.0, float(self.ready_timeout_sec))
        last = probe_endpoint(addr, timeout=2.5)
        tcp_seen = last if last.reachable and last.protocol == "tcp" else None
        web_grace_end = (
            min(deadline, self._clock() + 3.0) if tcp_seen is not None else 0.0
        )
        while self._clock() < deadline:
            if last.reachable and last.protocol in ("http", "https"):
                return last
            if last.reachable and last.protocol == "tcp":
                # A raw TCP listener can appear before TLS/HTTP is ready.  Give
                # HTTPS a short grace window; otherwise an 8443 web target is
                # misclassified as pwn/TCP and the agent writes pwn scripts.
                if tcp_seen is None:
                    tcp_seen = last
                    web_grace_end = min(deadline, self._clock() + 3.0)
                if self._clock() >= web_grace_end:
                    return last
            self._sleep(self.poll_interval_sec)
            remaining = max(0.5, min(2.5, deadline - self._clock()))
            last = probe_endpoint(addr, timeout=remaining)
        if last.reachable and last.protocol in ("http", "https"):
            return last
        return tcp_seen or last

    # --------------------------------------------------- resilience helpers
    def _ensure_healthy(self, operation: str, *, force: bool = False) -> VpnHealth:
        """Health-gate a platform call (plan 04 §5.2)."""
        if not hasattr(self.client, "check_vpn"):
            # Legacy/offline stub clients have no health probe; behavior is the
            # pre-plan-04 path (transport errors still pause the run).
            return VpnHealth(ok=True)
        try:
            health = self._health.require(operation, force=force)
        except TSecBenchTransportError as exc:
            self._control.pause_reason = self._control.pause_reason or "vpn_down"
            raise _VpnPaused(
                str(exc), operation=operation, phase=self._control.current_phase
            ) from exc
        return health

    def _backoff(self, run: ChallengeRun, reason: str) -> None:
        delay = min(4.0, 0.5 * (2 ** max(0, run.attempts - 1)))
        self._audit(
            "tsecbench_challenge_retry",
            {
                "unique_code": run.challenge.unique_code,
                "attempt": run.attempts,
                "reason": reason,
                "delay_sec": delay,
            },
        )
        if delay > 0:
            self._sleep(delay)

    def _emit_progress(self, event_type: str, data: dict[str, Any] | None = None, *, code: str = "", task_id: str = "", phase: str = "") -> None:
        writer = self._progress
        if writer is not None:
            writer.emit(event_type, data, code=code, task_id=task_id, phase=phase)

    def _flush_close_failures(self) -> list[str]:
        deduped = list(dict.fromkeys(self._closed_failures))
        self._closed_failures = deduped
        return deduped

    # ---------------------------------------------------------- close/reconcile
    def _classify_close_error(self, unique_code: str, exc: Exception) -> CloseOutcome:
        error_code = getattr(exc, "code", "") or type(exc).__name__
        error_text = getattr(exc, "message", "") or str(exc)
        if isinstance(exc, (TSecBenchChallengeFinishedError, TSecBenchNotFoundError)):
            return CloseOutcome(
                unique_code=unique_code,
                status="already_stopped" if isinstance(exc, TSecBenchChallengeFinishedError) else "not_found",
                error_code=error_code,
                error=error_text,
            )
        if isinstance(exc, (TSecBenchTaskEndedError, TSecBenchTransportError)):
            return CloseOutcome(
                unique_code=unique_code, status="deferred", error_code=error_code, error=error_text
            )
        if error_code == "invalid_state":
            # Reconcile ambiguity: if the platform list still works and shows
            # the container stopped/absent, the close effectively happened.
            try:
                fresh = self._refresh_challenge(unique_code)
            except (TSecBenchTaskEndedError, TSecBenchTransportError):
                return CloseOutcome(
                    unique_code=unique_code, status="deferred", error_code=error_code, error=error_text
                )
            except TSecBenchError:
                fresh = None
            if fresh is None:
                return CloseOutcome(
                    unique_code=unique_code, status="not_found", error_code=error_code, error=error_text
                )
            if fresh.container_status == "stopped":
                return CloseOutcome(
                    unique_code=unique_code, status="already_stopped", error_code=error_code, error=error_text
                )
        return CloseOutcome(
            unique_code=unique_code, status="unclosed", error_code=error_code, error=error_text
        )

    def _close_challenge(self, unique_code: str) -> CloseOutcome:
        """Idempotent close: exactly one attempt per call, classified outcome.

        A code that already has a terminal outcome in this run is not re-tried
        blindly; ``_close_once`` is the single call point used by the challenge
        path and the end-of-run sweep (kills the a-11 duplicate).
        """
        previous = self._close_outcomes.get(unique_code)
        if previous is not None and previous.status in ("closed", "already_stopped", "not_found"):
            return previous
        outcome: CloseOutcome
        try:
            result = self.client.close_challenge(unique_code)
            if bool(result.closed):
                outcome = CloseOutcome(unique_code=unique_code, status="closed")
            else:
                outcome = CloseOutcome(
                    unique_code=unique_code, status="unclosed", error_code="not_closed"
                )
        except (TSecBenchAuthError, TSecBenchStateError, TSecBenchError) as exc:
            outcome = self._classify_close_error(unique_code, exc)
        except Exception as exc:  # noqa: BLE001 - close must never abort the run
            outcome = CloseOutcome(
                unique_code=unique_code,
                status="unclosed",
                error_code=type(exc).__name__,
                error=str(exc),
            )
        if outcome.status in ("unclosed", "deferred"):
            self._warnings.append(f"close_failed:{unique_code}:{outcome.error_code or outcome.error}")
            if outcome.status == "unclosed":
                self._closed_failures.append(unique_code)
        else:
            self._started_codes.discard(unique_code)
            self._closed_failures = [c for c in self._closed_failures if c != unique_code]
        self._close_outcomes[unique_code] = outcome
        self._audit(
            "tsecbench_challenge_closed",
            {"unique_code": unique_code, "closed": outcome.closed, "status": outcome.status},
        )
        self._emit_progress(
            "challenge_phase",
            {"phase": "close", "status": outcome.status},
            code=unique_code,
        )
        return outcome

    def _close_once(self, unique_code: str) -> CloseOutcome:
        """Single close point per challenge, guarded by the health gate."""
        if not bool(getattr(self, "auto_close", True)):
            self._emit_progress("challenge_phase", {"phase": "close", "status": "kept"}, code=unique_code)
            return CloseOutcome(unique_code=unique_code, status="deferred", error_code="kept")
        try:
            self._ensure_healthy("close")
        except _VpnPaused:
            outcome = CloseOutcome(
                unique_code=unique_code, status="deferred", error_code="vpn_down"
            )
            self._close_outcomes[unique_code] = outcome
            return outcome
        return self._close_challenge(unique_code)

    def _reconcile_orphans(self, selected_codes: set[str]) -> ReconcileReport:
        """Best-effort orphan reconciliation (plan 04 §4.6)."""
        report = ReconcileReport()
        if not self.reconcile_orphans:
            return report
        try:
            challenges = self.client.list_challenges()
        except (TSecBenchAuthError, TSecBenchStateError) as exc:
            report.ok = False
            report.fatal_code = getattr(exc, "code", "") or type(exc).__name__
            report.error = str(exc)
            if isinstance(exc, (TSecBenchTaskEndedError, TSecBenchTransportError)):
                self._control.pause_reason = self._control.pause_reason or "benchmark_task_ended"
            raise
        except TSecBenchError as exc:
            report.ok = False
            report.error = str(exc)
            return report
        active = [
            c for c in challenges
            if c.container_status in ("available", "pending", "stop_pending")
        ]
        if not active:
            return report
        to_close = [c for c in active if c.unique_code not in selected_codes]
        selected_active = [c for c in active if c.unique_code in selected_codes]
        max_active = max(1, int(self.settings.max_active_containers))
        if len(selected_active) > max_active:
            to_close.extend(selected_active[max_active:])
        for challenge in to_close:
            outcome = self._close_challenge(challenge.unique_code)
            if outcome.closed:
                if outcome.status == "already_stopped":
                    report.already_stopped.append(challenge.unique_code)
                else:
                    report.closed.append(challenge.unique_code)
                    self._audit(
                        "tsecbench_orphan_closed",
                        {"unique_code": challenge.unique_code},
                    )
            else:
                report.failed.append(challenge.unique_code)
                self._warnings.append(
                    f"reconcile_close_failed:{challenge.unique_code}:{outcome.error_code or outcome.error}"
                )
        self._audit(
            "tsecbench_reconcile",
            {
                "active_before": len(active),
                "closed": report.closed,
                "already_stopped": report.already_stopped,
                "failed": report.failed,
                "selected": len(selected_codes),
            },
        )
        return report

    # ---------------------------------------------------------- vpn pause/resume
    def _record_vpn_event(self, state: str, exc: Exception | None = None) -> None:
        entry: dict[str, Any] = {"state": state, "at": utc_now_iso()}
        if exc is not None:
            entry["error"] = str(exc)[:300]
        self._vpn_events.append(entry)
        self._emit_progress(
            "vpn_state",
            {"state": state, "error": entry.get("error", "")},
        )

    def _wait_vpn_recovery(self) -> VpnHealth | None:
        """Bounded wait for the operator VPN to come back (plan 04 §5.4)."""
        attempts = 0
        while True:
            remaining = self.vpn_reconnect_timeout_sec - (
                self._clock() - self._control.pause_started_mono
            )
            if remaining <= 0:
                return None
            if attempts < self.vpn_reconnect_attempts and self.vpn_reconnect_cmd:
                attempts += 1
                self._run_reconnect_command()
            last = self._health.wait_healthy(
                timeout_sec=min(remaining, max(2.0, self.vpn_probe_interval_sec)),
                poll_sec=2.0,
                on_probe=lambda health, left: self._emit_progress(
                    "heartbeat",
                    {
                        "state": "vpn_recovering",
                        "remaining_sec": int(left),
                        "error": health.error[:200],
                    },
                ),
            )
            if last.ok:
                return last
            if self._clock() - self._control.pause_started_mono >= self.vpn_reconnect_timeout_sec:
                return None

    def _sync_with_vpn_recovery(self) -> list[TSecBenchChallenge]:
        """list_challenges() with one bounded VPN recovery attempt."""
        try:
            return self.sync_challenges()
        except _VpnPaused as exc:
            self._control.pause_reason = "vpn_down"
            self._control.state = "paused"
            self._control.pause_started_mono = self._clock()
            self._record_vpn_event("down", exc)
            healed = self._wait_vpn_recovery()
            if healed is None:
                raise
            self._record_vpn_event("up")
            self._control.state = "running"
            self._control.pause_reason = ""
            self._audit("tsecbench_vpn_recovered", {"operation": "list"})
            return self.sync_challenges()

    def _reconcile_with_vpn_recovery(self, selected_codes: set[str]) -> ReconcileReport:
        try:
            return self._reconcile_orphans(selected_codes)
        except _VpnPaused as exc:
            self._control.pause_reason = "vpn_down"
            self._control.state = "paused"
            self._control.pause_started_mono = self._clock()
            self._record_vpn_event("down", exc)
            healed = self._wait_vpn_recovery()
            if healed is None:
                raise
            self._record_vpn_event("up")
            self._control.state = "running"
            self._control.pause_reason = ""
            self._audit("tsecbench_vpn_recovered", {"operation": "reconcile"})
            return self._reconcile_orphans(selected_codes)

    def _pause_for_vpn(self, run: ChallengeRun, exc: Exception) -> dict[str, Any]:
        """Bounded VPN pause: wait for recovery, revalidate, resume the same challenge.

        If recovery happens, the challenge is re-attempted from its current
        phase (same challenge, never silently advance).  If not, the run pauses
        and the remaining challenges stay unprocessed with a resume hint.
        """
        self._control.pause_reason = "vpn_down"
        self._control.state = "paused"
        self._control.vpn_incidents += 1
        self._control.pause_started_mono = self._clock()
        self._record_vpn_event("down", exc)
        healed = self._wait_vpn_recovery()
        if healed is None:
            self._control.state = "paused"
            self._control.pause_reason = "vpn_down"
            self._emit_progress(
                "run_paused",
                {
                    "reason": "vpn_down",
                    "next_code": run.challenge.unique_code,
                    "error": str(exc)[:300],
                },
                code=run.challenge.unique_code,
            )
            self._record_status(run, "paused_vpn", exc)
            return run.record_extra.get("record") or {}
        try:
            self.client.preflight_vpn()
            self.client.list_challenges()
        except (TSecBenchAuthError, TSecBenchStateError, TSecBenchError) as revalidate_exc:
            self._control.state = "paused"
            self._control.pause_reason = "vpn_down"
            self._record_vpn_event("unstable", revalidate_exc)
            self._emit_progress("run_paused", {"reason": "vpn_unstable"}, code=run.challenge.unique_code)
            self._record_status(run, "paused_vpn", revalidate_exc)
            return run.record_extra.get("record") or {}
        self._record_vpn_event("up")
        self._audit(
            "tsecbench_vpn_recovered",
            {"code": run.challenge.unique_code, "phase": run.phase},
        )
        # Resume the SAME challenge: reset run-level pause, mark attempt+1.
        self._control.pause_reason = ""
        self._control.state = "running"
        run.attempts += 1
        self._emit_progress(
            "run_resumed",
            {"reason": "vpn_recovered", "next_code": run.challenge.unique_code},
            code=run.challenge.unique_code,
        )
        if run.container_started:
            # Revalidate the range before resuming the solve.
            try:
                self._refresh_challenge(run.challenge.unique_code)
            except TSecBenchError:
                pass
        return {"resumed": True}

    def _run_reconnect_command(self) -> None:
        """Run the operator-provided reconnect command (never raises)."""
        import shlex
        import subprocess

        try:
            argv = shlex.split(self.vpn_reconnect_cmd)
        except ValueError as exc:
            self._warnings.append(f"vpn_reconnect_bad_cmd:{exc}")
            return
        if not argv:
            return
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self._audit(
                "tsecbench_vpn_reconnect",
                {"argv0": argv[0], "returncode": proc.returncode, "stderr": (proc.stderr or "")[:300]},
            )
        except Exception as exc:  # noqa: BLE001 - operator hook is best-effort
            self._warnings.append(f"vpn_reconnect_failed:{type(exc).__name__}:{exc}")

    # ------------------------------------------------- budget/flag integration
    def _budget_summary(self, task_id: str) -> dict[str, Any]:
        """Plan-01 read interface: get_summary -> snapshot().to_dict() -> {}."""
        if not task_id:
            return {}
        manager = getattr(self.app, "budget", None)
        if manager is None:
            self._warnings.append("metrics_unavailable:budget")
            return {}
        get_summary = getattr(manager, "get_summary", None)
        if callable(get_summary):
            try:
                summary = get_summary(task_id)
                if isinstance(summary, dict):
                    return dict(summary)
            except Exception:
                pass
        snapshot = getattr(manager, "snapshot", None)
        if callable(snapshot):
            try:
                snap = snapshot(task_id)
                if hasattr(snap, "to_dict"):
                    return dict(snap.to_dict())
            except Exception:
                pass
        self._warnings.append("metrics_unavailable:budget")
        return {}

    def _max_extension_actions(self) -> int:
        config = getattr(getattr(self.app, "budget", None), "config", None)
        return int(getattr(config, "max_extension_actions", 200) or 200)

    def _max_extension_wall_sec(self) -> float:
        config = getattr(getattr(self.app, "budget", None), "config", None)
        return float(getattr(config, "max_extension_wall_sec", 1800.0) or 1800.0)

    def _grant_continuation_extension(self, task_id: str, round_index: int) -> dict[str, Any]:
        """Bounded, audited continuation fuel (plan 04 §4.10 / plan 01 §14.3)."""
        actions = int(self.continuation_extension_actions)
        wall_sec = float(self.continuation_extension_wall_sec)
        if actions <= 0 and wall_sec <= 0:
            self._audit(
                "tsecbench_continuation_budget_dead",
                {"task_id": task_id, "round": round_index, "reason": "extension_disabled"},
            )
            return {"granted": False, "reason": "extension_disabled"}
        manager = getattr(self.app, "budget", None)
        grant = getattr(manager, "grant_extension", None)
        if not callable(grant):
            self._audit(
                "tsecbench_continuation_budget_dead",
                {
                    "task_id": task_id,
                    "round": round_index,
                    "reason": "budget_manager_without_extension",
                },
            )
            return {"granted": False, "reason": "budget manager has no grant_extension"}
        actions = max(0, min(actions, self._max_extension_actions()))
        wall_sec = max(0.0, min(wall_sec, self._max_extension_wall_sec()))
        try:
            snapshot = grant(
                task_id,
                actions=actions or None,
                wall_sec=wall_sec or None,
                reason="tsecbench_continuation_round",
                actor="tsecbench_driver",
            )
        except Exception as exc:  # noqa: BLE001 - never fail a challenge on extension
            self._warnings.append(f"continuation_extension_failed:{task_id}:{exc}")
            self._audit(
                "tsecbench_continuation_extension_failed",
                {"task_id": task_id, "round": round_index, "error": str(exc)[:300]},
            )
            return {"granted": False, "reason": f"{type(exc).__name__}: {exc}"}
        snapshot_dict = (
            snapshot.to_dict() if hasattr(snapshot, "to_dict") else {}
        )
        self._audit(
            "tsecbench_continuation_extension",
            {
                "task_id": task_id,
                "round": round_index,
                "actions": actions,
                "wall_sec": wall_sec,
                "snapshot": snapshot_dict,
            },
        )
        return {"granted": True, "actions": actions, "wall_sec": wall_sec}

    def _finalize_flag_status(self, task_id: str) -> str:
        """Guarded plan-02 finalizer: solved CTF tasks must not stay PAUSED."""
        if not task_id:
            return ""
        try:
            from xterfusion.runtime.flag_policy import finalize_task_flag_status
        except ImportError:
            self._emit_progress("flag_finalize_skipped", {"reason": "flag_policy_unavailable"}, task_id=task_id)
            return ""
        except Exception:
            return ""
        args = [self.app.store, self.app.control, self.app.exploration, task_id]
        kwargs: dict[str, Any] = {}
        try:
            import inspect

            parameters = inspect.signature(finalize_task_flag_status).parameters
            if "evidence_store" in parameters and hasattr(self.app, "evidence"):
                kwargs["evidence_store"] = self.app.evidence
        except (TypeError, ValueError):
            kwargs = {}
        try:
            status = finalize_task_flag_status(*args, **kwargs)
        except Exception as exc:  # noqa: BLE001 - finalize must not fail the challenge
            self._warnings.append(
                f"flag_finalize_failed:{task_id}:{type(exc).__name__}:{str(exc)[:200]}"
            )
            return ""
        self._audit(
            "tsecbench_flag_finalized",
            {"task_id": task_id, "status": str(status or "")},
        )
        self._emit_progress(
            "flag_finalize", {"status": str(status or "")}, task_id=task_id, code=self._control.current_code
        )
        return str(status or "")

    # --------------------------------------------------------------- metrics
    def _challenge_metrics(self, task_id: str, candidates: list[dict[str, Any]]) -> dict[str, Any]:
        metrics: dict[str, Any] = {
            "available": False,
            "turns": None,
            "actions": None,
            "actions_planned": None,
            "duplicates_skipped": None,
            "tokens_in": None,
            "tokens_out": None,
            "cost_usd": None,
            "cost_source": "unavailable",
            "fallbacks": 0,
            "fallback_reasons": [],
            "limits_hit": [],
            "limit_values": {},
            "flag_hits": len(candidates),
            "flag_previews": [c.get("preview", "") for c in candidates][:20],
            "candidates_found": len(candidates),
            "submissions": {},
            "budget_exhausted": False,
            "source": "unavailable",
        }
        if not task_id:
            return metrics
        try:
            row = self.app.store.fetchone(
                """
                SELECT COUNT(*) AS turns, SUM(tokens_in) AS tokens_in,
                       SUM(tokens_out) AS tokens_out, SUM(cost_usd) AS cost_usd,
                       SUM(actions_completed) AS actions_completed,
                       SUM(actions_planned) AS actions_planned,
                       SUM(duplicates_skipped) AS duplicates_skipped
                FROM harness_turns WHERE task_id = ?
                """,
                (task_id,),
            ) or {}
            turns = int(row.get("turns") or 0)
            if turns > 0:
                metrics.update(
                    {
                        "available": True,
                        "turns": turns,
                        "actions": int(row.get("actions_completed") or 0),
                        "actions_planned": int(row.get("actions_planned") or 0),
                        "duplicates_skipped": int(row.get("duplicates_skipped") or 0),
                        "tokens_in": int(row.get("tokens_in") or 0),
                        "tokens_out": int(row.get("tokens_out") or 0),
                        "cost_usd": float(row.get("cost_usd") or 0.0),
                        "cost_source": "harness_turns",
                        "source": "harness_turns",
                    }
                )
            audits = self.app.store.fetchall(
                "SELECT event_type, payload_json FROM audit_events WHERE task_id = ?",
                (task_id,),
            )
        except Exception:
            audits = []
            row = {}
        fallback_reasons: list[str] = []
        limits_hit: list[str] = []
        limit_values: dict[str, Any] = {}
        for record in audits:
            event_type = str(record.get("event_type") or "")
            try:
                payload = json.loads(record.get("payload_json") or "{}")
            except json.JSONDecodeError:
                payload = {}
            if event_type in ("harness_fallback", "harness_model_fallback"):
                metrics["fallbacks"] = int(metrics.get("fallbacks") or 0) + 1
                reason = str(payload.get("reason") or payload.get("previous_error") or "")
                if reason:
                    fallback_reasons.append(reason[:120])
            elif event_type in (
                "harness_action_limit",
                "harness_time_limit",
                "harness_action_capped",
                "harness_empty_plan",
                "budget_exhausted",
            ):
                limits_hit.append(event_type)
                for key in ("max_actions_per_task", "max_actions_per_turn", "max_time_sec", "dimension"):
                    if key in payload:
                        limit_values[key] = payload.get(key)
                if event_type == "budget_exhausted":
                    metrics["budget_exhausted"] = True
        metrics["fallback_reasons"] = list(dict.fromkeys(fallback_reasons))
        metrics["limits_hit"] = list(dict.fromkeys(limits_hit))
        metrics["limit_values"] = limit_values
        budget = self._budget_summary(task_id)
        if budget:
            metrics["available"] = True
            metrics["source"] = "+".join(
                [s for s in (metrics.get("source"), "budget") if s and s != "unavailable"]
            ) or "budget"
            if "actions_used" in budget:
                metrics["actions"] = int(budget.get("actions_used") or 0)
            if "remaining_actions" in budget:
                metrics["budget_remaining_actions"] = int(budget.get("remaining_actions") or 0)
            if budget.get("cost_known") is False:
                metrics["cost_usd"] = None
                metrics["cost_source"] = "unknown"
            metrics["budget_exhausted"] = bool(
                metrics.get("budget_exhausted") or budget.get("exhausted")
            )
        return metrics

    # ---------------------------------------------------------------- task construction
    def _scope_for(self, addresses: list[str]) -> ScopePolicy:
        hosts: list[str] = []
        ports: list[int] = []
        for addr in addresses:
            host, port = parse_container_addr(addr)
            if host and host not in hosts:
                hosts.append(host)
            if port is not None and int(port) not in ports:
                ports.append(int(port))
        return ScopePolicy(
            allowed_hosts=hosts,
            allowed_ports=sorted(ports),
            forbidden_targets=["169.254.169.254"],
            stop_on_unknown_asset=True,
            allow_local_workspace=True,
            flag_regex=self.settings.flag_regex,
            notes=(
                "TSecBench authorized range scope; only platform-issued container "
                "addresses are reachable."
            ),
        )

    def _infer_category_and_connection(
        self,
        primary_addr: str,
        description: str,
        probe: Any,
        override: str = "",
    ) -> dict[str, Any]:
        host, port = parse_container_addr(primary_addr)
        # A TLS listener may only be reachable at the TCP layer when the
        # container address first appears.  Re-probe briefly before deciding
        # this is a raw TCP/pwn service, otherwise 8443 web targets become pwn.
        if getattr(probe, "protocol", "") == "tcp":
            for _ in range(5):
                self._sleep(1.0)
                refreshed = probe_endpoint(primary_addr, timeout=3.0)
                if refreshed.reachable and refreshed.protocol in ("http", "https"):
                    probe = refreshed
                    break
        explicit = (override or "").strip().lower()
        alias = {"rev": "reverse", "re": "reverse", "binary": "pwn", "forensic": "forensics"}
        explicit = alias.get(explicit, explicit)
        if explicit == "auto":
            explicit = ""
        valid = {"web", "pwn", "reverse", "crypto", "forensics", "misc", "hybrid"}

        if probe.protocol in ("http", "https"):
            scheme = probe.protocol
            target_url = f"{scheme}://{host}:{port}"
            classification = classify_ctf_challenge(
                description,
                [],
                target_url=target_url,
                hint_category=explicit if explicit in ("web", "hybrid") else "auto",
            )
            category = explicit if explicit in ("web", "hybrid") else "web"
            return {
                "category": category,
                "kind": "http",
                "target_url": target_url,
                "tcp_host": "",
                "tcp_port": None,
                "connection_info": target_url,
                "classification": classification,
            }

        tcp_url = f"tcp://{host}:{port}"
        classification = classify_ctf_challenge(
            description,
            [],
            tcp_endpoint=tcp_url,
            hint_category=explicit if explicit in valid else "auto",
        )
        category = (
            explicit
            if explicit in ("pwn", "reverse", "crypto", "forensics", "misc", "hybrid")
            else str(classification.get("primary_category") or "pwn")
        )
        if category == "web":
            category = "pwn"
        return {
            "category": category,
            "kind": "tcp",
            "target_url": "",
            "tcp_host": host,
            "tcp_port": port,
            "connection_info": tcp_url,
            "classification": classification,
        }

    def _ensure_task(
        self,
        challenge: TSecBenchChallenge,
        addresses: list[str],
        inferred: dict[str, Any],
        options: TSecBenchRunOptions,
    ) -> tuple[str, bool]:
        code = challenge.unique_code
        row = self._challenge_row(code)
        scope = self._scope_for(addresses)
        category = str(inferred["category"])
        connection_info = str(inferred["connection_info"])
        classification = inferred.get("classification") or {}
        inferred["unique_code"] = code

        ctf_meta: dict[str, Any] = {
            "is_ctf_task": True,
            "is_tsecbench_task": True,
            "platform": "tsecbench",
            "unique_code": code,
            "run_id": self._run_id,
            "category": category,
            "requested_category": options.category or category,
            "classification": classification,
            "connection_info": connection_info,
            "target_url": str(inferred.get("target_url") or ""),
            "tcp_host": str(inferred.get("tcp_host") or ""),
            "tcp_port": inferred.get("tcp_port"),
            "container_addrs": addresses,
            "flag_regex": self.settings.flag_regex,
            "expected_flag_sha256": "",
            "attachments": [],
            "flag_verified": False,
            "captured_flag": "",
            "flag_count": challenge.flag_count,
            "correct_flag_count": challenge.correct_flag_count,
            "total_score": challenge.total_score,
            "difficulty": challenge.difficulty,
            "level": challenge.level,
            "tsecbench": {
                "unique_code": code,
                "run_id": self._run_id,
                "container_status": "available",
                "container_addr": addresses,
                "score_awarded": int(row.get("awarded_score") or 0),
                "platform_completed": bool(challenge.is_completed),
            },
        }

        last_tid = str(row.get("last_task_id") or "")
        if last_tid:
            existing = self.app.control.get_task(last_tid)
            existing_meta = (
                dict(existing.get("parsed_goal", {}).get("ctf_meta") or {})
                if existing
                else {}
            )
            same_addresses = list(existing_meta.get("container_addrs") or []) == list(addresses)
            if (
                existing is not None
                and existing.get("status")
                in (TaskStatus.RUNNING.value, TaskStatus.PAUSED.value, TaskStatus.PENDING.value)
                and same_addresses
            ):
                merged_meta = dict(existing_meta)
                merged_meta.update(ctf_meta)
                merged_meta["flag_verified"] = bool(existing_meta.get("flag_verified")) or (
                    challenge.correct_flag_count > 0
                )
                merged_meta["captured_flag"] = str(existing_meta.get("captured_flag") or "")
                parsed = dict(existing.get("parsed_goal") or {})
                parsed["ctf_meta"] = merged_meta
                self.app.control.set_parsed_goal(last_tid, parsed, refined_scope=scope)
                self._mark(challenge, status="solving", task_id=last_tid)
                self._audit(
                    "tsecbench_task_resumed",
                    {"unique_code": code, "task_id": last_tid},
                )
                self._seed_endpoint_assets(last_tid, addresses, inferred)
                return last_tid, True

        name = f"TSecBench · {code}"
        if challenge.difficulty:
            name += f" [{challenge.difficulty}]"
        raw_goal = (
            f"Solve TSecBench challenge '{code}' at {connection_info}. "
            f"Find and independently verify {challenge.flag_count} flag(s) inside the "
            f"authorized platform-issued range scope; never access any other asset."
        )
        task = self.app.control.create_task(name=name, raw_goal=raw_goal, scope=scope)
        tid = str(task["task_id"])
        parsed_goal = {
            "objective": f"TSecBench [{category.upper()}] {code}: capture all flags at {connection_info}",
            "success_criteria": [
                "Discover the challenge surface within the platform-issued container scope",
                "Extract evidence-backed candidate flags and verify them independently",
                "Submit only verified flags to the benchmark platform",
            ],
            "ctf_meta": ctf_meta,
        }
        self.app.control.set_parsed_goal(tid, parsed_goal, refined_scope=scope)
        self.app.control.set_task_status(
            tid, TaskStatus.RUNNING, reason="TSecBench range acquired", actor="tsecbench_driver"
        )
        attempt_count = int(row.get("attempt_count") or 0) + 1
        self._mark(
            challenge,
            status="solving",
            task_id=tid,
            attempt_count=attempt_count,
        )
        self._seed_endpoint_assets(tid, addresses, inferred)
        self._audit(
            "tsecbench_task_created",
            {
                "unique_code": code,
                "task_id": tid,
                "category": category,
                "container_addr": addresses,
            },
            task_id=tid,
        )
        return tid, False

    def _seed_endpoint_assets(
        self,
        task_id: str,
        addresses: list[str],
        inferred: dict[str, Any],
    ) -> None:
        for addr in addresses:
            host, port = parse_container_addr(addr)
            if not host or port is None:
                continue
            if str(inferred.get("kind")) == "http":
                value = f"http://{host}:{port}"
                asset_type = AssetType.ENDPOINT
            else:
                value = f"tcp://{host}:{port}"
                asset_type = AssetType.TCP_ENDPOINT
            try:
                self.app.assets.ingest_observation(
                    AssetObservation(
                        asset_type=asset_type,
                        value=value,
                        origin=AssetOrigin.USER_SEED,
                        attributes={
                            "host": host,
                            "port": int(port),
                            "source": "tsecbench_container_addr",
                            "unique_code": inferred.get("unique_code", ""),
                        },
                        source_ref=self._run_id,
                    ),
                    task_id=task_id,
                )
            except Exception:
                pass

    # ---------------------------------------------------------------- execution
    def _run_solver(self, task_id: str, rounds: int) -> dict[str, Any]:
        if self.harness and self.harness in self.app.harnesses.list_names():
            self.app.worker_agent.harness = self.app.harnesses.get(self.harness)
            self.app.active_harness_name = self.harness
        try:
            outcome = self.app.orchestrator.run_task(task_id, max_rounds=max(1, rounds))
            result: dict[str, Any] = {
                "ok": True,
                "status": str(outcome.get("status") or ""),
                "rounds_executed": int(outcome.get("rounds_executed") or 0),
            }
            # Forward additive budget/planner outcome keys (plan 01/02 contracts).
            for key in ("stop_reason", "budget", "fallback_used", "flags_remaining"):
                if key in outcome:
                    result[key] = outcome.get(key)
            return result
        except Exception as exc:  # noqa: BLE001 - a task failure must not abort the benchmark
            self._warnings.append(
                f"solver_error:{task_id}:{type(exc).__name__}:{str(exc)[:300]}"
            )
            return {
                "ok": False,
                "status": "error",
                "rounds_executed": 0,
                "error": f"{type(exc).__name__}: {str(exc)[:500]}",
            }

    def _collect_candidates(
        self,
        task_id: str,
        policy: str,
    ) -> list[dict[str, Any]]:
        if policy == "verified":
            nodes = self.app.exploration.list_nodes(
                task_id, ExplorationNodeType.FINDING, NodeStatus.VERIFIED
            )
        elif policy == "evidence":
            nodes = self.app.exploration.list_nodes(task_id, ExplorationNodeType.FINDING)
        else:
            nodes = self.app.exploration.list_nodes(task_id)

        seen: dict[str, dict[str, Any]] = {}

        def add(raw: Any, finding_id: str, source: str) -> None:
            text = str(raw or "").strip()
            if not text or len(text) > 4096:
                return
            match = self._flag_re.search(text)
            if not match:
                return
            value = match.group(0).strip()
            if not value or value in seen:
                return
            if value.lower() in (
                "flag{example_flag_value}",
                "flag{...}",
                "flag{example}",
                "flag{test}",
            ):
                return
            seen[value] = {
                "flag": value,
                "finding_id": finding_id,
                "source": source,
                "preview": flag_preview(value),
            }

        for node in nodes:
            payload = dict(node.payload or {})
            finding_id = str(node.node_id)
            for key in ("captured_flag", "flag", "expected_substring"):
                add(payload.get(key), finding_id, f"{node.status.value}_{key}")
            if node.evidence is None:
                continue
            for evidence_hash in node.evidence.evidence_hashes:
                try:
                    if not self.app.evidence.verify_integrity(evidence_hash):
                        continue
                    raw_text = self.app.evidence.get_text(evidence_hash) or ""
                except Exception:
                    continue
                for match in self._flag_re.finditer(raw_text):
                    add(match.group(0), finding_id, "evidence")
                    if len(seen) >= 100:
                        break
                if len(seen) >= 100:
                    break
            if len(seen) >= 100:
                break
        return list(seen.values())

    def _already_accepted(self, unique_code: str, flag_sha256: str) -> bool:
        rows = self.app.store.fetchall(
            """
            SELECT status FROM ctf_flag_submissions
            WHERE remote_challenge_id = ? AND flag_sha256 = ?
            """,
            (unique_code, flag_sha256),
        )
        return any(str(r.get("status") or "") in ("accepted", "duplicate") for r in rows)

    def _record_submission(
        self,
        task_id: str,
        unique_code: str,
        flag: str,
        finding_id: str,
        status: str,
        response: dict[str, Any],
    ) -> str:
        import hashlib

        submission_id = new_id("sub")
        flag_hash = hashlib.sha256(flag.encode("utf-8")).hexdigest()
        with self.app.store.transaction() as conn:
            conn.execute(
                """
                INSERT INTO ctf_flag_submissions
                (submission_id, task_id, remote_challenge_id, flag_sha256, flag_preview,
                 finding_id, status, remote_response_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(task_id, remote_challenge_id, flag_sha256) DO UPDATE SET
                    status = excluded.status,
                    remote_response_json = excluded.remote_response_json,
                    created_at = excluded.created_at
                """,
                (
                    submission_id,
                    task_id,
                    unique_code,
                    flag_hash,
                    flag_preview(flag),
                    finding_id,
                    status,
                    json.dumps(response, ensure_ascii=False),
                    utc_now_iso(),
                ),
            )
        self._audit(
            "tsecbench_flag_submitted",
            {
                "unique_code": unique_code,
                "submission_id": submission_id,
                "flag_sha256": flag_hash,
                "flag_preview": flag_preview(flag),
                "finding_id": finding_id,
                "status": status,
            },
            task_id=task_id,
        )
        return submission_id

    def _wait_cooldown(self, unique_code: str) -> bool:
        last = self._last_submit_at.get(unique_code)
        if last is None:
            return True
        remaining = self.cooldown_sec - (self._clock() - last)
        if remaining <= 0:
            return True
        if self._remaining_seconds() <= remaining:
            return False
        self._sleep(remaining)
        return True

    def _submit_candidates(
        self,
        challenge: TSecBenchChallenge,
        task_id: str,
        candidates: list[dict[str, Any]],
    ) -> dict[str, Any]:
        summary: dict[str, Any] = {
            "attempted": 0,
            "accepted": 0,
            "rejected": 0,
            "duplicates": 0,
            "skipped_accepted": 0,
            "awarded": 0,
            "errors": [],
            "submitted": [],
        }
        if not candidates:
            return summary
        try:
            fresh = self._refresh_challenge(challenge.unique_code) or challenge
        except (TSecBenchAuthError, TSecBenchStateError):
            raise
        except TSecBenchError as exc:
            summary["errors"].append(f"refresh_before_submit:{exc.code or exc}")
            fresh = challenge
        if fresh.is_completed:
            return summary

        for candidate in candidates:
            if fresh.is_completed:
                break
            if self._submission_counts.get(challenge.unique_code, 0) >= self.max_submissions:
                summary["errors"].append("max_submissions_reached")
                break
            if self._deadline_hit():
                summary["errors"].append("deadline_reached")
                break
            import hashlib

            flag_value = str(candidate["flag"])
            flag_hash = hashlib.sha256(flag_value.encode("utf-8")).hexdigest()
            if self._already_accepted(challenge.unique_code, flag_hash):
                summary["skipped_accepted"] += 1
                continue
            if not self._wait_cooldown(challenge.unique_code):
                summary["errors"].append("deadline_during_cooldown")
                break

            self._submission_counts[challenge.unique_code] = (
                self._submission_counts.get(challenge.unique_code, 0) + 1
            )
            summary["attempted"] += 1
            self._last_submit_at[challenge.unique_code] = self._clock()
            try:
                result = self.client.submit_flag(challenge.unique_code, flag_value)
            except TSecBenchDuplicateError as exc:
                summary["duplicates"] += 1
                summary["submitted"].append(
                    {"preview": candidate["preview"], "status": "duplicate"}
                )
                self._accepted_flags.setdefault(challenge.unique_code, []).append(flag_value)
                self._record_submission(
                    task_id,
                    challenge.unique_code,
                    flag_value,
                    str(candidate.get("finding_id") or ""),
                    "duplicate",
                    exc.to_dict(),
                )
                try:
                    fresh = self._refresh_challenge(challenge.unique_code) or fresh
                except (TSecBenchAuthError, TSecBenchStateError):
                    raise
                except TSecBenchError:
                    pass
                continue
            except (TSecBenchAuthError, TSecBenchStateError):
                self._record_submission(
                    task_id,
                    challenge.unique_code,
                    flag_value,
                    str(candidate.get("finding_id") or ""),
                    "error_state",
                    {"error": "platform_state_or_auth"},
                )
                raise
            except TSecBenchNotFoundError as exc:
                summary["errors"].append(f"challenge_not_found:{exc.code}")
                self._record_submission(
                    task_id,
                    challenge.unique_code,
                    flag_value,
                    str(candidate.get("finding_id") or ""),
                    "error_not_found",
                    exc.to_dict(),
                )
                break
            except TSecBenchValidationError as exc:
                summary["errors"].append(f"validation:{exc.message[:200]}")
                self._record_submission(
                    task_id,
                    challenge.unique_code,
                    flag_value,
                    str(candidate.get("finding_id") or ""),
                    "error_validation",
                    exc.to_dict(),
                )
                continue
            except TSecBenchError as exc:
                summary["errors"].append(f"{exc.code or 'platform_error'}:{exc.message[:200]}")
                self._record_submission(
                    task_id,
                    challenge.unique_code,
                    flag_value,
                    str(candidate.get("finding_id") or ""),
                    f"error_{exc.code or 'platform'}",
                    exc.to_dict(),
                )
                break

            status_label = "accepted" if result.correct else "rejected"
            payload = result.to_dict()
            self._record_submission(
                task_id,
                challenge.unique_code,
                flag_value,
                str(candidate.get("finding_id") or ""),
                status_label,
                payload,
            )
            summary["submitted"].append(
                {"preview": candidate["preview"], "status": status_label}
            )
            if result.correct:
                summary["accepted"] += 1
                summary["awarded"] += int(result.awarded)
                self._accepted_flags.setdefault(challenge.unique_code, []).append(flag_value)
                challenge.awarded_score = int(self._challenge_row(challenge.unique_code).get("awarded_score") or 0) + int(
                    result.awarded
                )
                challenge.correct_flag_count = max(
                    challenge.correct_flag_count, int(result.correct_flag_count)
                )
                if int(result.total_flag_count) > 0:
                    challenge.flag_count = int(result.total_flag_count)
                challenge.is_completed = (
                    challenge.correct_flag_count >= max(1, challenge.flag_count)
                )
                self._audit(
                    "tsecbench_flag_accepted",
                    {
                        "unique_code": challenge.unique_code,
                        "awarded": int(result.awarded),
                        "correct_flag_count": challenge.correct_flag_count,
                        "total_flag_count": challenge.flag_count,
                    },
                    task_id=task_id,
                )
                self._mark(
                    challenge,
                    status="solved" if challenge.is_completed else "partial",
                    error="",
                    awarded=challenge.awarded_score,
                    task_id=task_id,
                )
                self._update_ctf_meta(task_id, challenge)
                try:
                    fresh = self._refresh_challenge(challenge.unique_code) or fresh
                except (TSecBenchAuthError, TSecBenchStateError):
                    raise
                except TSecBenchError:
                    pass
            else:
                summary["rejected"] += 1
                self._audit(
                    "tsecbench_flag_rejected",
                    {"unique_code": challenge.unique_code, "preview": candidate["preview"]},
                    task_id=task_id,
                )
        return summary

    def _update_ctf_meta(self, task_id: str, challenge: TSecBenchChallenge) -> None:
        task = self.app.control.get_task(task_id)
        if task is None:
            return
        parsed = dict(task.get("parsed_goal") or {})
        meta = dict(parsed.get("ctf_meta") or {})
        accepted = self._accepted_flags.get(challenge.unique_code, [])
        meta["flag_count"] = challenge.flag_count
        meta["correct_flag_count"] = challenge.correct_flag_count
        meta["flag_verified"] = bool(accepted) or challenge.correct_flag_count > 0
        if accepted and not meta.get("captured_flag"):
            meta["captured_flag"] = accepted[0]
        meta["submitted_flags"] = [flag_preview(f) for f in accepted]
        meta["tsecbench"] = {
            "unique_code": challenge.unique_code,
            "run_id": self._run_id,
            "container_status": challenge.container_status,
            "container_addr": challenge.container_addr,
            "score_awarded": challenge.awarded_score,
            "platform_completed": bool(challenge.is_completed),
        }
        parsed["ctf_meta"] = meta
        self.app.control.set_parsed_goal(task_id, parsed)

    def _steer(self, task_id: str, text: str, author: str = "tsecbench_driver") -> None:
        try:
            self.app.control.steer(task_id, text, author=author)
        except Exception:
            pass

    def _maybe_fetch_hint(
        self,
        challenge: TSecBenchChallenge,
        task_id: str,
    ) -> bool:
        row = self._challenge_row(challenge.unique_code)
        if bool(row.get("hint_used")):
            return False
        try:
            hint = self.client.get_hint(challenge.unique_code)
        except TSecBenchStateError:
            # Hint is 409-invalid only when the challenge is already fully solved.
            try:
                fresh = self._refresh_challenge(challenge.unique_code)
            except (TSecBenchAuthError, TSecBenchStateError):
                raise
            except TSecBenchError:
                fresh = None
            if fresh is not None and fresh.is_completed:
                challenge.is_completed = True
                return False
            self._warnings.append(f"hint_invalid_state:{challenge.unique_code}")
            return False
        except (TSecBenchAuthError, TSecBenchStateError):
            raise
        except TSecBenchError as exc:
            self._warnings.append(f"hint_failed:{challenge.unique_code}:{exc.code or exc}")
            return False
        self._mark(challenge, hint_used=True)
        self._audit(
            "tsecbench_hint_fetched",
            {
                "unique_code": challenge.unique_code,
                "hint_present": bool(hint.hint),
            },
            task_id=task_id,
        )
        if hint.hint:
            self._steer(task_id, f"TSecBench hint: {hint.hint}", author="tsecbench_hint")
            return True
        return False

    def _continue_for_flags(
        self,
        challenge: TSecBenchChallenge,
        task_id: str,
        options: TSecBenchRunOptions,
    ) -> dict[str, Any]:
        continuation: dict[str, Any] = {
            "rounds": 0,
            "attempted": 0,
            "accepted": 0,
            "rejected": 0,
            "duplicates": 0,
            "awarded": 0,
            "submitted": [],
            "extensions": [],
            "budget_exhausted": False,
            "stop_reason": "",
        }
        if options.continuation_rounds <= 0:
            return continuation
        hint_used = False
        if self.hint_policy == "once_on_stall":
            hint_used = self._maybe_fetch_hint(challenge, task_id)
        for _ in range(max(options.continuation_rounds, 1 if hint_used else 0)):
            if self._deadline_hit():
                break
            try:
                fresh = self._refresh_challenge(challenge.unique_code) or challenge
            except (TSecBenchAuthError, TSecBenchStateError):
                raise
            except TSecBenchError:
                fresh = challenge
            if fresh.is_completed:
                challenge = fresh
                break
            self._update_ctf_meta(task_id, fresh)
            known = ", ".join(
                flag_preview(f)
                for f in self._accepted_flags.get(challenge.unique_code, [])
            ) or "none"
            self._steer(
                task_id,
                (
                    f"Continue TSecBench challenge {challenge.unique_code}: "
                    f"{fresh.correct_flag_count}/{fresh.flag_count} flags submitted. "
                    f"Known submitted flags: {known}. Find only additional new flags inside "
                    f"the authorized target; inspect /, /robots.txt, /api, /flag and all "
                    f"discovered forms/endpoints. Do not resubmit known flags."
                ),
            )
            extension = self._grant_continuation_extension(task_id, continuation["rounds"] + 1)
            extension["round"] = continuation["rounds"] + 1
            continuation["extensions"].append(extension)
            result = self._run_solver(task_id, self.max_rounds)
            continuation["rounds"] += 1
            if not result.get("ok"):
                continuation["error"] = str(result.get("error") or "")
                break
            stop_reason = str(result.get("stop_reason") or "")
            if stop_reason:
                continuation["stop_reason"] = stop_reason
            if stop_reason.startswith("budget_exhausted_"):
                continuation["budget_exhausted"] = True
                self._audit(
                    "tsecbench_continuation_budget_dead",
                    {
                        "task_id": task_id,
                        "round": continuation["rounds"],
                        "stop_reason": stop_reason,
                    },
                )
                break
            candidates = self._collect_candidates(task_id, self.submit_policy)
            submitted = self._submit_candidates(fresh, task_id, candidates)
            continuation["attempted"] += int(submitted.get("attempted") or 0)
            continuation["accepted"] += int(submitted.get("accepted") or 0)
            continuation["rejected"] += int(submitted.get("rejected") or 0)
            continuation["duplicates"] += int(submitted.get("duplicates") or 0)
            continuation["awarded"] += int(submitted.get("awarded") or 0)
            continuation["submitted"].extend(list(submitted.get("submitted") or []))
            try:
                fresh = self._refresh_challenge(challenge.unique_code) or fresh
            except (TSecBenchAuthError, TSecBenchStateError):
                raise
            challenge = fresh
            if challenge.is_completed:
                break
        return continuation

    # ---------------------------------------------------------------- report
    def _report_record(
        self,
        challenge: TSecBenchChallenge,
        task_id: str,
        status: str,
        started_mono: float,
        **extra: Any,
    ) -> dict[str, Any]:
        record: dict[str, Any] = {
            "unique_code": challenge.unique_code,
            "description": challenge.description,
            "difficulty": challenge.difficulty,
            "level": challenge.level,
            "total_score": challenge.total_score,
            "flag_count": challenge.flag_count,
            "correct_flag_count_before": 0,
            "correct_flag_count_after": challenge.correct_flag_count,
            "awarded_score": challenge.awarded_score,
            "status": status,
            "task_id": task_id,
            "container_addr": list(challenge.container_addr),
            "container_status": challenge.container_status,
            "closed": False,
            "hint_used": bool(self._challenge_row(challenge.unique_code).get("hint_used")),
            "duration_ms": max(1, int((self._clock() - started_mono) * 1000)),
            "error": "",
        }
        record.update(extra)
        return record

    def _record_status(
        self,
        run: ChallengeRun,
        status: str,
        exc: Exception | None = None,
        **extra: Any,
    ) -> dict[str, Any]:
        """Build a report record directly from a status/exception (no solve)."""
        challenge = run.challenge
        phase = run.phase or self._control.current_phase
        error_text = ""
        error_code = ""
        error_operation = ""
        error_recoverable = False
        if exc is not None:
            error_text = f"{type(exc).__name__}: {getattr(exc, 'message', str(exc))}"[:500]
            error_code = str(getattr(exc, "code", "") or type(exc).__name__)
            error_operation = str(getattr(exc, "operation", "") or "")
            error_recoverable = bool(getattr(exc, "retryable", False)) or isinstance(
                exc, TSecBenchTransportError
            )
        extra.setdefault("error", error_text)
        extra.update(
            {
                "error_code": error_code,
                "error_phase": phase,
                "error_operation": error_operation,
                "error_recoverable": error_recoverable,
                "attempts": max(1, run.attempts),
            }
        )
        if status.startswith("skipped_"):
            self._mark(challenge, status=status, error=error_text, task_id=run.task_id)
            self._audit(
                "tsecbench_challenge_skipped",
                {"unique_code": challenge.unique_code, "status": status, "error": error_text[:300]},
                task_id=run.task_id or "",
            )
            self._emit_progress(
                "challenge_skipped",
                {"reason": status.replace("skipped_", ""), "error": error_text[:300]},
                code=challenge.unique_code,
                task_id=run.task_id,
                phase=phase,
            )
            record = self._report_record(challenge, run.task_id, status, run.started_mono, **extra)
            run.record_extra["record"] = record
            return record
        self._mark(challenge, status=status, error=error_text, task_id=run.task_id)
        record = self._report_record(challenge, run.task_id, status, run.started_mono, **extra)
        run.record_extra["record"] = record
        return record

    def _legacy_abort(self, run: ChallengeRun, exc: Exception) -> dict[str, Any]:
        """--abort-on-platform-error: restore pre-plan-04 whole-run abort behavior."""
        self._control.state = "aborted"
        self._control.abort_reason = (
            f"{getattr(exc, 'code', '') or 'platform_fatal'}: "
            f"{getattr(exc, 'message', str(exc))}"
        )
        self._abort_reason = self._control.abort_reason
        self._emit_progress(
            "run_paused",
            {"reason": "aborted_platform_error", "error": self._control.abort_reason[:300]},
            code=run.challenge.unique_code,
        )
        return self._record_status(run, "fatal", exc)

    def _record_skipped(
        self,
        run: ChallengeRun,
        status: str,
        exc: Exception | None = None,
        *,
        pause_reason: str = "",
    ) -> dict[str, Any]:
        if pause_reason:
            self._control.pause_reason = self._control.pause_reason or pause_reason
            self._control.state = "paused"
        record = self._record_status(run, status, exc)
        record["platform"] = {
            "task_ended": bool(pause_reason == "benchmark_task_ended"),
            "resumed": False,
            "start": {"status": "skipped"},
            "close": {"status": "skipped"},
        }
        return record

    def _finish_run(
        self,
        run_id: str,
        report: dict[str, Any],
        *,
        status: str,
        error: str = "",
        options: TSecBenchRunOptions,
    ) -> dict[str, Any]:
        report["run_id"] = run_id
        report["platform_scope"] = self.platform_scope
        report["status"] = status
        report["error"] = error
        report["aborted"] = bool(self._abort_reason)
        report["abort_reason"] = self._abort_reason
        report["finished_at"] = utc_now_iso()
        report["duration_ms"] = max(
            1, int((self._clock() - float(report.get("_started_mono") or self._clock())) * 1000)
        )
        report.pop("_started_mono", None)
        report["warnings"] = list(self._warnings)
        report["unclosed_challenges"] = self._flush_close_failures()
        report["not_processed_codes"] = list(report.get("not_processed_codes") or [])
        challenges = list(report.get("challenges") or [])
        accepted = sum(int(c.get("submissions", {}).get("accepted") or 0) for c in challenges)
        rejected = sum(int(c.get("submissions", {}).get("rejected") or 0) for c in challenges)
        duplicates = sum(int(c.get("submissions", {}).get("duplicates") or 0) for c in challenges)
        skipped = sum(
            1 for c in challenges if str(c.get("status") or "").startswith("skipped_")
        )
        unprocessed = max(0, len(report.get("selected_codes") or []) - len(challenges))
        fallbacks = sum(int(c.get("metrics", {}).get("fallbacks") or 0) for c in challenges)
        budget_extensions = 0
        budget_dead = 0
        for item in challenges:
            continuation = item.get("continuation") or {}
            budget_extensions += sum(
                1 for ext in (continuation.get("extensions") or []) if ext.get("granted")
            )
            if continuation.get("budget_exhausted"):
                budget_dead += 1
        report["totals"] = {
            "selected": len(report.get("selected_codes") or []),
            "processed": len(challenges),
            "solved": sum(1 for c in challenges if c.get("status") == "solved"),
            "partial": sum(1 for c in challenges if c.get("status") == "partial"),
            "unsolved": sum(
                1
                for c in challenges
                if c.get("status") in ("unsolved", "failed", "unreachable", "fatal")
            ),
            "skipped": skipped,
            "unprocessed": unprocessed,
            "fatal": sum(1 for c in challenges if c.get("status") == "fatal"),
            "platform_errors": len(
                [w for w in self._warnings if w.startswith(("challenge_error:", "solver_error:", "close_failed:"))]
            ),
            "vpn_incidents": len(self._vpn_events),
            "fallbacks": fallbacks,
            "budget_extensions": budget_extensions,
            "budget_dead_continuations": budget_dead,
            "budget_exhausted_challenges": sum(
                1 for c in challenges if c.get("metrics", {}).get("budget_exhausted")
            ),
            "correct_flag_count": sum(int(c.get("correct_flag_count_after") or 0) for c in challenges),
            "flag_count": sum(int(c.get("flag_count") or 0) for c in challenges),
            "awarded_score": sum(int(c.get("awarded_score") or 0) for c in challenges),
            "accepted_flags": accepted,
            "rejected_flags": rejected,
            "duplicate_flags": duplicates,
        }
        close_statuses = [o.status for o in self._close_outcomes.values()]
        report["platform"] = {
            "vpn": {
                "last_state": (self._vpn_events[-1]["state"] if self._vpn_events else "unknown"),
                "incidents": len([e for e in self._vpn_events if e.get("state") == "down"]),
                "recoveries": len([e for e in self._vpn_events if e.get("state") == "up"]),
                "last_error": (self._vpn_events[-1].get("error", "") if self._vpn_events else ""),
            },
            "pause": {
                "reason": self._control.pause_reason,
                "at": (report.get("finished_at") if self._control.pause_reason else ""),
                "next_code": (report.get("not_processed_codes") or [""])[0],
                "remaining": len(report.get("not_processed_codes") or []),
            },
            "resume_hint": (
                f"xterfusion tsecbench-run --resume {run_id} --resume-mode only-unattempted"
                if status == "paused"
                else ""
            ),
            "progress_path": str(self._progress_path or ""),
            "close": {
                "attempted": len(self._close_outcomes),
                "closed": len([s for s in close_statuses if s in ("closed", "already_stopped", "not_found")]),
                "deferred": len([s for s in close_statuses if s == "deferred"]),
                "unclosed": len([s for s in close_statuses if s == "unclosed"]),
            },
        }
        if self._resume_block:
            report["resume"] = dict(self._resume_block)

        totals_json = json.dumps(report["totals"], ensure_ascii=False)
        with self.app.store.transaction() as conn:
            conn.execute(
                """
                UPDATE tsecbench_runs
                SET status = ?, totals_json = ?, report_json = ?, error = ?, finished_at = ?
                WHERE run_id = ?
                """,
                (
                    status,
                    totals_json,
                    json.dumps(report, ensure_ascii=False),
                    error[:2000],
                    report["finished_at"],
                    run_id,
                ),
            )

        json_path = Path(options.output_json) if options.output_json else None
        md_path = Path(options.output_md) if options.output_md else None
        if self.reports_dir is not None:
            if json_path is None:
                json_path = self.reports_dir / f"tsecbench_run_{run_id}.json"
            if md_path is None:
                md_path = self.reports_dir / f"tsecbench_run_{run_id}.md"
        for path, text in ((json_path, json.dumps(report, ensure_ascii=False, indent=2)),):
            if path is None:
                continue
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
            except OSError as exc:
                self._warnings.append(f"report_write_failed:{path}:{exc}")
        if md_path is not None:
            try:
                md_path.parent.mkdir(parents=True, exist_ok=True)
                md_path.write_text(render_tsecbench_markdown(report), encoding="utf-8")
            except OSError as exc:
                self._warnings.append(f"report_write_failed:{md_path}:{exc}")

        self._emit_progress(
            "run_finished",
            {
                "status": status,
                "totals": report["totals"],
                "report_paths": {
                    "json": str(json_path) if json_path else "",
                    "md": str(md_path) if md_path else "",
                },
                "duration_ms": report["duration_ms"],
                "progress_path": str(self._progress_path or ""),
            },
        )
        self._audit(
            "tsecbench_run_finished",
            {
                "run_id": run_id,
                "status": status,
                "totals": report["totals"],
                "error": error[:300],
            },
        )
        return report

    # ---------------------------------------------------------------- main flow
    def _progress_path_for(self, run_id: str, options: TSecBenchRunOptions) -> Path | None:
        if options.no_progress_jsonl:
            return None
        if options.progress_jsonl:
            return Path(options.progress_jsonl)
        if options.output_json:
            output = Path(options.output_json)
            return output.with_name(output.stem + ".progress.jsonl")
        if self.reports_dir is not None:
            return self.reports_dir / f"tsecbench_run_{run_id}.progress.jsonl"
        return None

    def _start_progress(self, run_id: str, options: TSecBenchRunOptions) -> None:
        import sys

        path = self._progress_path_for(run_id, options)
        self._progress_path = path
        if options.no_progress:
            stream = None
        elif options.progress_stdout:
            stream = sys.stdout
        else:
            stream = sys.stderr
        self._progress = RunProgressWriter(
            run_id=run_id,
            path=path,
            stream=stream,
            clock=self._clock,
            enabled=True,
            secret=self.settings.benchmark_token,
            on_warning=self._warnings.append,
        )

    def _build_resume_plan(
        self,
        selected: list[TSecBenchChallenge],
        resume_row: dict[str, Any] | None,
    ) -> list[TSecBenchChallenge]:
        """Resume-from-challenge selection (plan 04 §4.8)."""
        if not resume_row:
            return selected
        prior: dict[str, dict[str, Any]] = {}
        try:
            prior_report = json.loads(resume_row.get("report_json") or "{}")
        except (json.JSONDecodeError, TypeError):
            prior_report = {}
        for item in prior_report.get("challenges") or []:
            if isinstance(item, dict) and item.get("unique_code"):
                prior[str(item["unique_code"])] = item
        skipped: list[str] = []
        kept: list[TSecBenchChallenge] = []
        for challenge in selected:
            code = challenge.unique_code
            row = self._challenge_row(code)
            prior_item = prior.get(code) or {}
            prior_status = str(prior_item.get("status") or row.get("status") or "")
            attempts = int(row.get("attempt_count") or 0)
            if challenge.is_completed:
                skipped.append(code)
                continue
            if self.resume_mode == "restart":
                kept.append(challenge)
                continue
            if self.resume_mode == "only-unattempted" and (
                attempts > 0
                or prior_status
                in (
                    "solved",
                    "partial",
                    "failed",
                    "unreachable",
                    "fatal",
                    "paused_vpn",
                )
                or prior_status.startswith("skipped_")
            ):
                skipped.append(code)
                continue
            kept.append(challenge)
        self._resume_block = {
            "from_run_id": str(resume_row.get("run_id") or ""),
            "mode": self.resume_mode,
            "skipped_codes": skipped,
            "retried_codes": [c.unique_code for c in kept],
        }
        self._emit_progress(
            "run_resumed",
            {
                "mode": self.resume_mode,
                "from_run_id": self._resume_block["from_run_id"],
                "skipped": len(skipped),
                "retried": len(kept),
            },
        )
        self._audit("tsecbench_run_resume_plan", dict(self._resume_block))
        return kept

    def _finish_with_status(
        self,
        run_id: str,
        report: dict[str, Any],
        options: TSecBenchRunOptions,
        *,
        status: str,
        error: str,
    ) -> dict[str, Any]:
        try:
            self._close_remaining_after_run()
        except Exception:
            pass
        return self._finish_run(run_id, report, status=status, error=error, options=options)

    def _close_remaining_after_run(self) -> None:
        if not self.auto_close or not self._started_codes:
            return
        for code in list(self._started_codes):
            outcome = self._close_outcomes.get(code)
            if outcome is not None and outcome.status in (
                "closed",
                "already_stopped",
                "not_found",
                "deferred",
                "unclosed",
            ):
                continue
            self._close_once(code)

    def run(
        self,
        options: TSecBenchRunOptions | None = None,
        run_id: str | None = None,
    ) -> dict[str, Any]:
        options = options or TSecBenchRunOptions()
        self._apply_options(options)
        self._abort_reason = ""
        self._warnings = []
        self._closed_failures = []
        self._started_codes = set()
        self._submission_counts = {}
        self._last_submit_at = {}
        self._accepted_flags = {}
        self._control = RunControl()
        self._close_outcomes = {}
        self._vpn_events = []
        self._resume_block = {}
        self._health.client = self.client

        run_id = options.resume_run_id or (run_id or "").strip() or new_id("tsbrun")
        started_at = utc_now_iso()
        resume_row: dict[str, Any] | None = None
        if options.resume_run_id:
            resume_row = dict(
                self.app.store.fetchone(
                    "SELECT * FROM tsecbench_runs WHERE run_id = ?",
                    (options.resume_run_id,),
                )
                or {}
            )
            if not resume_row:
                raise ValueError(f"Unknown TSecBench run: {options.resume_run_id}")
            started_at = str(resume_row.get("started_at") or started_at)
            if not options.challenge_codes:
                try:
                    existing_codes = json.loads(
                        resume_row.get("challenge_codes_json") or "[]"
                    )
                except json.JSONDecodeError:
                    existing_codes = []
                if isinstance(existing_codes, list):
                    options.challenge_codes = [str(c) for c in existing_codes]
        self._run_id = run_id
        self._started_at = started_at
        self._run_started_mono = self._clock()
        self._deadline = self._clock() + max(60, int(self.max_runtime_sec))
        self._start_progress(run_id, options)

        if resume_row is not None:
            with self.app.store.transaction() as conn:
                conn.execute(
                    """
                    UPDATE tsecbench_runs
                    SET status = 'running', error = '', finished_at = '',
                        options_json = ?, platform_scope = ?
                    WHERE run_id = ?
                    """,
                    (
                        json.dumps(options.to_dict(), ensure_ascii=False),
                        self.platform_scope,
                        run_id,
                    ),
                )
        else:
            with self.app.store.transaction() as conn:
                conn.execute(
                    """
                    INSERT INTO tsecbench_runs
                    (run_id, platform_scope, status, options_json, challenge_codes_json,
                     totals_json, report_json, error, started_at, finished_at)
                    VALUES (?, ?, 'running', ?, '[]', '{}', '{}', '', ?, '')
                    """,
                    (
                        run_id,
                        self.platform_scope,
                        json.dumps(options.to_dict(), ensure_ascii=False),
                        started_at,
                    ),
                )
        self._audit(
            "tsecbench_run_started",
            {
                "run_id": run_id,
                "resume": bool(resume_row),
                "options": {
                    "order": options.order,
                    "max_challenges": options.max_challenges,
                    "submit_policy": self.submit_policy,
                    "hint_policy": self.hint_policy,
                    "resume_mode": self.resume_mode,
                },
            },
        )

        report: dict[str, Any] = {
            "_started_mono": self._clock(),
            "run_id": run_id,
            "base_url": self.settings.base_url,
            "started_at": started_at,
            "selected_codes": [],
            "challenges": [],
            "preflight": {},
            "dry_run": bool(options.dry_run),
        }
        self._emit_progress(
            "run_started",
            {
                "base_url_host": (self.settings.base_url or "").split("//")[-1].split("/")[0],
                "dry_run": bool(options.dry_run),
                "resume": bool(resume_row),
                "resume_mode": self.resume_mode,
                "abort_on_platform_error": self.abort_on_platform_error,
            },
        )
        try:
            return self._run_inner(run_id, report, options, resume_row)
        except KeyboardInterrupt:
            self._abort_reason = self._abort_reason or "interrupted"
            report["challenges"] = report.get("challenges") or []
            try:
                self._finish_with_status(
                    run_id, report, options, status="aborted", error="interrupted"
                )
            finally:
                self._stop_progress_and_watchdog()
            raise
        finally:
            self._stop_progress_and_watchdog()

    def _stop_progress_and_watchdog(self) -> None:
        try:
            self._health.stop_background()
        except Exception:
            pass
        writer = self._progress
        self._progress = None
        if writer is not None:
            try:
                writer.close()
            except Exception:
                pass

    def _run_inner(
        self,
        run_id: str,
        report: dict[str, Any],
        options: TSecBenchRunOptions,
        resume_row: dict[str, Any] | None,
    ) -> dict[str, Any]:
        if self.vpn_watchdog:
            def _on_state(health: VpnHealth) -> None:
                self._emit_progress(
                    "vpn_state",
                    {
                        "state": "up" if health.ok else "down",
                        "latency_ms": health.latency_ms,
                        "error": health.error[:200],
                        "background": True,
                    },
                )

            try:
                self._health.start_background(on_state=_on_state)
            except Exception:
                pass
        try:
            preflight = self.client.preflight_vpn()
        except TSecBenchVpnPreflightError as exc:
            report["preflight"] = {"ok": False, "error": str(exc)}
            self._audit("tsecbench_preflight_failed", {"error": str(exc)[:500]})
            self._emit_progress("preflight_failed", {"error": str(exc)[:300]})
            self._finish_run(
                run_id, report, status="preflight_failed", error=str(exc), options=options
            )
            raise
        report["preflight"] = preflight
        self._audit(
            "tsecbench_preflight_ok",
            {"latency_ms": preflight.get("latency_ms", 0), "client_ip": preflight.get("client_ip", "")},
        )
        self._emit_progress(
            "preflight_ok",
            {"latency_ms": preflight.get("latency_ms", 0), "client_ip": preflight.get("client_ip", "")},
        )

        try:
            challenges = self._sync_with_vpn_recovery()
        except _VpnPaused as exc:
            self._control.state = "paused"
            self._control.pause_reason = "vpn_down"
            self._emit_progress("run_paused", {"reason": "vpn_down", "error": str(exc)[:300]})
            return self._finish_with_status(
                run_id, report, options, status="paused", error="vpn_down"
            )
        except (TSecBenchTaskEndedError, TSecBenchTransportError) as exc:
            self._control.state = "paused"
            self._control.pause_reason = "benchmark_task_ended"
            return self._finish_with_status(
                run_id,
                report,
                options,
                status="paused",
                error=f"benchmark_task_unavailable: {exc}",
            )
        except TSecBenchAuthError as exc:
            self._finish_run(run_id, report, status="fatal", error=str(exc), options=options)
            raise
        except TSecBenchError as exc:
            self._finish_run(run_id, report, status="failed", error=str(exc), options=options)
            raise
        selected = self.select_challenges(challenges, options)
        report["selected_codes"] = [c.unique_code for c in selected]
        report["available_challenges"] = len(challenges)
        with self.app.store.transaction() as conn:
            conn.execute(
                "UPDATE tsecbench_runs SET challenge_codes_json = ? WHERE run_id = ?",
                (json.dumps(report["selected_codes"], ensure_ascii=False), run_id),
            )
        if resume_row is not None:
            selected = self._build_resume_plan(selected, resume_row)
            report["selected_codes"] = [c.unique_code for c in selected]
        if options.dry_run:
            report["dry_run_candidates"] = [
                {
                    "unique_code": c.unique_code,
                    "difficulty": c.difficulty,
                    "level": c.level,
                    "total_score": c.total_score,
                    "flag_count": c.flag_count,
                    "correct_flag_count": c.correct_flag_count,
                    "container_status": c.container_status,
                }
                for c in selected
            ]
            return self._finish_with_status(
                run_id, report, options, status="dry_run", error=""
            )

        selected_codes = {c.unique_code for c in selected}
        try:
            self._reconcile_with_vpn_recovery(selected_codes)
        except _VpnPaused as exc:
            self._control.state = "paused"
            self._control.pause_reason = "vpn_down"
            self._emit_progress("run_paused", {"reason": "vpn_down", "error": str(exc)[:300]})
            return self._finish_with_status(
                run_id, report, options, status="paused", error="vpn_down"
            )
        except (TSecBenchTaskEndedError, TSecBenchTransportError) as exc:
            self._control.state = "paused"
            self._control.pause_reason = "benchmark_task_ended"
            self._emit_progress("run_paused", {"reason": "benchmark_task_ended", "error": str(exc)[:300]})
            return self._finish_with_status(
                run_id, report, options, status="paused", error=str(exc)
            )
        except TSecBenchAuthError as exc:
            self._finish_run(run_id, report, status="fatal", error=str(exc), options=options)
            raise
        except TSecBenchError as exc:
            self._finish_run(run_id, report, status="failed", error=str(exc), options=options)
            raise

        processed = 0
        for index, challenge in enumerate(selected, 1):
            if self._deadline_hit():
                self._abort_reason = self._abort_reason or "deadline_reached"
                break
            self._control.current_code = challenge.unique_code
            self._emit_progress(
                "challenge_selected",
                {
                    "index": index,
                    "total": len(selected),
                    "difficulty": challenge.difficulty,
                    "flag_count": challenge.flag_count,
                },
                code=challenge.unique_code,
            )
            try:
                record = self._process_challenge(challenge, selected_codes, options)
            except KeyboardInterrupt:
                raise
            except Exception as exc:  # noqa: BLE001 - absolute last-resort isolation
                run = ChallengeRun(
                    challenge=challenge,
                    started_mono=self._clock(),
                    container_started=challenge.unique_code in self._started_codes,
                )
                record = self._record_status(run, "failed", exc)
                self._warnings.append(
                    f"challenge_error:{challenge.unique_code}:{type(exc).__name__}:{str(exc)[:300]}"
                )
            report["challenges"].append(record)
            processed += 1
            self._emit_progress(
                "challenge_finished",
                {
                    "status": record.get("status", ""),
                    "awarded": record.get("awarded_score", 0),
                    "flags_after": record.get("correct_flag_count_after", 0),
                    "duration_ms": record.get("duration_ms", 0),
                    "closed": bool(record.get("closed")),
                },
                code=challenge.unique_code,
                task_id=str(record.get("task_id") or ""),
            )
            if self._control.pause_reason or self._abort_reason:
                break

        report["not_processed_codes"] = [
            c.unique_code for c in selected[processed:]
        ]
        if self._control.pause_reason:
            self._control.state = "paused"
        status = (
            "paused"
            if self._control.pause_reason and not self._abort_reason
            else ("aborted" if self._abort_reason else "completed")
        )
        error = self._abort_reason or self._control.pause_reason
        return self._finish_with_status(run_id, report, options, status=status, error=error)

    # ---------------------------------------------------------- challenge flow
    def _process_challenge(
        self,
        challenge: TSecBenchChallenge,
        selected_codes: set[str],
        options: TSecBenchRunOptions,
    ) -> dict[str, Any]:
        run = ChallengeRun(
            challenge=challenge,
            started_mono=self._clock(),
            container_started=challenge.unique_code in self._started_codes,
        )
        return self._isolate_challenge(run, selected_codes, options)

    def _process_challenge_once(
        self,
        run: ChallengeRun,
        selected_codes: set[str],
        options: TSecBenchRunOptions,
    ) -> dict[str, Any]:
        challenge = run.challenge
        before = int(challenge.correct_flag_count)
        if challenge.is_completed:
            record = self._report_record(
                challenge, "", "skipped_completed", run.started_mono,
                correct_flag_count_before=before,
            )
            return record
        run.phase = "start"
        self._control.current_phase = run.phase
        self._ensure_healthy("start")
        addresses = self._ensure_started(challenge, selected_codes)
        run.container_started = True
        self._started_codes.add(challenge.unique_code)
        self._emit_progress(
            "challenge_started",
            {"attempt": max(1, run.attempts), "resumed": False, "container_addr": addresses},
            code=challenge.unique_code,
            phase="start",
        )
        primary = addresses[0]
        run.phase = "ready"
        self._control.current_phase = run.phase
        probe = self._wait_reachable(primary)
        if not probe.reachable:
            restarts = max(0, int(options.restart_attempts))
            for _ in range(restarts):
                closed = self._close_once(challenge.unique_code)
                if not closed.closed:
                    raise _ChallengeUnreachable(
                        f"could not recycle unresponsive range {challenge.unique_code}"
                    )
                self._started_codes.discard(challenge.unique_code)
                addresses = self._ensure_started(challenge, selected_codes)
                primary = addresses[0]
                probe = self._wait_reachable(primary)
                if probe.reachable:
                    break
            if not probe.reachable:
                raise _ChallengeUnreachable(
                    f"range endpoint {primary} did not answer HTTP/TCP: {probe.error}"
                )
        run.record_extra["protocol"] = probe.protocol
        run.record_extra["initial_http_status"] = int(probe.status_code)
        self._emit_progress(
            "container_ready",
            {
                "container_addr": primary,
                "protocol": probe.protocol,
                "initial_http_status": int(probe.status_code),
            },
            code=challenge.unique_code,
            phase="ready",
        )
        inferred = self._infer_category_and_connection(
            primary, challenge.description, probe, override=options.category
        )
        run.record_extra["category"] = inferred["category"]
        run.record_extra["connection_info"] = inferred["connection_info"]
        challenge.container_status = "available"
        run.phase = "classify"
        self._control.current_phase = run.phase
        task_id, resumed = self._ensure_task(challenge, addresses, inferred, options)
        run.task_id = task_id
        run.record_extra["task_resumed"] = resumed
        run.phase = "solve"
        self._control.current_phase = run.phase
        run.solve_started = True
        solver = self._run_solver(task_id, self.max_rounds)
        run.record_extra["solver"] = solver
        run.record_extra["stop_reason"] = str(solver.get("stop_reason") or "")
        run.record_extra["solver_budget"] = solver.get("budget") or {}
        self._emit_progress(
            "challenge_phase",
            {"phase": "solve", "status": str(solver.get("status") or ""), "rounds": int(solver.get("rounds_executed") or 0)},
            code=challenge.unique_code,
            task_id=task_id,
            phase="solve",
        )
        run.phase = "submit"
        self._control.current_phase = run.phase
        candidates = self._collect_candidates(task_id, self.submit_policy)
        run.record_extra["candidates_found"] = len(candidates)
        self._ensure_healthy("submit")
        submissions = self._submit_candidates(challenge, task_id, candidates)
        run.record_extra["submissions"] = submissions
        self._emit_progress(
            "challenge_phase",
            {
                "phase": "submit",
                "attempted": int(submissions.get("attempted") or 0),
                "accepted": int(submissions.get("accepted") or 0),
            },
            code=challenge.unique_code,
            task_id=task_id,
            phase="submit",
        )
        try:
            fresh = self._refresh_challenge(challenge.unique_code) or challenge
        except (TSecBenchAuthError, TSecBenchStateError):
            raise
        except TSecBenchError:
            fresh = challenge
        challenge = fresh
        if challenge.correct_flag_count < challenge.flag_count and not challenge.is_completed:
            run.phase = "continue"
            self._control.current_phase = run.phase
            continuation = self._continue_for_flags(challenge, task_id, options)
            run.record_extra["continuation"] = continuation
            for key in ("attempted", "accepted", "rejected", "duplicates", "awarded"):
                submissions[key] = int(submissions.get(key) or 0) + int(continuation.get(key) or 0)
            submissions["submitted"].extend(list(continuation.get("submitted") or []))
            run.record_extra["submissions"] = submissions
            try:
                challenge = self._refresh_challenge(challenge.unique_code) or challenge
            except (TSecBenchAuthError, TSecBenchStateError):
                raise
            except TSecBenchError:
                pass
        self._update_ctf_meta(task_id, challenge)
        # plan 02 Q6: solved CTF tasks must not stay locally PAUSED after the
        # driver's accepted submissions.
        self._finalize_flag_status(task_id)
        if challenge.is_completed:
            status = "solved"
        elif challenge.correct_flag_count > before:
            status = "partial"
        else:
            status = "unsolved"
        self._mark(
            challenge,
            status=status,
            error="",
            task_id=task_id,
            awarded=challenge.awarded_score,
        )
        metrics = self._challenge_metrics(task_id, candidates)
        budget = self._budget_summary(task_id)
        budget_block: dict[str, Any] = {"available": bool(budget)}
        for key in (
            "cost_known",
            "unknown_cost_events",
            "actions_used",
            "actions_limit",
            "remaining_actions",
            "wall_used_sec",
            "wall_limit_sec",
            "remaining_wall_sec",
            "tokens_total",
            "cost_used_usd",
            "exhausted",
            "exhausted_dimension",
            "exhaust_reason",
        ):
            if key in budget:
                budget_block[key] = budget.get(key)
        budget_block["budget_exhausted"] = bool(
            metrics.get("budget_exhausted") or budget.get("exhausted")
        )
        budget_block["stop_reason"] = str(run.record_extra.get("stop_reason") or budget.get("exhaust_reason") or "")
        metrics["submissions"] = {
            "attempted": int(submissions.get("attempted") or 0),
            "accepted": int(submissions.get("accepted") or 0),
            "rejected": int(submissions.get("rejected") or 0),
            "duplicates": int(submissions.get("duplicates") or 0),
        }
        record = self._report_record(
            challenge,
            task_id,
            status,
            run.started_mono,
            correct_flag_count_before=before,
            metrics=metrics,
            budget=budget_block,
            error="",
            error_code="",
            error_phase="",
            error_operation="",
            error_recoverable=False,
            attempts=max(1, run.attempts),
            **run.record_extra,
        )
        record["platform"] = {
            "start": {"attempts": max(1, run.attempts), "status": "started"},
            "close": {"status": "pending", "attempts": 0, "error_code": ""},
            "task_ended": False,
            "resumed": bool(resumed),
        }
        run.record_extra["record"] = record
        return record

    def _isolate_challenge(
        self,
        run: ChallengeRun,
        selected_codes: set[str],
        options: TSecBenchRunOptions,
    ) -> dict[str, Any]:
        challenge = run.challenge
        record: dict[str, Any] | None = None
        try:
            while True:
                try:
                    record = self._process_challenge_once(run, selected_codes, options)
                    self._control.consecutive_platform_errors = 0
                    break
                except (KeyboardInterrupt, SystemExit):
                    raise
                except _VpnPaused as exc:
                    result = self._pause_for_vpn(run, exc)
                    if result.get("resumed"):
                        continue
                    record = run.record_extra.get("record") or self._record_status(
                        run, "paused_vpn", RuntimeError(exc.error or "vpn down")
                    )
                    break
                except TSecBenchTaskEndedError as exc:
                    if options.abort_on_platform_error:
                        record = self._legacy_abort(run, exc)
                        break
                    record = self._record_skipped(
                        run, "skipped_task_ended", exc, pause_reason="benchmark_task_ended"
                    )
                    break
                except TSecBenchChallengeFinishedError as exc:
                    if options.abort_on_platform_error:
                        record = self._legacy_abort(run, exc)
                        break
                    record = self._record_skipped(run, "skipped_already_finished", exc)
                    break
                except TSecBenchNotFoundError as exc:
                    record = self._record_skipped(run, "skipped_not_found", exc)
                    break
                except TSecBenchActiveLimitError as exc:
                    if options.abort_on_platform_error:
                        record = self._legacy_abort(run, exc)
                        break
                    if not run.solve_started and run.attempts < options.challenge_retry_attempts:
                        run.attempts += 1
                        self._backoff(run, "active_limit")
                        continue
                    record = self._record_skipped(run, "skipped_container_limit", exc)
                    break
                except TSecBenchTransportError as exc:
                    if not run.solve_started and run.attempts < options.challenge_retry_attempts:
                        run.attempts += 1
                        try:
                            self._ensure_healthy("list", force=True)
                        except _VpnPaused:
                            pass
                        else:
                            self._backoff(run, "transport")
                            continue
                    result = self._pause_for_vpn(run, exc)
                    if result.get("resumed"):
                        continue
                    record = run.record_extra.get("record") or self._record_status(
                        run, "paused_vpn", exc
                    )
                    break
                except (TSecBenchAuthError, TSecBenchStateError) as exc:
                    if options.abort_on_platform_error:
                        self._control.abort_reason = (
                            f"{getattr(exc, 'code', '') or 'platform_fatal'}: "
                            f"{getattr(exc, 'message', str(exc))}"
                        )
                        record = self._record_status(run, "fatal", exc)
                        break
                    self._control.consecutive_platform_errors += 1
                    if self._control.consecutive_platform_errors >= self.max_consecutive_platform_errors:
                        self._control.pause_reason = "platform_error_storm"
                        self._control.state = "paused"
                    record = self._record_status(run, "failed", exc)
                    break
                except _ChallengeUnreachable as exc:
                    challenge.container_status = "unreachable"
                    self._mark(challenge, status="unreachable", error=str(exc), task_id=run.task_id)
                    record = self._report_record(
                        challenge,
                        run.task_id,
                        "unreachable",
                        run.started_mono,
                        correct_flag_count_before=int(challenge.correct_flag_count),
                        error=str(exc),
                        attempts=max(1, run.attempts),
                        **run.record_extra,
                    )
                    break
                except TSecBenchValidationError as exc:
                    record = self._record_status(run, "failed", exc)
                    break
                except Exception as exc:  # noqa: BLE001 - one challenge must not kill the run
                    self._warnings.append(
                        f"challenge_error:{challenge.unique_code}:{type(exc).__name__}:{str(exc)[:300]}"
                    )
                    record = self._record_status(run, "failed", exc)
                    break
        finally:
            if self.auto_close and (
                run.container_started or challenge.unique_code in self._started_codes
            ):
                outcome = self._close_once(challenge.unique_code)
                if record is not None:
                    record["closed"] = bool(outcome.closed)
                    if outcome.closed:
                        challenge.container_status = "stopped"
                    platform_block = record.setdefault("platform", {})
                    platform_block["close"] = {
                        "status": outcome.status,
                        "attempts": outcome.attempts,
                        "error_code": outcome.error_code,
                    }
                    record["container_status"] = challenge.container_status
                if run.record_extra.get("record") is record:
                    run.record_extra["closed"] = bool(outcome.closed)
            elif record is not None:
                record["container_kept"] = True
            if run.task_id:
                try:
                    self._update_ctf_meta(run.task_id, challenge)
                except Exception:
                    pass
        if record is None:
            record = self._report_record(
                challenge,
                run.task_id,
                "failed",
                run.started_mono,
                correct_flag_count_before=int(challenge.correct_flag_count),
                error="challenge finished without a record",
                attempts=max(1, run.attempts),
            )
        record["container_status"] = challenge.container_status
        return record

def render_tsecbench_markdown(report: dict[str, Any]) -> str:
    totals = report.get("totals") or {}
    preflight = report.get("preflight") or {}
    platform = report.get("platform") or {}
    vpn = platform.get("vpn") or {}
    lines = [
        "# XterFusion TSecBench Live Run Report",
        "",
        f"- **Run**: `{report.get('run_id', '')}` | **Status**: `{report.get('status', '')}` | **Scope**: `{report.get('platform_scope', '')}`",
        f"- **Started**: `{report.get('started_at', '')}` | **Finished**: `{report.get('finished_at', '')}` | **Duration**: `{report.get('duration_ms', 0)} ms`",
        f"- **VPN Preflight**: `{'PASS' if preflight.get('ok') else 'FAIL'}` (latency `{preflight.get('latency_ms', 0)} ms`, client `{preflight.get('client_ip', '')}`)",
    ]
    progress_path = platform.get("progress_path") or ""
    if progress_path:
        lines.append(f"- **Progress JSONL**: `{progress_path}`")
    lines.extend(["", "## Totals", ""])
    lines.extend(
        [
            f"- **Selected / Processed**: `{totals.get('selected', 0)}` / `{totals.get('processed', 0)}`",
            f"- **Skipped / Unprocessed**: `{totals.get('skipped', 0)}` / `{totals.get('unprocessed', 0)}`",
            f"- **Solved / Partial / Unsolved**: `{totals.get('solved', 0)}` / `{totals.get('partial', 0)}` / `{totals.get('unsolved', 0)}`",
            f"- **Flags**: `{totals.get('correct_flag_count', 0)}` / `{totals.get('flag_count', 0)}`",
            f"- **Awarded Score**: `{totals.get('awarded_score', 0)}`",
            f"- **Submissions**: accepted `{totals.get('accepted_flags', 0)}`, rejected `{totals.get('rejected_flags', 0)}`, duplicate `{totals.get('duplicate_flags', 0)}`",
            f"- **Fallbacks / Budget-dead continuations**: `{totals.get('fallbacks', 0)}` / `{totals.get('budget_dead_continuations', 0)}`",
            "",
        ]
    )
    if report.get("error"):
        lines.extend([f"> **Error**: `{report.get('error')}`", ""])
    if platform.get("pause", {}).get("reason"):
        pause = platform.get("pause") or {}
        lines.extend(
            [
                f"> **Paused**: `{pause.get('reason', '')}`; remaining `{pause.get('remaining', 0)}`; "
                f"resume with `{platform.get('resume_hint', '')}`",
                "",
            ]
        )
    warnings = report.get("warnings") or []
    if warnings:
        lines.extend(["## Warnings", ""])
        lines.extend([f"- `{w}`" for w in warnings[:50]])
        lines.append("")
    unprocessed = report.get("not_processed_codes") or []
    if unprocessed:
        lines.extend(
            [
                "## Not Processed",
                "",
                ", ".join(f"`{code}`" for code in unprocessed[:80]),
                "",
            ]
        )
    if vpn.get("incidents") or vpn.get("recoveries"):
        lines.extend(
            [
                "## Platform & Resilience",
                "",
                f"- **VPN incidents/recoveries**: `{vpn.get('incidents', 0)}` / `{vpn.get('recoveries', 0)}` (last `{vpn.get('last_state', 'unknown')}`)",
                f"- **Close**: `{platform.get('close', {})}`",
                "",
            ]
        )
    lines.extend(
        [
            "## Per-Challenge Results",
            "",
            "| Challenge | Category | Difficulty | Flags | Awarded | Status | Task | Closed | ms | Turns | Actions | Tokens in/out | Cost | Flags hit |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for item in report.get("challenges") or []:
        metrics = item.get("metrics") or {}
        budget = item.get("budget") or {}
        tokens = "-"
        if metrics.get("tokens_in") is not None or metrics.get("tokens_out") is not None:
            tokens = f"{metrics.get('tokens_in') or 0}/{metrics.get('tokens_out') or 0}"
        cost = metrics.get("cost_usd")
        if cost is None:
            cost_text = "-"
        elif budget.get("cost_known") is False:
            cost_text = "-"
        else:
            cost_text = f"${float(cost):.4f}"
        lines.append(
            f"| `{item.get('unique_code', '')}` | {item.get('category', '-')} | "
            f"{item.get('difficulty', '-')} | {item.get('correct_flag_count_after', 0)}/"
            f"{item.get('flag_count', 0)} | {item.get('awarded_score', 0)} | "
            f"{item.get('status', '-')} | `{item.get('task_id', '')}` | "
            f"{'Y' if item.get('closed') else 'N'} | {item.get('duration_ms', 0)} | "
            f"{metrics.get('turns', '-')} | {metrics.get('actions', '-')} | {tokens} | "
            f"{cost_text} | {metrics.get('flag_hits', '-')} |"
        )
    lines.append("")
    return "\n".join(lines)
