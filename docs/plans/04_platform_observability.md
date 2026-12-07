# 04 — Platform Resilience & Observability Plan (TSecBench driver)

- **Task**: `task-4` — per-challenge isolation + VPN recovery + observability (P1/P2)
- **Owner**: `platform-agent`
- **Phase**: PLAN ONLY (no production code or test changes in this task)
- **Status**: revision 3 — amended per `docs/plans/REVIEW.md` §5.4 (B1–B3 resolved in rev2; B4/B5/R3 applied here); awaiting re-review
- **Implementation task**: `task-9` (write scope: `xterfusion/ctf/tsecbench_driver.py`,
  `xterfusion/ctf/tsecbench_platform.py`, `xterfusion/cli.py`, and the **new**
  `tests/test_tsecbench_platform_resilience.py`; existing tsecbench test files are
  read-only per lead coordination — `tests/test_tsecbench_driver.py` is owned by
  the flag stream). **`task-9` writeScopes should be narrowed to exactly these
  files** (not broad `tests/`).
- **Evidence base**: `docs/reports/tsecbench_pi_all_20261204.json` / `.md`, raw log
  `.temp/tsecbench_pi_all_20261204.log`, `docs/HARNESS_LEVEL_REVIEW_V2.md`,
  `docs/TSEBENCH_REAL_EVAL.md`, and the current source of the three files above.

---

## 0. Executive summary

Four decisions drive the plan:

1. **A platform error must never abort the whole run by default.** A single
   `invalid_state` (`task ... already finished`) currently kills the remaining
   46 of 59 challenges (`tsecbench_driver.py:1861-1872` sets `_abort_reason`;
   `run()` breaks at `:1720-1721`). We introduce a typed error taxonomy,
   per-challenge status state machine, skip/continue semantics, a separate
   `paused` run status, and idempotent close/reconcile semantics. Legacy abort
   behavior stays available via `--abort-on-platform-error`.
2. **VPN is a first-class dependency with a health gate and watchdog.** Today
   `preflight_vpn()` runs exactly once (`tsecbench_platform.py:965-1004`,
   `tsecbench_driver.py:1651-1664`). We add a cheap health probe
   (`GET <vpn_health_url>`), health-gated mutating operations, pause/resume
   with bounded reconnection wait, optional operator-provided reconnect
   command, and resume-from-challenge (not resume-from-run-start).
3. **The run must narrate itself while it runs.** Today the CLI blocks and
   prints one JSON object at the end (`cli.py:520-545`), so the captured
   `.temp/...log` is empty until the report exists. We add line-buffered
   JSONL progress events (file + stderr) and additive per-challenge
   `metrics` (`turns/actions/tokens/cost/fallbacks/limits/flag_hits/error`),
   sourced read-only from `harness_turns` / audit events / a budget snapshot.
   `stdout` remains exactly one JSON object; report schema changes are
   additive only; no DB migration is required in this stream.
4. **Cross-stream contracts are wired here, not re-implemented:** the driver
   calls the flag stream's guarded `finalize_task_flag_status(...)` after
   submissions (§4.9), grants bounded/audited continuation fuel via
   `app.budget.grant_extension(...)` (§4.10), and reads the budget stream's
   exact `app.budget.get_summary(task_id)` interface for per-challenge
   `budget.*` metrics (§6.2). These are the only production-driver dependencies
   of plans 01/02; platform scoring authority is unchanged.

Non-goals: no code in this phase; no management of the OpenVPN process
(optional reconnect hook only); no live Web progress endpoint in `task-9`
(`server.py` is out of its write scope — the progress file is still written
under `reports_dir` and can be surfaced later); no LLM/budget/flag-policy
implementation (owned by tasks 1/2/3).

---

## 1. Evidence and root-cause analysis

### 1.1 What happened on 2026-12-04

| Fact | Evidence |
| --- | --- |
| Run aborted after 13/59 challenges | `tsecbench_pi_all_20261204.json`: `status="aborted"`, `totals.selected=59`, `totals.processed=13`; `.md` line "Selected / Processed: 59 / 13" |
| Abort error is a platform `invalid_state` | `report.error = "invalid_state: task task_2026121xz2liaol8 already finished"` (`json:743-745`); also `warnings[3..4] = close_failed:a-11:invalid_state` |
| Error names a **benchmark** task, not the XterFusion task | `task_2026121xz2liaol8` matches the OpenVPN config filename `task_2026121xz2liaol8_vpn_config.ovpn`; a-11's XterFusion task id is `task_1123d521f979` (`json` a-11 record) |
| a-11 is the fatal challenge | a-11 record: `status="fatal"`, `task_id="task_1123d521f979"`, `container_status="available"`, `closed=false`, `solver.ok=true`, `continuation.error="RemoteDisconnected..."`, `error="task task_2026121xz2liaol8 already finished"` |
| 46 selected challenges never processed | 59 selected − 13 report records = 46 (`a-12…e3-04` block of `selected_codes`) |
| Close/cleanup were retried and duplicated | `unclosed_challenges: ["a-11","a-11"]`; two identical `close_failed:a-11:invalid_state` warnings |
| VPN died ~57 s before the report | VPN server pushed Halt at 10:58:46 and `tun0` disappeared; report finished at `2026-12-04T10:59:43Z` |
| Progress log was empty until the end | `.temp/tsecbench_pi_all_20261204.log` is byte-for-byte the final JSON report; the only stdout write is `print(json.dumps(report...))` at `cli.py:539` |

### 1.2 Root causes in code

| # | Root cause | Location |
| --- | --- | --- |
| R1 | `TSecBenchStateError` / `TSecBenchAuthError` inside `_process_challenge` are treated as run-fatal: sets `_abort_reason`, then `run()` breaks the challenge loop | `tsecbench_driver.py:1861-1872`, `:1714-1721` |
| R2 | `invalid_state` is a single undifferentiated 409 class. The API does not tell the driver whether this means *benchmark task ended*, *challenge already finished*, *container active limit*, or generic conflict; `_looks_like_active_limit` is a substring heuristic | `tsecbench_platform.py:185-187, 251-265`; `tsecbench_driver.py:488-494, 580-595` |
| R3 | `_ensure_started` re-raises state errors after `sync_challenges()`; when the benchmark task is gone, `list` also fails with the same 409 and the run aborts | `tsecbench_driver.py:580-595` |
| R4 | `_refresh_challenge` / `_submit_candidates` / `_continue_for_flags` re-raise `(TSecBenchAuthError, TSecBenchStateError)` from refresh-after-submit; one dead platform task propagates to R1 | `tsecbench_driver.py:1124-1130, 1173-1189, 1380-1385, 1794-1800` |
| R5 | No VPN liveness after the one-shot preflight; no operation is gated on health; no pause, reconnect, or re-validation path; no ability to stop and resume from the current challenge | `tsecbench_platform.py:965-1004`; `tsecbench_driver.py:1651-1664`; `cli.py:492-545` |
| R6 | Close semantics are ambiguous: any error is a warning + `_closed_failures` append. The in-finally close and the end-of-run `auto_close` loop can both attempt the same code, producing duplicate warnings/entries and leaving `_started_codes` dirty | `tsecbench_driver.py:656-691, 1723-1725, 1887-1896` |
| R7 | Resume only reuses `run_id`/`challenge_codes`; there is no per-challenge checkpoint, so an aborted run restarts attempts from the first challenge (the 13 already-tried challenges are re-run) | `tsecbench_driver.py:1570-1591` |
| R8 | No structured progress: no line-buffered events, no per-challenge live state, no heartbeat; the DB row is only updated at `_finish_run` | `tsecbench_driver.py:1457-1550`; `cli.py:539` |
| R9 | Report is weak for post-mortems: per-challenge records lack turns/actions/tokens/cost/fallbacks/limits/flag_hits and structured error fields; totals lack `skipped`/`unprocessed`; the 46 unprocessed challenges appear nowhere | `tsecbench_driver.py:1427-1455, 1483-1499` |

**Conclusion:** R1/R2/R3/R4 are one bug chain (platform-state errors are not
classified and are treated as fatal). R5 is an availability gap (no VPN
liveness). R6/R7/R8/R9 are evidence/audit gaps that make the abort impossible
to observe or resume. All are fixable inside the `task-9` write scope without
touching the LLM/harness/planner streams.

---

## 2. Design principles

1. **Isolate per challenge; fatal only when truly global.** A run-level fatal is
   allowed only for: invalid config/token (before any mutation), mandatory
   preflight failure, operator interrupt, global deadline, and explicit
   `--abort-on-platform-error`. Everything else becomes a per-challenge
   terminal status + continue.
2. **Pause is a first-class outcome.** `paused` means "resumable, resources may
   still exist"; `aborted` keeps its current meaning. Both are distinct from
   `completed`.
3. **Idempotency on the wire.** start/close/submit/reconcile must be safe to
   repeat: submissions rely on the existing `ctf_flag_submissions` ledger and
   the platform duplicate guard; close treats already-stopped/not-found as
   success; reconcile tolerates already-closed containers.
4. **Additive schemas only.** Report keys, progress events, CLI flags, and
   options all extend the existing shapes. No DB migration in this stream.
5. **No secrets or raw flags in progress/log output.** Reuse `mask_secret` and
   `flag_preview`; raw flags only in existing evidence/finding storage.
6. **Testability by injection.** Keep and extend the existing `clock`/`sleeper`
   injection; no real sleeps and no real network in unit tests.

---

## 3. Platform error taxonomy (`tsecbench_platform.py`)

### 3.1 New exception types (subclasses preserve current `except` behavior)

```python
class TSecBenchError(RuntimeError): ...            # unchanged base
class TSecBenchAuthError(TSecBenchError): ...      # unchanged
class TSecBenchStateError(TSecBenchError): ...     # unchanged (generic 409)
class TSecBenchNotFoundError(TSecBenchError): ...  # unchanged

class TSecBenchTaskEndedError(TSecBenchAuthError):
    """Benchmark task ended/finished; list/start/close/hint all fail until a
    new task/VPN session is issued. NEVER emitted for one bad challenge."""
    operation: str
    stale_task_id: str

class TSecBenchChallengeFinishedError(TSecBenchStateError):
    """Single challenge/container is already finished/closed; skip + reconcile."""

class TSecBenchActiveLimitError(TSecBenchStateError):
    """Concurrent-container / resource limit; reconcile a slot then retry once."""

class TSecBenchTransportError(TSecBenchError):
    """Network/VPN caused failure (connect/timeout/EOF/RemoteDisconnected).
    retryable=True; the driver must health-check before retrying."""
```

Compatibility rule: subclasses must keep `isinstance(exc, TSecBenchStateError)`
or `isinstance(exc, TSecBenchAuthError)` true for the classes above, so any
caller written against the old hierarchy keeps working. `TSecBenchTaskEndedError`
inherits `TSecBenchAuthError` because today "task does not exist" is an auth
error (`platform.py:178, 251-252`).

### 3.2 Classification hook

`_error_from_response` currently has no operation context. Add optional
keyword arguments (defaulted, so existing unit tests that call it directly stay
valid):

```python
def classify_invalid_state(message: str, *, operation: str, unique_code: str = "") -> str:
    """Pure, unit-testable. Returns:
       "task_ended" | "challenge_finished" | "active_limit" | "unknown"."""

def _error_from_response(
    status_code: int,
    payload: Any,
    *,
    operation: str = "",          # "list"|"start"|"hint"|"submit"|"close"|"preflight"
    unique_code: str = "",
) -> TSecBenchError:
    ...
```

**Deterministic precedence (applied in this exact order, first match wins).**
This resolves the earlier contradiction: a `task ... already finished` message
is classified as `task_ended` **regardless of operation**, including `list` —
which is exactly the a-11 refresh/`list` path that killed the run. Operation
context only narrows the *challenge-finished* pattern (a bare "already
finished" on `list` can only mean the benchmark task) and the final generic
fallback.

1. **Structured payload code first** (no message guessing):
   - `task_not_found` → `TSecBenchTaskEndedError`
   - `challenge_not_found` → `TSecBenchNotFoundError`
   - `duplicate` → `TSecBenchDuplicateError`
   - `invalid_state` → continue to step 2 (message classification)
   - `validation_error` → `TSecBenchValidationError`; 5xx/503 → existing
     retryable classes/`TSecBenchTransportError` (unchanged).
2. **`invalid_state` message patterns, regardless of operation, in this order:**
   1. `task ... (already finished|ended|expired|closed|not exist)` /
      `任务.*(结束|已完成|不存在)` / `benchmark.*(finished|ended)` →
      `TSecBenchTaskEndedError` (parse `stale_task_id` from the message).
   2. `(challenge|container|题目).*(already (finished|solved|closed)|已(完成|结束|关闭))`
      **and `operation != "list"`** → `TSecBenchChallengeFinishedError`.
   3. existing `_looks_like_active_limit` markers
      (`limit|active|capacity|并发|上限|最多|resource`) →
      `TSecBenchActiveLimitError`.
3. **Unmatched `invalid_state`** → generic `TSecBenchStateError` (driver treats
   it conservatively: challenge `failed` + continue, pause after 5 consecutive
   — §4.3). This includes unmatched `invalid_state` on `list`/`preflight`.

| Signal | Classified as |
| --- | --- |
| `payload.code == "task_not_found"` | `TSecBenchTaskEndedError` (step 1) |
| message `task ... already finished/ended/...` on **any** operation, incl. `list` | `TSecBenchTaskEndedError` (step 2.1) |
| challenge/container already-finished message on `start`/`submit`/`close`/`hint` | `TSecBenchChallengeFinishedError` (step 2.2) |
| limit/capacity markers | `TSecBenchActiveLimitError` (step 2.3) |
| unmatched `invalid_state` (any operation) | `TSecBenchStateError` (step 3) |

The exact a-11 message
`"task task_2026121xz2liaol8 already finished"` therefore maps to
`TSecBenchTaskEndedError` whether it arrives on `list`, `start`, or `close`; a
`list`/refresh failure can never be misread as "one challenge finished", and a
`list` failure must never be downgraded to generic when it carries the
task-ended message.

Transport-level exceptions (`urllib.error.URLError`, `TimeoutError`, `OSError`,
`ssl.SSLError`) keep retrying inside `_request`; after retries are exhausted
raise `TSecBenchTransportError` instead of a generic `TSecBenchError`
(`platform.py:930-963`). `_request` gains `operation: str = ""` (default keeps
old call sites working) and passes it to `_error_from_response`; each public
method (`list_challenges`, `start_challenge`, `get_hint`, `submit_flag`,
`close_challenge`) passes its operation and `unique_code`.

### 3.3 Health probe on the client

Add to `TSecBenchPlatformClient` (same module, no new file):

```python
@dataclass
class VpnHealth:
    ok: bool
    client_ip: str = ""
    latency_ms: int = 0
    checked_at: str = ""
    consecutive_failures: int = 0
    error: str = ""

def check_vpn(self, *, timeout_sec: float = 5.0) -> VpnHealth
    """Non-throwing probe of vpn_health_url. Never masks a failure as success.
    Uses the same direct (proxy-bypassing) transport as preflight_vpn."""

def preflight_vpn(self) -> dict[str, Any]
    """Unchanged signature/semantics: mandatory, raising, used at run start and
    after every VPN-down→up transition. Implemented on top of check_vpn."""
```

`preflight_vpn` keeps raising `TSecBenchVpnPreflightError` with the exact
current message shape (CLI maps it to exit code 2).

---

## 4. Driver resilience (`tsecbench_driver.py`)

### 4.1 Run status and control

```python
@dataclass
class RunControl:
    state: str = "running"          # running|paused|completed|aborted
    pause_reason: str = ""          # vpn_down|benchmark_task_ended|platform_error_storm|operator
    abort_reason: str = ""          # truly fatal only
    current_code: str = ""
    current_phase: str = ""         # start|ready|classify|solve|submit|continue|close
    consecutive_platform_errors: int = 0
    vpn_incidents: int = 0
    pause_started_mono: float = 0.0
```

Report/status transitions:

| Outcome | `report.status` | `report.error` | CLI exit |
| --- | --- | --- | --- |
| all selected processed | `completed` | `""` | 0 |
| global deadline reached (preserve current behavior) | `aborted` (+`abort_reason=deadline_reached`) | reason | 1 |
| preflight failed before any mutation | `preflight_failed` | reason | 2 |
| bad token/config/unknown run id | `failed`/`fatal` | reason | 3 |
| recoverable platform/VPN condition, resumable | **`paused`** (new) | `pause_reason` | **4** (new) |
| explicit `--abort-on-platform-error` + fatal | `aborted` (legacy) | reason | 1 |
| dry run | `dry_run` | `""` | 0 |

`_abort_reason` is now reserved for fatal conditions; a new `_pause_reason`
drives `paused`. This keeps existing consumers (`status in ("completed",
"dry_run")` in `cli.py:540-545`) working, and only adds one new status.

### 4.2 Per-challenge status state machine

Terminal statuses added (all are additive; the old statuses keep meaning):

```
solved | partial | unsolved | unreachable | failed | fatal(legacy only)
skipped_already_finished   # platform says this challenge/container is finished
skipped_not_found          # 404 challenge_not_found
skipped_container_limit    # active-limit persisted after reconcile+retry
skipped_task_ended         # benchmark task gone; run pauses
skipped_resume             # resume-mode excluded it (already attempted/terminal)
```

Statuses `skipped_*` count as `skipped` in totals (not `unsolved`), and they
never set `_abort_reason`.

### 4.3 `_process_challenge` isolation

Keep the public signature and the `try/except/finally` structure, but split the
policy. New helper methods:

```python
@dataclass
class ChallengeRun:
    challenge: TSecBenchChallenge
    phase: str = "start"          # start|ready|classify|solve|submit|continue|close
    solve_started: bool = False   # True immediately before the first _run_solver call
    attempts: int = 0             # bounded retries for start/ready-phase transient errors
    task_id: str = ""
    container_started: bool = False   # set right after _ensure_started succeeds

def _process_challenge(self, challenge, selected_codes, options) -> dict:
    run = ChallengeRun(challenge)
    return self._isolate_challenge(run, selected_codes, options)

def _isolate_challenge(self, run, selected_codes, options) -> dict:
    try:
        while True:
            try:
                return self._process_challenge_once(run, selected_codes, options)
            except (KeyboardInterrupt, SystemExit):
                self._control.abort_reason = "interrupted"
                raise
            except TSecBenchTaskEndedError as exc:
                return self._record_skipped(run, "skipped_task_ended", exc,
                                            pause_reason="benchmark_task_ended")
            except TSecBenchChallengeFinishedError as exc:
                return self._record_skipped(run, "skipped_already_finished", exc)
            except TSecBenchNotFoundError as exc:
                return self._record_skipped(run, "skipped_not_found", exc)
            except TSecBenchActiveLimitError as exc:
                if not run.solve_started and run.attempts < options.challenge_retry_attempts:
                    run.attempts += 1; self._backoff(run, "active_limit"); continue
                return self._record_skipped(run, "skipped_container_limit", exc)
            except TSecBenchTransportError as exc:            # network/VPN
                if (not run.solve_started
                        and run.attempts < options.challenge_retry_attempts
                        and self._health_ok_or_recover(run.phase)):
                    run.attempts += 1; self._backoff(run, "transport"); continue
                return self._pause_for_vpn(run, exc)          # run pauses
            except (TSecBenchAuthError, TSecBenchStateError) as exc:
                if options.abort_on_platform_error:           # legacy escape hatch
                    self._control.abort_reason = f"{exc.code or 'platform_fatal'}: {exc.message}"
                    return self._record_status(run, "fatal", exc)
                self._control.consecutive_platform_errors += 1
                if self._control.consecutive_platform_errors >= options.max_consecutive_platform_errors:
                    return self._pause_for_platform_error_storm(run, exc)
                return self._record_status(run, "failed", exc)      # continue run
            except Exception as exc:  # noqa: BLE001 - one challenge must not kill the run
                return self._record_status(run, "failed", exc)      # current behavior
    finally:
        # Exactly one close attempt per challenge, regardless of retry/skip path.
        if self.auto_close and (run.container_started or run.challenge.unique_code in self._started_codes):
            self._close_once(run.challenge.unique_code)
```

Rules encoded above:

- `run.phase` is updated by `_process_challenge_once` at every phase boundary
  (`start → ready → classify → solve → submit → continue → close`);
  `run.solve_started=True` is set immediately before the first `_run_solver`
  call (no LLM/harness action can have happened before it; the first
  `_run_solver` is the transition point). If `_run_solver` raises/ends without
  submitting, `solve_started` stays True.
- Bounded transport/active-limit retries are allowed **only while
  `not run.solve_started`**. After solve starts, a transient error is terminal
  for that challenge (recorded `failed`/`skipped_*`, run continues) — this is
  what guarantees no double-solve, double-submit, or duplicate evidence.
- On success the driver resets `self._control.consecutive_platform_errors = 0`
  (done by `_process_challenge_once`'s successful return path).
- `TSecBenchTaskEndedError` → `skipped_task_ended` **and** run pause; the
  remaining selected codes get `not_processed` in the report (see §4.7).
- `TSecBenchChallengeFinishedError` / `TSecBenchNotFoundError` → skip this
  challenge only, best-effort `_reconcile_challenge(code)`, continue.
- Unknown/generic platform state errors → challenge `failed`, continue; pause
  only after `max_consecutive_platform_errors` (default 5) because repeated
  generic state errors usually mean the VPN/task is gone.
- `TSecBenchTransportError` → health-check; healthy means transient, retry
  bounded; unhealthy means VPN pause.
- `finally` holds the single close attempt; close semantics are §4.5.
- Generic exceptions keep the current isolation behavior (`except Exception` at
  `:1873-1886`).

### 4.4 Start semantics (explicit matrix)

| Platform response | Driver action |
| --- | --- |
| `200` + `container_addr` | current behavior (`_ensure_started`) |
| `200` + no addr, then `stopped`/timeout | current readiness loop; then `_ChallengeUnreachable` → `restart_attempts` close/start → `unreachable` (unchanged) |
| `TSecBenchChallengeFinishedError` | `skipped_already_finished`; refresh + close if still available; continue |
| `TSecBenchActiveLimitError` | `_close_available_excluding()` bounded reconcile (existing logic, keep), `sync_challenges()`, retry start **once**; still limited → `skipped_container_limit` (not fatal) |
| `TSecBenchTaskEndedError` | `skipped_task_ended` + `pause_reason="benchmark_task_ended"` |
| `TSecBenchTransportError` | health-check; healthy → bounded retry; unhealthy → VPN pause |
| generic `TSecBenchStateError` | sync once; if sync also state/transport error → pause; else `failed` + continue |

`_ensure_started` returns `StartOutcome(addresses, status, attempts, resumed,
error)` so the caller can distinguish `started|already_running|skipped|paused`
without exceptions for expected states.

### 4.5 Close semantics (idempotent, single attempt per code)

```python
@dataclass
class CloseOutcome:
    unique_code: str
    status: str          # closed|already_stopped|not_found|deferred|unclosed
    attempts: int = 1
    error_code: str = ""
    error: str = ""
```

- `TSecBenchChallengeFinishedError` / `TSecBenchNotFoundError` / generic
  `invalid_state` **when a subsequent `list_challenges()` shows
  `container_status == "stopped"` or the challenge is absent** → `already_stopped`
  / `not_found`, treated as closed (no warning).
- `TSecBenchTaskEndedError` / `TSecBenchTransportError` during close → `deferred`
  (do not pretend closed; do not spam retries).
- Only `unclosed` appends to `_closed_failures`; dedupe with
  `list(dict.fromkeys(...))` at report time.
- **Single close point:** `_process_challenge_once.finally` calls
  `_close_challenge(...)` once if `auto_close`. The end-of-run
  `auto_close` loop only processes codes still present in `_started_codes` and
  not already closed in this run (`_close_outcomes` map); it never re-attempts a
  code that was already attempted and classified `deferred`/`unclosed` unless a
  fresh `list_challenges()` succeeds and reports the container available.
  This kills the a-11 duplicate (`unclosed_challenges: ["a-11","a-11"]`).
- Keep `--keep-containers` semantics: `container_kept=True`, no close, and the
  code stays in `unclosed_challenges`? No — kept containers are intentional;
  record them under `container_kept_codes` instead of `unclosed_challenges`.

### 4.6 Reconcile semantics

```python
@dataclass
class ReconcileReport:
    ok: bool = True
    closed: list[str] = field(default_factory=list)
    already_stopped: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)
    fatal_code: str = ""      # task_ended|transport|auth
    error: str = ""
```

- Reconcile never raises for per-challenge failures; returns a report. The
  driver decides: auth/task-ended → pause/fatal; transport → pause; individual
  failures → warning + continue.
- Reconciled at run start (current), **after VPN recovery**, **before resume**,
  and best-effort at end of a paused run (only if health is up).
- `already_stopped` is success (audit `tsecbench_orphan_already_stopped`), not a
  warning.
- Active-limit path reuses this reconcile (slot freeing) with a hard cap of one
  pass per challenge attempt.

### 4.7 Run loop and unprocessed accounting

```python
for index, challenge in enumerate(selected, 1):
    if self._deadline_hit(): self._abort_reason = "deadline_reached"; break
    record = self._process_challenge(challenge, selected_codes, options)
    report["challenges"].append(record)
    if self._pause_reason: break
    if self._abort_reason: break

# after loop:
report["not_processed_codes"] = [
    c.unique_code for c in selected[len(report["challenges"]):]
]
```

- On pause: statuses of unprocessed challenges are **not fabricated** as
  records; they are listed under `not_processed_codes` (and a single
  `challenge_skipped` progress event per code is optional; default only a
  summary event, to keep JSONL small for 46+ codes).
- Best-effort final close/reconcile only if `auto_close` and health is up;
  otherwise leave for `tsecbench-cleanup` and report
  `close_deferred`/`unclosed_challenges` accurately.
- Stats for a-11-style incident become explicit: `totals.selected=59`,
  `totals.processed=13`, `totals.skipped=...`, `totals.unprocessed=46`,
  `platform.pause.reason="benchmark_task_ended"`, `resume_hint`.
- **Initial sync failure is not automatically fatal:** `sync_challenges()` at
  run start (`tsecbench_driver.py:1670-1677`) now follows the same taxonomy:
  `TSecBenchTaskEndedError`/`TSecBenchTransportError` → `paused` with
  `error="benchmark_task_unavailable"` (exit 4, resume hint, no mutations);
  `TSecBenchAuthError` with a bad/expired token and config errors → `failed`/
  `fatal` exit 3 (unchanged); protocol/validation errors → `failed` exit 1.
  This keeps the §2.1 principle consistent before and after selection.

### 4.8 Resume-from-challenge

New options (additive, `TSecBenchRunOptions.from_dict` tolerates missing keys):

```python
resume_mode: str = "retry-unsolved"   # retry-unsolved|only-unattempted|restart
```

- `retry-unsolved` (default; matches today's effective behavior): skip only
  platform-completed (`is_completed` or `correct_flag_count>=flag_count`);
  process `unsolved/partial/failed/skipped_*`; the existing
  `ctf_flag_submissions` ledger prevents duplicate submissions.
- `only-unattempted`: skip codes whose cached `attempt_count > 0` for this
  platform scope **or** that have a terminal status for this run. Best for
  "continue after VPN/task outage" once the platform task is available again.
- `restart`: process every incomplete selected code (explicit reset).
- Per-challenge resume: `_ensure_task` already reuses a RUNNING/PAUSED task with
  identical `container_addrs` (`:834-864`). Extend the record with
  `resumed=True` and `resume_phase` so the report distinguishes a fresh attempt
  from a resumed one.
- The run report gets an additive block:

```json
"resume": {
  "from_run_id": "tsbrun_...",
  "mode": "only-unattempted",
  "skipped_codes": ["a-10"],
  "retried_codes": ["a-06"],
  "resumed_challenge": "a-11"
}
```

- Persist enough checkpoint data without a migration: existing
  `tsecbench_challenges.status/attempt_count/last_task_id` plus the previous
  run's `report_json` (already stored in `tsecbench_runs`) + progress JSONL.
  `_build_resume_plan(run_id, selected)` reads that; if `report_json` is corrupt
  it degrades to `restart` behavior with a warning.

### 4.9 Flag finalizer integration (required by plan 02 Q6, `task-7`)

Plan 02's completion gate makes `Orchestrator.run_task` finalize a solved CTF
task as `PAUSED pending_submission` (the verified candidate is submitted by the
driver *after* `run_task` returns). Without a post-submission finalizer, solved
challenges stay locally `PAUSED` even though the platform accepted the flag.
The platform stream therefore owns the only production-driver call site:

```python
def _finalize_flag_status(self, task_id: str) -> str:
    """After the final submissions/_update_ctf_meta of a challenge.

    Guarded import: flag_policy lands in task-7, after platform Phase A; the
    driver must behave exactly as before when it is absent.
    """
    if not task_id:
        return ""
    try:
        from xterfusion.runtime.flag_policy import finalize_task_flag_status
    except ImportError:                      # Phase A before task-7 lands
        return ""
    # Exact signature per plan 02 §5.3: (store, control, exploration, task_id).
    # If plan 02's B1 amendment adds an optional evidence parameter, pass it
    # only when accepted (inspect.signature) to stay forward-compatible:
    #   finalize(..., evidence_store=self.app.evidence)
    try:
        return finalize_task_flag_status(
            self.app.store, self.app.control, self.app.exploration, task_id
        )
    except Exception as exc:                 # never fail a challenge on finalize
        self._warnings.append(
            f"flag_finalize_failed:{task_id}:{type(exc).__name__}:{str(exc)[:200]}"
        )
        return ""
```

- **Call site:** `_process_challenge_once`, immediately after the final
  `_update_ctf_meta(task_id, challenge)` (after the continuation loop and final
  refresh; current code at `tsecbench_driver.py:1816`), guarded by `task_id`
  and run only when a task exists. Call again after a continuation round that
  accepts a flag only if that round happens before the final call — the single
  final call already covers all accepts because `_accepted_flags` is reflected
  into `ctf_flag_submissions` synchronously.
- **Semantics:** helper is idempotent (plan 02 test #33: second call is a
  no-op); it sets `COMPLETED` with `reason="flag_objective_satisfied"` only when
  all required flags are accepted, otherwise leaves `PAUSED` with
  `flag_objective_incomplete;remaining=x/y` for the continuation round.
- **Scoring authority unchanged:** platform `is_completed`/`correct_flag_count`/
  `awarded_score` remain authoritative for the driver report; the finalizer only
  reconciles the *local* task status so WebUI/report/observability agree.
- Record `flag_finalized`/`flag_finalize_skipped` in progress and the
  per-challenge `flags` block (§6.3); audit
  `tsecbench_flag_finalized {task_id, status, reason}`.

### 4.10 Continuation budget extension (required by plan 02 Q3, plan 01 §14.3)

Under the global task budget (plan 01), a continuation round reuses the same
task budget row; without extension every round after the first is budget-dead.
The driver grants bounded, audited fuel before each continuation round:

```python
def _grant_continuation_extension(self, task_id: str, round_index: int) -> dict:
    actions = int(self.continuation_extension_actions)     # option, default 20
    wall_sec = float(self.continuation_extension_wall_sec) # option, default 120.0
    if actions <= 0 and wall_sec <= 0:
        self._audit("tsecbench_continuation_budget_dead",
                    {"task_id": task_id, "round": round_index,
                     "reason": "extension_disabled"})
        return {"granted": False, "reason": "extension_disabled"}
    if not hasattr(self.app.budget, "grant_extension"):
        self._audit("tsecbench_continuation_budget_dead",
                    {"task_id": task_id, "round": round_index,
                     "reason": "budget_manager_without_extension"})
        return {"granted": False, "reason": "budget manager has no grant_extension"}
    # Bounded before the call; BudgetLedger clamps again to max_extension_*.
    actions = max(0, min(actions, self._max_extension_actions()))      # default 200
    wall_sec = max(0.0, min(wall_sec, self._max_extension_wall_sec())) # default 1800
    before = self._budget_summary(task_id)   # plan-01 helper, defined in §6.2
    try:
        snapshot = self.app.budget.grant_extension(
            task_id,
            actions=actions or None,
            wall_sec=wall_sec or None,
            reason="tsecbench_continuation_round",
            actor="tsecbench_driver",
        )
    except Exception as exc:      # never fail a challenge on extension
        self._warnings.append(f"continuation_extension_failed:{task_id}:{exc}")
        return {"granted": False, "reason": f"{type(exc).__name__}: {exc}"}
    self._audit("tsecbench_continuation_extension",
                {"task_id": task_id, "round": round_index,
                 "actions": actions, "wall_sec": wall_sec,
                 "snapshot": snapshot.to_dict() if hasattr(snapshot, "to_dict") else {}})
    return {"granted": True, "actions": actions, "wall_sec": wall_sec}
```

- Called in `_continue_for_flags` **before each** continuation `_run_solver`
  (current loop `tsecbench_driver.py:1377-1424`), with `round_index` 1..N.
- Defaults (additive `TSecBenchRunOptions`): `continuation_extension_actions=20`,
  `continuation_extension_wall_sec=120.0` (one small round of fuel);
  CLI `--continuation-extension-actions/--continuation-extension-wall-sec`.
  `0` disables the grant; the round then runs on the existing budget and a
  `tsecbench_continuation_budget_dead` audit is written before `_run_solver`
  (not a silent bypass).
- `_max_extension_actions()` / `_max_extension_wall_sec()` read
  `getattr(self.app.budget, "config", None)` fields
  `max_extension_actions`/`max_extension_wall_sec` with plan-01 defaults
  (200 / 1800); the ledger clamps again, so the driver cannot exceed caps.
- Budget-dead outcome handling: `_run_solver`'s return is extended with
  `stop_reason` (from `outcome.get("stop_reason")`) and `budget` snapshot (when
  present). If a continuation round returns `status="paused"` and
  `stop_reason` starts with `budget_exhausted_`, `_continue_for_flags` records
  `continuation["budget_exhausted"]=True` + `stop_reason` and stops the
  continuation loop (normal partial result, per plan 01 §14.1) instead of
  burning further rounds.
- Report: per-challenge `budget` block (§6.3) plus `continuation` gains
  `extensions: [{round, granted, actions, wall_sec, reason|error}]`; totals gain
  `budget_extensions` and `budget_dead_continuations`.

---

## 5. VPN watchdog, health-gated operations, pause/resume

### 5.1 Health monitor

```python
@dataclass
class VpnHealth: ...        # §3.3 (in tsecbench_platform.py)

class TSecBenchHealthMonitor:
    def __init__(self, client, *, interval_sec=15.0, probe_timeout_sec=5.0,
                 clock=time.monotonic, sleeper=time.sleep): ...
    def check(self, *, force: bool = False) -> VpnHealth      # cached ≤ interval
    def require(self, operation: str) -> None                  # raises _VpnUnavailable
    def wait_healthy(self, *, timeout_sec: float) -> VpnHealth # bounded polling
    def snapshot(self) -> VpnHealth
```

Lives in `tsecbench_platform.py` to stay inside the `task-9` file scope.
Driver constructs it with the same injected `clock`/`sleeper` it already
accepts (`__init__` at `:161-176`), so tests control time exactly.

### 5.2 Health-gated operations

| Operation | Gate | On unhealthy |
| --- | --- | --- |
| `preflight` | always required | fatal `preflight_failed` (exit 2), unchanged |
| `list_challenges` (sync/reconcile/refresh) | gate before call; if down, use cached list for non-mutating decisions | suspend challenge, pause run |
| `start_challenge` | **mutating**: require healthy + preflight revalidated after recovery | no call; pause |
| `get_hint` | require healthy | skip hint, continue |
| `submit_flag` | **mutating, non-idempotent-risk**: require healthy; never send while down | do not send; record `submit_deferred`; retry only after ledger/list reconciliation |
| `close_challenge` | best-effort: require healthy; on down → `deferred` | defer to cleanup/reconcile |

`submit_flag` special case: a transport error after the request may mean the
platform accepted the flag. The driver must **not** blind-retry. New flow:

1. transport error → record submission status `unknown_transport` in
   `ctf_flag_submissions` (new status string, additive) and progress
   `submit_unknown`;
2. on next healthy moment, `list_challenges()` + `_already_accepted()` check;
   if the flag is accepted/duplicate → record accepted; if not → it may be
   retried once with cooldown;
3. never twice without an intervening successful list.

### 5.3 Watchdog modes

- **Synchronous gate (always on):** every platform call goes through
  `_platform_op(operation, fn)`; cheap cached probe. This is the core fix.
- **Background heartbeat (default on in CLI, injectable):**
  `--vpn-watchdog/--no-vpn-watchdog`; a daemon thread probes every
  `--vpn-probe-interval-sec` (default 15) and updates `VpnHealth` + progress
  `vpn_state` events while the solver runs (this is what would have detected
  the 10:58:46 Halt during the long a-11 solve). The thread is created only when
  enabled; tests disable it and call `check()` directly.
  **Limitation (documented):** the watchdog cannot interrupt a long
  `_run_solver` / harness subprocess. It detects and records the drop; the
  **next platform operation** (submit/refresh/close/continuation) hits the
  health gate and pauses the run. This is exactly the observed a-11 shape
  (solve finished, then refresh/submit hit the dead VPN/task). A solver-side
  health check (passing the monitor into the harness loop) is a later,
  optional optimization, not required for this stream.
- **Reconnect (optional, operator-defined):** `--vpn-reconnect-cmd` /
  `TSECBENCH_VPN_RECONNECT_CMD`. Executed with `shlex.split`, `subprocess.run`,
  60 s timeout, captured output sanitized into progress/audit. At most
  `--vpn-reconnect-attempts` (default 1) per incident; **no built-in OpenVPN
  commands** — the container/range owner decides how to reconnect. Without a
  command the run pauses and prints the resume hint.

### 5.4 Pause/resume sequence

```
VPN down detected
  ├─ emit vpn_state down; run.state=paused; pause_reason=vpn_down; start pause timer
  ├─ mark current challenge "waiting_vpn" (not failed); remember code + phase
  ├─ poll check_vpn() every ~2 s (bounded by --vpn-reconnect-timeout-sec, default 180)
  │    ├─ optional reconnect cmd (once)
  │    └─ heartbeat progress events (elapsed, consecutive_failures)
  ├─ healthy again
  │    ├─ full preflight_vpn() (raises → stay paused)
  │    ├─ sync_challenges() + reconcile
  │    ├─ resume current challenge:
  │    │    ├─ container still available + reachable → resume from next phase
  │    │    │   (same XterFusion task via existing _ensure_task resume path)
  │    │    └─ container gone/stopped → close/reconcile then start this same
  │    │        challenge once (attempt_count += 1), never silently advance
  │    └─ emit vpn_state up + challenge_phase resumed; run.state=running
  └─ timeout → emit run_paused; finish_run(status="paused",
       error="vpn_down", resume_hint="xterfusion tsecbench-run --resume <id>
       --resume-mode only-unattempted"); exit 4; best-effort close/reconcile
```

If `--abort-on-platform-error` is set, the legacy behavior is preserved:
the run aborts (used for reproducing old reports / strict CI).

---

## 6. Structured progress and per-challenge report metrics

### 6.1 Progress writer

New helper class in `tsecbench_driver.py`:

```python
PROGRESS_SCHEMA = "xf.tsecbench.progress/1"

class RunProgressWriter:
    def __init__(self, *, run_id: str, path: Path | None,
                 stream: TextIO | None, clock=time.monotonic, enabled=True): ...
    def emit(self, event_type: str, data: dict | None = None, *,
             code: str = "", task_id: str = "", phase: str = "") -> None
    def close(self) -> None
```

- File opened `open(path, "a", encoding="utf-8", buffering=1)` → **line
  buffered**; `flush()` after every event; `os.fsync` only on
  `challenge_finished`/`run_finished` (cheap durability without I/O storms).
- Event envelope: `{"schema", "ts" (UTC ISO), "run_id", "seq" (monotonic),
  "type", "code", "task_id", "phase", "data"}`.
- Default destinations:
  - file: `<output_json with suffix .progress.jsonl>` if `--output-json` is
    given, else `<reports_dir>/tsecbench_run_<run_id>.progress.jsonl` (Web path
    automatically works because `_run_tsecbench_async` passes `reports_dir`,
    `server.py:524-526`; no `server.py` change needed);
  - stderr: human-readable single-line events (`[tsb] <type> <code> ...`),
    unless `--no-progress`;
  - `--progress-stdout` opts into JSONL on stdout (not default, because stdout
    stays machine-parseable final JSON);
  - `--progress-jsonl PATH` / `--no-progress-jsonl` override the file.
- Failure of any progress write appends
  `progress_write_failed:<error>` to `_warnings` and never fails the run.

Event types (v1, extensible — readers must ignore unknown types/fields):

| `type` | Emitted when | Key `data` |
| --- | --- | --- |
| `run_started` | after preflight + selection | `selected`, `order`, `dry_run`, `resume`, `base_url_host`, `platform_scope` |
| `preflight_ok` / `preflight_failed` | preflight | `latency_ms`, `client_ip`, `error` |
| `vpn_state` | health transitions | `state` (`up|down|recovering`), `consecutive_failures`, `waited_ms` |
| `run_paused` / `run_resumed` | pause transitions | `reason`, `next_code`, `remaining`, `resume_hint` |
| `heartbeat` | every ~30 s or every phase | `processed`, `remaining`, `state`, `elapsed_ms`, `current_code` |
| `challenge_selected` | loop iteration | `index`, `total`, `difficulty`, `flag_count` |
| `challenge_started` | before start call | `attempt`, `resumed` |
| `container_ready` | readiness probe ok | `container_addr`, `protocol`, `initial_http_status` |
| `challenge_phase` | phase transitions | `phase` (`start|ready|classify|solve|submit|continue|close`), `status`, `duration_ms` |
| `challenge_finished` | record ready | `status`, `awarded`, `flags_after`, `duration_ms`, `task_id`, `closed` |
| `challenge_skipped` | skip terminal | `reason` (`already_finished|task_ended|not_found|container_limit|resume`) |
| `platform_error` | classified error | `operation`, `error_code`, `recoverable`, `message` (sanitized), `consecutive` |
| `submit_unknown` | submit transport ambiguity | `preview`, `attempt` |
| `run_finished` | end | `status`, `totals`, `report_paths`, `duration_ms`, `progress_path` |

Sanitization: never include `BENCHMARK_TOKEN`, `Authorization`, raw flag
values; flags only via `flag_preview()`; error messages truncated to 300 chars
and passed through `mask_secret` for the token literal.

### 6.2 Per-challenge `metrics` (additive report field)

`_report_record` gains an additive block (existing keys untouched):

```json
"metrics": {
  "available": true,
  "turns": 3,
  "actions": 22,
  "actions_planned": 30,
  "duplicates_skipped": 4,
  "tokens_in": 408768,
  "tokens_out": 42986,
  "cost_usd": 0.1671,
  "cost_source": "budget.get_summary",
  "fallbacks": 1,
  "fallback_reasons": ["no_new_facts"],
  "limits_hit": ["actions_per_task", "empty_plan_retry"],
  "limit_values": {"max_actions_per_task": 60},
  "flag_hits": 2,
  "flag_previews": ["flag{7c87a...cc3cf}"],
  "candidates_found": 1,
  "submissions": {"attempted": 1, "accepted": 1, "rejected": 0, "duplicates": 0},
  "budget_exhausted": false,
  "source": "harness_turns+audit+budget"
}
```

Plus the per-challenge **`budget` block** (plan 01 owns the key set; the
platform driver only mirrors it — do not invent budget fields):

```json
"budget": {
  "available": true,
  "cost_known": true,
  "unknown_cost_events": 0,
  "actions_used": 22,
  "actions_limit": 100,
  "remaining_actions": 78,
  "wall_used_sec": 412.5,
  "wall_limit_sec": 600.0,
  "remaining_wall_sec": 187.5,
  "tokens_total": 451754,
  "cost_used_usd": 0.1671,
  "exhausted": false,
  "exhausted_dimension": "",
  "exhaust_reason": "",
  "stop_reason": "",
  "budget_exhausted": false
}
```

And structured error fields (top-level `error` string stays for compatibility):

```json
"error": "invalid_state: task ... already finished",
"error_code": "invalid_state",
"error_phase": "submit",
"error_operation": "list",
"error_recoverable": false,
"attempts": 2,
"platform": {
  "start": {"attempts": 1, "status": "started"},
  "close": {"status": "deferred", "attempts": 1, "error_code": "invalid_state"},
  "task_ended": true,
  "resumed": false
}
```

`ChallengeMetricsCollector` (new, driver-local, defensive):

- `harness_turns`: one aggregate `SELECT COUNT(*), SUM(tokens_in),
  SUM(tokens_out), SUM(cost_usd), SUM(actions_completed),
  SUM(actions_planned), SUM(duplicates_skipped) FROM harness_turns WHERE
  task_id=?` (table exists, `storage/db.py:226-247`).
- audit events: `harness_action_limit`, `harness_time_limit`,
  `harness_action_capped`, `harness_empty_plan`, `harness_fallback`,
  `harness_model_fallback`, `harness_duplicate_action_skipped`,
  `harness_turn` (cost_source/provider), plus budget event names supplied by
  the budget stream (`budget_exhausted`, `budget_extended`).
- `flag_hits` = number of distinct candidate flag values found
  (`len(_collect_candidates(...))`) + accepted flags; previews are already safe.
- **Budget read helper — exact plan-01 contract (defined here, used by §4.10
  and this collector):**

```python
def _budget_summary(self, task_id: str) -> dict[str, Any]:
    """Plan-01 read interface. Returns a BudgetSnapshot.to_dict() superset
    with legacy aliases (action_count==actions_used,
    cost_usd==cost_used_usd, ...). Defensive: [] when the budget stream's
    Phase A/B has not landed or the task has no row."""
    if not task_id:
        return {}
    manager = getattr(self.app, "budget", None)
    if manager is None:
        self._warnings.append("metrics_unavailable:budget")
        return {}
    get_summary = getattr(manager, "get_summary", None)
    if not callable(get_summary):
        snapshot = getattr(manager, "snapshot", None)
        if not callable(snapshot):
            self._warnings.append("metrics_unavailable:budget")
            return {}
        try:
            snap = snapshot(task_id)
            return snap.to_dict() if hasattr(snap, "to_dict") else {}
        except Exception:
            self._warnings.append("metrics_unavailable:budget")
            return {}
    try:
        summary = get_summary(task_id)
        return dict(summary) if isinstance(summary, dict) else {}
    except Exception:
        self._warnings.append("metrics_unavailable:budget")
        return {}
```

  - `stop_reason`/`budget_exhausted` fields: the collector also carries the
    latest `_run_solver` outcome values into the per-challenge record
    (`_run_solver` return gains `stop_reason`, `budget` — see §4.10), so a
    challenge that ends `PAUSED budget_exhausted_*` is visible even before the
    next `get_summary` refresh.
  - If `_budget_summary` returns `{}`:
    `budget.available=false`, `budget.cost_known`/numeric fields `null`, and
    `metrics.available=false` for cost fields, with
    `metrics_unavailable:budget` in warnings. Never fake `$0`.
- `cost_usd` is `null` (not 0) when no usage data exists **or**
  `budget.cost_known == false` (plan 01 I6/Q8: `unknown_cost_events > 0` means
  USD is best-effort) — matching the V2 rule "unknown ≠ 0"
  (`HARNESS_LEVEL_REVIEW_V2.md` P1-1). `cost_source` ∈
  `budget.get_summary|harness_turns|unknown|unavailable`.
- If `harness_turns` or `budget_ledger` does not exist / query fails
  (`sqlite3.OperationalError`): `metrics.available=false`, numeric fields
  `null`, warning `metrics_unavailable:<reason>`; the run continues.

**Report namespace ownership (binding, aligns with plan 01/02):**

| Namespace | Owner | Content |
| --- | --- | --- |
| `platform.*` (per-challenge `platform` + run-level `platform`) | platform stream | start/close/reconcile outcomes, pause/VPN incidents, resume hint, progress path, `not_processed_codes` |
| `metrics.*` (per-challenge) | platform stream | turns/actions/tokens/cost/fallbacks/limits/flag_hits/submissions/`available` |
| `budget.*` (per-challenge `budget` + run-level budget totals) | budget stream (plan 01) | `BudgetSnapshot.to_dict()` keys + `cost_known`, `unknown_cost_events`, `exhaust_reason`, `budget_exhausted`; platform only mirrors |
| `flags.*` (per-challenge `flags` block) | flag stream (plan 02) | finalizer status/reason, ledger summary if exposed; platform only mirrors |
| cost totals (`totals.cost_*`) | budget stream | platform must not compute a second cost total |

Unknown cost remains `null` in every namespace; no invented zeros.

### 6.3 Totals and run-level additions (additive)

```json
"totals": {
  "selected": 59, "processed": 13,
  "solved": 4, "partial": 0, "unsolved": 9,
  "skipped": 1, "unprocessed": 46,
  "fatal": 1, "platform_errors": 1, "vpn_incidents": 1,
  "fallbacks": 2, "budget_exhausted_challenges": 0,
  "correct_flag_count": 4, "flag_count": 24,
  "awarded_score": 1800, "accepted_flags": 4,
  "rejected_flags": 0, "duplicate_flags": 0
}
```

Existing keys keep their current computation (notably `processed` stays
`len(report["challenges"])`, so old dashboards do not change meaning).
`platform` block added at run level:

```json
"platform": {
  "vpn": {"last_state": "down", "incidents": 1,
           "recoveries": 0, "last_error": "..."},
  "pause": {"reason": "benchmark_task_ended", "at": "...",
             "next_code": "a-12", "remaining": 46},
  "resume_hint": "xterfusion tsecbench-run --resume tsbrun_... --resume-mode only-unattempted",
  "progress_path": "/.../tsbrun_....progress.jsonl",
  "close": {"attempted": 1, "closed": 12, "deferred": 1, "unclosed": 1}
}
```

### 6.4 Markdown report

`render_tsecbench_markdown` stays backward-compatible (renders legacy reports
with no metrics — existing `test_markdown_rendering` must keep passing) and
adds:

- per-challenge columns after the existing ones: `Turns | Actions | Tokens
  in/out | Cost | Flags hit` (`-`/`null` rendered as `-`);
- a `## Platform & Resilience` section: VPN incidents, pause reason, skipped
  codes, `not_processed_codes`, unclosed containers, progress path;
- a `## Progress` line pointing at the JSONL path.

---

## 7. CLI changes (`xterfusion/cli.py`) — additive and backward compatible

New `tsecbench-run` flags (all optional; old invocations behave as today unless
a new default changes resilience, see note):

| Flag | Default | Effect |
| --- | --- | --- |
| `--progress-jsonl PATH` | derived (see 6.1) | JSONL progress destination |
| `--no-progress-jsonl` | off | disable the JSONL file |
| `--progress-stdout` | off | emit JSONL events on stdout **for humans only** (breaks machine parsing; documented) |
| `--no-progress` | off | no stderr progress lines |
| `--vpn-watchdog/--no-vpn-watchdog` | on (CLI) | background heartbeat thread |
| `--vpn-probe-interval-sec` | 15 | heartbeat/gate interval |
| `--vpn-reconnect-timeout-sec` | 180 | max wait in a VPN incident before pausing |
| `--vpn-reconnect-cmd` | env | operator reconnect command (`TSECBENCH_VPN_RECONNECT_CMD`) |
| `--vpn-reconnect-attempts` | 1 | attempts per incident |
| `--challenge-retry-attempts` | 2 | bounded retry for transient start/ready errors |
| `--max-consecutive-platform-errors` | 5 | pause on platform error storm |
| `--abort-on-platform-error` | off | **legacy mode**: any auth/state error aborts the run as today |
| `--resume-mode {retry-unsolved,only-unattempted,restart}` | `retry-unsolved` | resume-from-challenge semantics (§4.8) |

`TSecBenchRunOptions` gets matching fields with defaults +
`from_dict`/`to_dict` support; unknown keys in old Web payloads are ignored
(existing `from_dict` behavior).

Exit codes (existing table preserved, one addition):

| Code | Meaning |
| --- | --- |
| 0 | `completed` / `dry_run` |
| 1 | `failed` / `aborted` / unexpected exception |
| 2 | `preflight_failed` |
| 3 | config / token / unknown resume run |
| **4** | **`paused`** (recoverable; see `report.platform.resume_hint`) |

`stdout` contract unchanged: exactly one JSON report object at the end
(`cli.py:539`). Progress goes to stderr/file. `tsecbench-preflight`,
`tsecbench-list`, `tsecbench-status`, `tsecbench-cleanup` are unchanged
(cleanup could later gain `--wait-vpn`, out of scope).

`tsecbench-run` also prints a one-line stderr hint at the end when paused:
`run paused (<reason>); resume with: xterfusion tsecbench-run --resume <id>
--resume-mode only-unattempted`.

---

## 8. Tests

### 8.0 Test-file ownership (coordination with flag stream)

**Do not edit `tests/test_tsecbench_driver.py`** — the flag stream owns it for
the multi-flag E2E regression (lead coordination, 2026-12-04). All new platform
tests live in **one new file, `tests/test_tsecbench_platform_resilience.py`**,
which keeps write scopes disjoint. The existing files
`tests/test_tsecbench_platform.py`, `tests/test_tsecbench_driver.py`,
`tests/test_tsecbench_cli.py`, `tests/test_tsecbench_web.py` are read-only
regression baselines for this stream (run them, do not modify them).

### 8.1 Fake platform and fault injection (self-contained, new file)

The new file defines its own minimal contract-faithful fake instead of
importing `FakeTSecBenchApi` from the flag-owned file (avoids cross-test
coupling and import-order churn); copy the five-endpoint/VPN-health shape from
`tests/test_tsecbench_driver.py:35-130` as the starting point:

```python
@dataclass
class Fault:
    operation: str                 # list|start|submit|close|hint
    status: int = 409
    code: str = "invalid_state"
    message: str = "..."
    times: int = 1
    match_code: str = ""           # inject only for this unique_code

class ResilienceFakeApi:           # local to the new test file
    def fail(self, operation, **kw) -> None
    def set_health(self, status: str) -> None      # "ok"|"down"
    def task_ended(self) -> None                   # all endpoints return 409 invalid_state
    def already_finished(self, code) -> None
    def close_mode(self, mode) -> None             # ok|invalid_state|already_closed
    def mutating_calls(self) -> list[tuple[str, str]]   # assert no mutation while VPN down
```

All tests keep using `clock=... / sleeper=lambda s: fake_clock.advance(s)` (the
driver already supports both, `tsecbench_driver.py:161-176`), so no real waits.

### 8.2 New platform/unit tests (`tests/test_tsecbench_platform_resilience.py`)

1. `test_invalid_state_classification_task_ended` — message
   `"task task_x already finished"` → `TSecBenchTaskEndedError`,
   `stale_task_id == "task_x"`; `isinstance(..., TSecBenchAuthError)`.
2. `test_invalid_state_classification_challenge_finished` — challenge message
   → `TSecBenchChallengeFinishedError` (isinstance of `TSecBenchStateError`).
3. `test_invalid_state_classification_active_limit` — limit markers →
   `TSecBenchActiveLimitError`.
4. `test_invalid_state_unknown_stays_generic_state_error`.
5. `test_operation_context_passed_to_classifier` — **challenge-finished-style
   message on `list` stays generic** `TSecBenchStateError` (a list failure must
   not be misread as one challenge finishing), **and the positive case:
   task-ended message on `list` is `TSecBenchTaskEndedError`** (exact a-11
   refresh path). Assert both in one test or two (`_list_task_ended_positive`).
6. `test_exact_a11_message_on_list_start_close` — the literal message
   `"task task_2026121xz2liaol8 already finished"` classifies as
   `TSecBenchTaskEndedError` with `stale_task_id == "task_2026121xz2liaol8"`
   on `list`, `start`, and `close`; never generic, never
   challenge-finished.
7. `test_transport_exhaustion_raises_transport_error` — 3 timeouts →
   `TSecBenchTransportError(retryable=True)`.
8. `test_check_vpn_reports_down_up_and_latency` (injected transport, fake
   clock; no sleeps).
9. `test_preflight_still_raises_vpn_preflight_error` (existing contract).

### 8.3 New driver tests (`tests/test_tsecbench_platform_resilience.py`)

Isolation / no whole-run abort (the a-11 regression):

1. `test_invalid_state_on_refresh_skips_challenge_and_continues` — 3
   challenges; fault `list` with task-ended message while processing #2; assert
   #1 processed, #2 `skipped_task_ended`, #3 also skipped/not processed only if
   the run pauses at "benchmark task ended" (choose order to prove either
   continue or pause explicitly — split into two tests):
   - `test_challenge_already_finished_is_skipped_and_run_continues`;
   - `test_benchmark_task_ended_pauses_without_abort`
     (status `paused`, exit-code path, `not_processed_codes`, no close storm).
2. `test_start_already_finished_is_skipped_not_fatal`.
3. `test_generic_state_error_marks_challenge_failed_and_continues`.
4. `test_platform_error_storm_pauses_after_threshold` (5 consecutive generic
   state errors → `paused`, not `aborted`).
5. `test_legacy_abort_on_platform_error_flag_restores_old_behavior`.
6. `test_generic_exception_is_isolated` (existing behavior pinned).

Close/reconcile semantics (a-11 duplicate regression):

7. `test_close_invalid_state_with_stopped_container_is_already_closed` — no
   `close_failed` warning, `closed=true`, one close attempt.
8. `test_close_attempted_once_per_code` — no duplicate
   `unclosed_challenges` entries; count `close` calls in fake.
9. `test_close_deferred_on_task_ended_is_not_counted_as_unclosed`.
10. `test_reconcile_already_stopped_is_success_not_warning`.
11. `test_reconcile_failure_does_not_abort_run`.

Transient/retry/VPN:

12. `test_transient_start_failure_retried_then_processed`.
13. `test_vpn_down_gates_mutations_and_pauses` — fake health `down`; assert no
    `start/submit/close` calls, run `paused`, exit-code mapping.
14. `test_vpn_recovery_revalidates_and_resumes_current_challenge` — health
    down → up after N checks (fake clock advanced by monitor); assert full
    preflight + list + same challenge resumed, not skipped.
15. `test_submit_transport_error_marks_unknown_then_reconciles` — no blind
    double-submit; accepted via list/ledger.
16. `test_vpn_pause_times_out_and_reports_resume_hint`.

Progress/report metrics:

17. `test_progress_jsonl_is_line_bufferable_valid_and_ordered` — each line
    parses, schema/seq monotonic; final file readable during run (read after
    each event via writer callback or read between phases); contains
    `run_started`…`run_finished`.
18. `test_progress_contains_no_token_or_raw_flag` — token from settings never
    appears; flag values appear only as `flag_preview`.
19. `test_report_has_metrics_fields` — with seeded `harness_turns` + audit
    events: turns/actions/tokens/cost/fallbacks/limits/flag_hits/error fields;
    unknown cost is `null` (not 0).
20. `test_metrics_unavailable_degrades_gracefully` — patch store to raise on
    `harness_turns` query; run completes, `metrics.available=false`,
    warning present.
21. `test_report_totals_include_skipped_and_unprocessed`.
22. `test_progress_write_failure_does_not_fail_run` (read-only path).

Resume:

23. `test_resume_only_unattempted_skips_prior_attempts`.
24. `test_resume_retry_unsolved_skips_solved_and_retries_unsolved`.
25. `test_resume_restart_reprocesses_all_incomplete`.
26. `test_resume_after_pause_starts_at_next_challenge` (report `resume` block,
    skipped codes, `resumed_challenge`).

CLI (`tests/test_tsecbench_platform_resilience.py`, `main([...])` in-process):

27. `test_run_stdout_remains_single_json_and_progress_goes_to_stderr` — parse
    stdout with `json.loads`; stderr has progress lines.
28. `test_paused_run_exit_code_4_and_resume_hint`.
29. `test_new_flags_are_optional_and_old_invocation_unchanged`.
30. `test_options_from_dict_accepts_old_web_payload_without_new_keys`.

Renderer/back-compat (`tests/test_tsecbench_platform_resilience.py`; the
flag-owned `test_markdown_rendering` stays untouched and must pass as-is):

31. Existing `test_markdown_rendering` must pass unchanged; add
    `test_markdown_renders_legacy_report_without_metrics` and
    `test_markdown_renders_metrics_columns`.

### 8.4 Cross-stream integration tests (plan 01 / plan 02 contracts)

32. `test_flag_finalizer_completes_solved_task_after_submission` — fake
    platform with a single-flag challenge that the local solver solves; after
    `_process_challenge` submits and calls the guarded 4-arg
    `finalize_task_flag_status(store, control, exploration, task_id)`, assert
    the local task is `COMPLETED` with `reason="flag_objective_satisfied"`;
    call the driver path again → idempotent (no state churn, exactly one
    `flag_objective_finalized` audit); **import-absent path**: patch
    `sys.modules["xterfusion.runtime.flag_policy"]` to missing → challenge
    still completes with legacy task status, warning/audit
    `flag_finalize_skipped`, no exception. (If the amended plan-02 helper takes
    an `evidence_store` kwarg, the call site passes `self.app.evidence`; the
    stub asserts the accepted signature.)
33. `test_continuation_extension_grants_bounded_fuel_and_stops_on_budget_dead`
    — fake `app.budget` manager recording `grant_extension`; run a
    multi-round continuation; assert exact kwargs
    `actions=20, wall_sec=120.0, reason="tsecbench_continuation_round",
    actor="tsecbench_driver"` (and capping when options exceed
    `max_extension_*`); `0`-fuel config writes
    `tsecbench_continuation_budget_dead` audit and does not call
    `grant_extension`; a `stop_reason="budget_exhausted_actions"` round sets
    `continuation.budget_exhausted=True` and stops further rounds.
34. `test_report_budget_metrics_and_namespace` — fake `get_summary` returning
    plan-01 keys; assert per-challenge `budget` has `cost_known`,
    `unknown_cost_events`, `remaining_actions`, `remaining_wall_sec`,
    `exhausted_dimension`, `stop_reason`, `budget_exhausted`; `cost_known=false`
    → `metrics.cost_usd is None` (not 0); run-level totals contain `budget.*`
    names only from the budget contract (no duplicated cost totals computed by
    the driver).
35. `test_budget_summary_fallback_chain` — `get_summary` missing →
    `snapshot(task_id).to_dict()`; both missing / raising →
    `{}` + `budget.available=false` + `metrics_unavailable:budget` warning;
    run still completes.

### 8.5 Regression commands (record in implementation report)

```bash
# Existing tsecbench suites: read-only regression baselines (do not edit).
python3 -m unittest tests.test_tsecbench_platform tests.test_tsecbench_driver \
                     tests.test_tsecbench_cli tests.test_tsecbench_web -v
# New stream tests.
python3 -m unittest tests.test_tsecbench_platform_resilience -v
python3 -m unittest discover -s tests -v          # full suite; known pre-existing
                                                  # proxy failure: 404 != 403
```

---

## 9. Implementation sequence and effort

| Phase | Deliverable | Files | Est. |
| --- | --- | --- | --- |
| A (P0) | Error taxonomy + per-challenge isolation + `paused` + close/reconcile semantics + resume modes + tests 1-11, 23-26 | `tsecbench_platform.py`, `tsecbench_driver.py`, `cli.py`, **new** `tests/test_tsecbench_platform_resilience.py` | ~1.5 d |
| B (P0) | `VpnHealth`/`TSecBenchHealthMonitor`, health gate, watchdog, pause/resume, reconnect hook, `submit_unknown` reconciliation + flag finalizer + continuation `grant_extension` + tests 12-16, 28, 32-33 | same | ~2 d |
| C (P1) | `RunProgressWriter` (JSONL/stderr), metrics collector (`_budget_summary` + `budget` block), report/totals/markdown fields, CLI progress flags + tests 17-22, 27, 29-31, 34-35 | same | ~1 d |
| D (P2, optional/out of scope) | Web live progress endpoint `GET /api/tsecbench/runs/<id>/progress` (reads JSONL), frontend badge for `paused`/`skipped_*` | `web/server.py`, frontend | later |

Phase A alone removes the catastrophic failure (a-11 no longer kills 46
challenges). Phases B/C are independent and additive; if review wants a smaller
first cut, A is the recommended minimal patch, B next (availability), C last
(observability) — though C is cheap and strongly improves every future
post-mortem.

**Cross-stream gating:** Phase B's flag finalizer (test 32) requires `task-7`'s
`flag_policy.finalize_task_flag_status` interface; Phase B's `grant_extension`
(test 33) requires `task-6`'s `BudgetLedger.grant_extension` (the plan-01
interface is now fixed, so the driver code can be written against it with
`hasattr`/guarded import while `task-6`/`task-7` land). Phase C's budget metrics
(tests 34-35) require `task-6`'s `get_summary`/`snapshot` extension; the
defensive fallback keeps the driver/test green before it lands. Phase A is
dependency-free and can start immediately after plan approval.

No DB migration. No changes to `db.py`, `agents.py`, `harness/*`, or `execution/*`
in this stream. `tests/test_tsecbench_driver.py` is **not** edited (flag stream
owns it); existing tsecbench test files are read-only regression baselines.

---

## 10. Risks, mitigations, rollout/rollback

| Risk | Mitigation |
| --- | --- |
| Message-pattern classification is brittle | Structured `code`/`detail` first; patterns only fallback; unknown generic errors are non-fatal (skip + continue) and only pause after a threshold; unit tests pin patterns; log the raw classified message in progress/audit for future tuning |
| Pausing leaks containers/slots | Best-effort close/reconcile before finishing a paused run (only when health is up); report `close.deferred/unclosed`; operator `tsecbench-cleanup` documented in `resume_hint`; auto-reconcile on resume |
| VPN watchdog adds traffic / false positives | cached probe ≤1/15 s; only in CLI default thread; `--no-vpn-watchdog` for tests/air-gapped; gate probe has 5 s timeout; a false "down" pauses (safe) rather than skips work |
| Progress logging slows the run or raises | buffering=1 line writes, no fsync per event, try/except around all writes, event volume bounded (phase/finish/heartbeat), unknown-type tolerance |
| Secrets/flags leak into logs | token/`Authorization` masked; flags only via `flag_preview`; exception messages truncated; test 18 enforces |
| Resume re-submits accepted flags | existing `_already_accepted` + `ctf_flag_submissions` ledger consulted before submit; resume modes skip solved; test coverage |
| New status strings break Web/CLI consumers | additive statuses; `completed`/`dry_run`/`aborted` meanings unchanged; frontend displays unknown statuses as-is (badge polish in Phase D); Markdown/report parsers tolerant |
| Parallel streams edit same tests/report keys | concrete file ownership (lead coordination): platform writes only **new** `tests/test_tsecbench_platform_resilience.py` plus `docs/plans/04_*`; it does not edit `tests/test_tsecbench_driver.py` (owned by flag stream) and treats existing tsecbench tests as read-only baselines. Report key namespace table in §11; budget stream owns `budget.*`/cost totals, flag stream owns `flags.*`, platform owns `platform.*`/`metrics.*` |
| `harness_turns`/`budget_ledger` absent | metrics degrade to `available=false`/nulls with warning; no migration dependency |
| Interrupt (Ctrl-C) leaves report unwritten | catch `KeyboardInterrupt` in run loop: set `abort_reason="interrupted"`, best-effort close, `_finish_run`, re-raise; progress `run_finished` written in `finally` |

**Rollout:** ship as one branch in 3 independent commits (A, B, C). New
behavior is default for resilience, but every risky behavior keeps a switch:
`--abort-on-platform-error` (legacy abort), `--no-vpn-watchdog`,
`--no-progress-jsonl`, `--no-progress`, `--resume-mode restart`.
**Rollback:** revert commits; runtime rollback without code change by passing
the legacy switches; no schema migration means no data rollback; old reports
remain readable (additive keys) and old options payloads remain valid.

---

## 11. Assumptions, conflicts with other streams, open questions

### 11.1 Assumptions (verify during implementation/review)

- **A1 — benchmark-task semantics:** `invalid_state: task ... already finished`
  refers to the platform benchmark task (the id matches the VPN config
  `task_2026121xz2liaol8_vpn_config.ovpn`), and it is *not* recoverable by
  retrying `list/start/close`; only a new task/VPN session recovers. This is
  why the plan pauses and returns exit 4 rather than retrying forever. Confirm
  with the TSecBench instruction/vendor before finalizing `task_ended` as
  terminal.
- **A2 — submit idempotency:** the platform's duplicate guard
  (`TSecBenchDuplicateError`, `platform.py:189-190, 255-258`) plus the local
  `ctf_flag_submissions` ledger make a reconcile-then-retry of an
  `unknown_transport` submission safe. Needs one live confirmation once VPN is
  stable.
- **A3 — VPN health endpoint:** `http://10.0.100.58` is reachable only through
  `tun0`; the direct proxy-bypassing transport (`platform.py:119-145`) is
  correct for both preflight and heartbeat.
- **A4 — reconnect is operator-owned:** no built-in OpenVPN management in this
  plan; only an optional command hook. If the operator has a
  container-control command, pass it via `--vpn-reconnect-cmd`.
- **A5 — telemetry tables:** `harness_turns` exists (`db.py:226-247`); the
  budget stream may add `budget_ledger` (`db.py:249-263` currently in the
  working tree). This plan reads them defensively and never requires a
  migration.
- **A6 — report consumers:** report JSON/Markdown are consumed by CLI tests,
  Web run detail and the frontend; additive-only changes keep them working.
  New `paused` status and `skipped_*` statuses are additive.
- **A7 — run serialization:** Web already serializes runs with
  `_tsecbench_lock` (`server.py:169, 1870`); the progress writer assumes one
  driver instance per run, and is internally lock-protected anyway.

### 11.2 Conflicts / interfaces with the other three plans

| Stream | Interface expectation | Conflict and resolution |
| --- | --- | --- |
| **Budget / reliability (task-1, `docs/plans/01_budget_reliability.md`)** | Budget stream owns the global `BudgetLedger` (actions/time/tokens/cost), LLM retry/backoff, fallback policy, session scope. | *Conflict:* both streams touch retry/error handling and report cost fields. *Resolution:* the platform stream only classifies/retries **platform HTTP/API** calls; LLM/SSL/timeout retries and fallback stay in the budget stream (in `harness/*`, `agents.py`, `db.py` — outside my write scope). **Budget read interface = plan 01's exact contract:** `app.budget.get_summary(task_id)` returns the `BudgetSnapshot.to_dict()` superset plus legacy aliases (`action_count==actions_used`, `cost_usd==cost_used_usd`, `max_actions==actions_limit`, `llm_calls==llm_calls_used`, `max_llm_calls==llm_calls_limit`); fallback `app.budget.snapshot(task_id).to_dict()`, then `{}` on `hasattr`/exception failure. Implemented once as `_budget_summary(task_id)` (§6.2) and used by §4.10 + metrics; failure → `budget.available=false`, metrics nulls, warning `metrics_unavailable:budget`. **Write interface:** `app.budget.grant_extension(task_id, *, actions=None, wall_sec=None, tokens=None, cost_usd=None, reason="", actor="") -> BudgetSnapshot` from `_continue_for_flags` only (§4.10), bounded by `max_extension_actions`/`max_extension_wall_sec` and audited (`budget_extended`). CLI exit codes: paused=4 is reserved by platform; budget stream should use flags/totals, not another reserved exit code. `_run_solver` forwards extra outcome keys (`stop_reason`, `budget`) into the report. |
| **Flag-aware planner (task-2, `docs/plans/02_flag_planner.md`)** | Flag stream owns the flag ledger/slots, remaining-flags gating, finding dedup, exploit-state handoff. | *Conflict:* driver already owns `_collect_candidates`, `_submit_candidates`, `_continue_for_flags`, `_update_ctf_meta`, and computes solved/partial. *Resolution:* platform remains **scoring authority** (`is_completed`, `correct_flag_count`, `awarded_score` from platform); flag ledger is the planning authority. Driver exposes per-challenge `flag_hits`/`flag_previews`/`metrics`; on completion disagreement, platform wins for report/score, and the driver continues to not mark a challenge solved unless the platform says so. The flag stream must not modify `tsecbench_driver.py`; if it needs a task-scoped flag snapshot for the planner it reads `ctf_meta`/findings (already written by the driver). Multi-flag continuation stays in the driver but delegates hypothesis selection to the planner; no challenge-specific payloads. |
| **Tooling (task-3, `docs/plans/03_tooling.md`)** | Tool stream owns `execution/*`, `ctf/tools.py`, `ctf/workspace.py`, action schema/prompt exposure. | *Conflict:* action metrics and limits are counted from `harness_turns`/audit; new tools will appear there automatically. *Resolution:* platform does not enumerate tools or hardcode tool names; `limits_hit` matches audit event types by prefix (`harness_*limit*`, `budget_*`, `harness_fallback*`) so new tool telemetry is picked up. If the tool stream adds action types, `ProgressWriter` `data` is an open dict, and report `metrics.actions*` comes from counters, not tool names. |
| **All streams — report namespace** | One report JSON written by the driver. | **Binding ownership (resolved):** platform owns `platform.*`, per-challenge `metrics.*`, `error_code/error_phase/error_operation/attempts`, `not_processed_codes`, `resume.*`; budget owns `budget.*` (per-challenge block + cost totals) and the exact `BudgetSnapshot.to_dict()` key set mirrored from `app.budget.get_summary`; flag owns `flags.*` (finalizer status/reason, ledger summary); tools own no report section. Editor collision avoided because only the driver writes the report. Unknown cost is `null` in every namespace; no invented zeros. |
| **All streams — shared tests** | `tests/` is a broad scope in `task-9`, and other streams also edit tests. | **Resolved by lead coordination:** platform tests live in the **new** `tests/test_tsecbench_platform_resilience.py` only; `tests/test_tsecbench_driver.py` is owned by the flag stream (multi-flag E2E regression) and is **not touched** by this stream; existing `test_tsecbench_platform.py` / `test_tsecbench_cli.py` / `test_tsecbench_web.py` are read-only regression baselines. Budget uses `tests/test_harnesses.py` + `test_verifier_and_runtime.py` + `tests/test_budget_ledger.py`; tools uses its own new file. `task-9` writeScopes must be narrowed to the four files in the header. |

### 11.3 Session-scope / resume interaction

Budget plan decides `session_mode` (intent vs task). Platform resume semantics
are deliberately conservative: when a challenge is re-started after a VPN/task
pause, `_ensure_task` only reuses a still-RUNNING/PAUSED XterFusion task with
identical container addresses; otherwise a new task is created. It never
reuses a *stale LLM session* on its own — session lifetime is budget-owned.
Progress/audit record `task_resumed` so the comparison (session reused vs not)
is measurable for the budget plan's session-scope decision.

### 11.4 Resolved questions (reviewer, 2026-12-04) and remaining follow-ups

**Resolved by reviewer — binding for implementation:**

- **A1 benchmark-task semantics:** accepted from evidence —
  `task_2026121xz2liaol8` is not an XterFusion task id (local ids are
  `task_<12 hex>`, a-11's is `task_1123d521f979`); it matches the on-disk VPN
  config `task_2026121xz2liaol8_vpn_config.ovpn`. It is treated as
  benchmark-task-scoped: **conservative pause + resume hint**, never a
  per-challenge fatal. Vendor confirmation of terminal semantics is an
  **explicit open follow-up**, not a blocker for implementation.
- **Pause/skip policy:** task-ended → run pause; challenge-finished /
  not-found / active-limit → skip (one bounded reconcile/retry, never fatal);
  generic `invalid_state` → challenge `failed` + continue, pause after 5
  consecutive; submit transport ambiguity → `unknown_transport` + reconcile via
  list/ledger, never blind double-submit.
- **VPN reconnect:** operator-supplied `--vpn-reconnect-cmd` /
  `TSECBENCH_VPN_RECONNECT_CMD` only, no built-in OpenVPN management; bounded
  pause (default 180 s) + full preflight after recovery; **no mutations while
  health is down**.
- **Exit code / resume defaults:** accept new `paused=4` (0/1/2/3 preserved);
  keep `--abort-on-platform-error` as the legacy abort escape hatch; default
  `retry-unsolved` for compatibility; print `--resume-mode only-unattempted`
  in the resume hint (docs only, not the default).
- **Progress store:** accept line-buffered JSONL under `reports_dir` + final
  JSON report; stdout stays one JSON object; **no `server.py` live endpoint and
  no DB migration this round** (P2 follow-up: read-only
  `GET /api/tsecbench/runs/<id>/progress` reading the JSONL).
- **Session scope:** session is an optimization only; correctness must not
  depend on it (flag stream's `ExploitState` digest is the correctness
  mechanism). Platform resume never reuses a stale LLM session on its own
  (§11.3).

**Open follow-ups (tracked, non-blocking for implementation):**

1. Vendor confirmation of A1 terminal semantics (could later allow auto-resume
   without exit 4 if a new task id can be issued without restarting the
   benchmark).
2. Live Web progress endpoint (Phase D, `web/server.py`; outside `task-9`).
3. Optional solver-side health check so the watchdog can interrupt a long
   `_run_solver` proactively (§5.3 limitation); not required this round.
4. Dedicated per-challenge checkpoint table if report-JSON/budget-row resume
   proves insufficient — must be added by the budget stream's `db.py` change;
   the platform stream will not migrate schema.

---

## 12. Implementation acceptance checklist (`task-9`)

- [ ] a-11 regression reproduced with the fake platform: one challenge's
      `invalid_state`/already-finished does **not** abort the run; remaining
      challenges are processed (or `paused` with `not_processed_codes` for
      benchmark-task-ended, never `aborted`).
- [ ] classification precedence pinned: the exact a-11 message
      `"task task_2026121xz2liaol8 already finished"` on `list`/`start`/`close`
      → `TSecBenchTaskEndedError`; challenge-finished-style message on `list`
      stays generic `TSecBenchStateError`.
- [ ] close/reconcile idempotence: no duplicate `unclosed_challenges`, no
      duplicate `close_failed` warnings, already-stopped treated as closed.
- [ ] VPN gate: no start/submit/close while health is down; pause/resume
      current challenge after recovery; timeout yields `paused` + resume hint.
- [ ] progress JSONL: line-buffered, schema-versioned, ordered, no secrets/raw
      flags; stdout remains a single JSON object; file path in report.
- [ ] per-challenge report fields: turns/actions/tokens/cost/fallbacks/limits/
      flag_hits/structured error; unknown cost is null; totals have
      skipped/unprocessed; Markdown renders legacy and new reports.
- [ ] **flag finalizer wired (plan 02 Q6):** guarded import + 4-arg
      `finalize_task_flag_status(store, control, exploration, task_id)` after
      the final `_update_ctf_meta`; solved challenge locally `COMPLETED
      flag_objective_satisfied`; idempotent second call; import-absent path
      degrades to legacy task status without failing the challenge; platform
      scoring authority unchanged.
- [ ] **continuation extension wired (plan 02 Q3 / plan 01 §14.3):**
      `_continue_for_flags` calls `app.budget.grant_extension(task_id,
      actions=…, wall_sec=…, reason="tsecbench_continuation_round",
      actor="tsecbench_driver")` before each continuation round, bounded by
      options and `max_extension_*`, audited; `0` disables with
      `tsecbench_continuation_budget_dead`; `budget_exhausted_*` stops further
      rounds (normal partial result).
- [ ] **budget telemetry interface (plan 01):** `_budget_summary` =
      `app.budget.get_summary(task_id)` → `snapshot(task_id).to_dict()` → `{}`
      fallback; per-challenge `budget` block keys and `metrics.available=false`
      degradation; `cost_known=false`/`unknown_cost_events` surfaced and cost
      stays `null`; namespace ownership `platform.*`/`metrics.*` (platform),
      `budget.*`/cost totals (budget), `flags.*` (flag) honored.
- [ ] **resolved open questions recorded** (§11.4): A1 evidence + vendor
      follow-up, pause/skip policy, operator reconnect hook, exit 4 +
      `retry-unsolved` default, JSONL/no-server.py/no-DB-migration, session as
      optimization only.
- [ ] resume modes implemented and tested; `--resume` default behavior remains
      compatible.
- [ ] all existing tsecbench tests pass unchanged; new tests from §8 pass; full
      suite passes except the documented pre-existing proxy failure.
- [ ] no changes outside the declared write scope (platform test edits limited
      to `tests/test_tsecbench_platform_resilience.py`; `task-9` writeScopes
      narrowed accordingly); no DB migration; plan file
      `docs/plans/04_platform_observability.md` remains the source of truth.
