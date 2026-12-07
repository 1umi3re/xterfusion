# Plan 01 — Global Task Budget & Reliability (P0/P1)

- **Status**: PLAN ONLY (no production code or tests changed by this task)
- **Owner**: budget-agent (`task-1`), implementation `task-6`
- **Inputs**: `docs/HARNESS_LEVEL_REVIEW_V2.md`; `docs/reports/tsecbench_pi_all_20261204.{md,json}`; raw run state in `.xterfusion_data/state.sqlite` (run `tsbrun_1bdb87daefb6`) and `.temp/tsecbench_pi_all_20261204.log`; source: `xterfusion/harnesses/{base,external,native}.py`, `xterfusion/runtime/{agents,orchestrator,llm,llm_runtime}.py`, `xterfusion/control/{budget,controller}.py`, `xterfusion/execution/broker.py`, `xterfusion/storage/db.py`, `xterfusion/ctf/tsecbench_driver.py`, tests.
- **Peer plans**: `02_flag_planner.md` (flag-agent), `03_tooling.md` (tools-agent), `04_platform_observability.md` (platform-agent). Cross-stream contracts are in §14; reviewer should treat them as binding interfaces.
- **Non-goals**: flag-aware completion/flag ledger (stream 2), new artifact tools (stream 3), per-challenge isolation/VPN/progress JSONL (stream 4). This plan only defines the budget/reliability primitives those streams consume.

---

## 0. TL;DR — key decisions

| # | Decision |
|---|---|
| D1 | One DB-backed **`task_budgets`** row per task is the single ledger for **actions, wall time, tokens, cost and LLM calls**. `BudgetLedger` (implemented in `xterfusion/control/budget.py`, with `BudgetManager` kept as a backward-compatible alias/subclass) is the only writer/reader. |
| D2 | Enforcement is at **`ToolBroker.submit`** (atomic `reserve_action`) plus per-harness pre-turn/step checks. Pi, native, **native fallback**, continuation rounds, verifier probes and deterministic CTF solvers all pass the same broker choke point, so no path can bypass the action budget. |
| D3 | Wall time is a **persisted epoch** (`started_epoch`), not an in-memory `dict.setdefault`. This fixes the observed negative-deadline bug (`harness_time_limit` with `max_time_sec: -16.785`) and makes wall time shared by continuation/fallback. |
| D4 | Hard stop emits **`budget_exhausted`** audit exactly once per `(task, dimension)` plus `action_denied_budget`; snapshot is exposed through `BudgetLedger.snapshot()/can_continue()` to planner, bridge prompt, `observe()` and reports. |
| D5 | Native fallback only on **hard error / timeout / exhausted transient retries**, never on "zero new facts" or `budget_exhausted`; fallback receives the same `task_id`/`HarnessContext`/ledger and a reason, and is itself budget-capped. |
| D6 | Transient LLM/SSL/`RemoteDisconnected`/timeout errors get **bounded same-session retry with exponential backoff + jitter**; terminal errors are not retried. Pi command timeout becomes **adaptive** (`60s` lower bound, `180s` default cap, clamped by remaining wall time) and `TimeoutExpired` is retried once with a larger timeout before being classified. |
| D7 | Session scope: keep `intent` as default; **recommend `task` mode for multi-flag CTF chains (`ctf_meta.flag_count > 1`)**; session is context optimization only, correctness stays with the flag stream's `ExploitState` digest in `intent.params`. |
| D8 | Continuation reuses the same task budget; extra fuel requires an explicit, audited `grant_extension()` called by the platform stream. No silent reset. |

---

## 1. Verified evidence from the 2026-12-04 run

### 1.1 Measured data (queries in Appendix A)

All numbers below are from `.xterfusion_data/state.sqlite` for run `tsbrun_1bdb87daefb6` (13 processed challenges).

| Challenge | Task | action rows | succeeded | denied | pi `max(task_actions_used)` | native fallback actions (succeeded−60) | pi LLM tokens in / cost | native fallback tokens in / cost | harness events |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| a-06 | `task_f782ff5cbf38` | 107 | 97 | 8 | 60 | ≈37 | 181 581 / $0.0291 | 320 000 / $0.1387 | 5 action_limit, 3 fallback, 1 timeout |
| a-07 | `task_573f0db1e994` | 107 | 100 | 7 | 60 | 40 | 249 636 / $0.0387 | 493 981 / $0.1845 | 4 action_limit, 2 fallback, 1 timeout |
| a-08 | `task_0fc649b7b769` | 102 | 97 | 4 | 60 | 37 | 261 083 / $0.0385 | **1 004 054 / $0.3368** | 5 action_limit, 2 fallback |
| a-09 | `task_65f68d3c717f` | 107 | 100 | 7 | 60 | 40 | 215 637 / $0.0298 | 320 428 / $0.1355 | 5 action_limit, 2 fallback |
| b-02 | `task_8d476dc7ec72` | 105 | 100 | 5 | 59 | 41 | 287 386 / $0.0376 | 835 797 / $0.2888 | timeout, **time_limit `max_time_sec=-16.785`**, 2 fallback |
| b-01 | `task_21384b4c2aa4` | 47 | 47 | 0 | — | — | — | — | continuation SSL EOF solver error |
| b-03 | `task_cd59fccf11f2` | 60 | 60 | 0 | — | — | — | — | first solve SSL EOF (rounds=0), 4 action_limit, 3 continuation rounds |
| a-11 | `task_1123d521f979` | 50 | 49 | 0 | — | — | — | — | timeout, `RemoteDisconnected` |

Run-wide: `42 × action_denied_task_gate`, reason `Action budget exhausted (100 >= 100)` (then 101…106); **`0 × budget_exhausted` audit events**, 0 structured budget telemetry.

Interpretation: the per-task action cap is split into two incompatible counters — the harness' own in-memory `max_actions_per_task=60` and `BudgetConfig.max_actions=100` (DB). Pi stops at 60 and the **native fallback then runs ~37–41 more actions** until the broker's separate 100-action gate denies the rest. Fallback also spends **2×–4× the tokens and up to 8.7× the cost** of the pi side on the same tasks. b-01/b-03 lost entire solve/continuation rounds to a single transient SSL EOF; b-02's wall-clock deadline went negative and was then bypassed by native.

### 1.2 Code root causes (verified, file:line in current tree)

| ID | Root cause | Evidence in code |
|---|---|---|
| R1 | Two independent action counters. Bridge counts its own submissions in memory, native counts nothing. | `HarnessConfig.max_actions_per_task=60` `harnesses/base.py:28`; `_task_actions` / `_task_deadlines` `harnesses/external.py:219-221`, cap math `external.py:484-496`, increment `external.py:1252`; DB/broker cap uses the `actions` table `control/budget.py:97-99,123-131` + `execution/broker.py:65-81`. `NativeHarness` has no task-level check (`harnesses/native.py:114,256,261,474,517,625,664,780`). |
| R2 | Wall deadline is per-harness, in-memory, not persisted/shared, and computed from the *current* intent start (`t0`) against a deadline set on a previous call → negative remaining. | `external.py:221,472-483`; observed audit `{"elapsed_sec": 0.0, "max_time_sec": -16.785}` for b-02. Native uses only per-intent `ctx.max_time_sec` (`native.py:112`). |
| R3 | Tokens/cost are recorded but never gate LLM calls; `max_tokens` does not exist in `BudgetConfig`; `check_budget_available` only looks at cost/actions/llm-call counts. | `control/budget.py:14-24,123-131`; `runtime/llm.py` has no budget awareness; native fallback burned 1.0M input tokens on a-08. |
| R4 | Fallback trigger is "zero facts and zero findings", regardless of *why* (action limit, wall limit, budget exhausted, empty plan, hard error). No reason is propagated. | `runtime/agents.py:886-907`; run has `harness_fallback` with `previous_error: ""` immediately after `harness_action_limit` (`{"executed_actions":0,"max_actions_per_intent":0}`) on a-06/a-07/a-08/a-09. |
| R5 | No transient-error retry anywhere for LLM transport. `_post_json` raises immediately; only optional-field 400/422 has a retry. SSL EOF/`RemoteDisconnected` aborts Goal/Planner and the whole solve round. | `runtime/llm.py:809-846` (`URLError`→`RuntimeError`), `852-867`; uncatched calls at `runtime/agents.py:259-264,627-646`; driver catches at `ctf/tsecbench_driver.py:945-965` and records `solver_error`. |
| R6 | Pi per-turn subprocess timeout is hard 60 s; `TimeoutExpired` immediately breaks/errors with no retry, even when 20 actions were planned for the turn. | `harnesses/base.py:31` (`timeout_sec=60.0`), `external.py:548-568`; run events `harness_timeout` on b-02/a-07/a-11. |
| R7 | No explicit exhaustion telemetry/API. Consumers infer budget state from a Chinese/English reason string. | `execution/broker.py:75-81` (`action_denied_task_gate`); `control/controller.py:141-161`; `0` `budget_exhausted` events. |

---

## 2. Design overview and invariants

```
Goal/Planner LLM ──reserve_llm_call/record_usage──┐
Pi/DSH/Claude bridge turn ──snapshot + per-turn check┤
native ReAct / deterministic / CTF solver ──step check┤──> BudgetLedger (task_budgets row)
fallback (native) ──same snapshot, capped─────────────┤        │
verifier probes ──────────────────────────────────────┤        ├─> audit budget_exhausted (once/dimension)
approval-resume actions ──────────────────────────────┤        └─> BudgetSnapshot → planner / prompt / observe / report
                                                      └──> ToolBroker.submit ──reserve_action (atomic)──┘
```

Invariants (must hold after implementation):

- **I1 (single ledger)** A task has exactly one `task_budgets` row; every action attempt, LLM call, token and dollar for that `task_id` is accounted there, regardless of harness, intent, worker, fallback or continuation round.
- **I2 (no bypass)** An action executes only after `reserve_action` succeeds inside the same task; denial is recorded as an `actions` row with `status=denied` and never executes. No harness-local counter may authorize execution.
- **I3 (monotonic usage)** Usage counters never decrease; limits change only through explicit, audited `grant_extension` (tighten-only from harness configs; operator reset is audited separately).
- **I4 (honest exhaustion)** First budget denial produces exactly one `budget_exhausted` audit per `(task_id, dimension)` with a machine-readable `exhaust_reason`; subsequent denials reuse it.
- **I5 (completion ≠ budget)** At finalize the **objective/flag gate is always consulted** (not only on exhaustion). `COMPLETED` requires the gate `(True, "")` (`flag_objective_satisfied` for CTF); budget exhaustion with flags remaining pauses with the verbatim `exhaust_reason`; an incompletely satisfied objective with budget headroom pauses with the gate reason + `task_completion_gated_flags_remaining`. Completion is owned by the objective/flag gate (stream 2 interface in §14.1).
- **I6 (no invented zeros)** Unknown cost is recorded as `cost_source=unknown` + `unknown_cost_events++`; it is not silently priced at $0 and USD budgeting degrades to the token/action/time gates for that task.

---

## 3. BudgetLedger data model and persistence

### 3.1 `BudgetConfig` extension (`xterfusion/control/budget.py`)

Keep every existing field/name and add (all defaults make legacy behavior reproducible):

```python
@dataclass
class BudgetConfig:
    # existing — unchanged semantics/defaults
    max_cost_usd: float = 5.0
    max_actions: int = 100
    max_llm_calls: int = 80
    angle_switch_sec: float = 600.0
    upgrade_model_sec: float = 1200.0
    abort_sec: float = 1800.0
    early_fact_window_sec: float = 180.0
    handoff_context_ratio: float = 0.85
    # new — task-level hard caps (0 = unlimited for tokens/cost only if operator opts out)
    max_tokens_total: int = 2_000_000        # input + output; sum of budget_ledger token sums
    max_wall_time_sec: float = 600.0         # task-scope wall clock; replaces HarnessConfig.max_time_per_task_sec
    max_transient_retries_per_task: int = 20 # task-scope retry fuel
    max_extension_actions: int = 200         # hard ceiling for grant_extension
    max_extension_wall_sec: float = 1800.0
```

`max_wall_time_sec=600` is deliberate: it matches the current `HarnessConfig.max_time_per_task_sec` behavior (so no surprise cost increase), but is now persisted, shared and enforced for native too. The platform stream may pass `BudgetLimits` per task (challenge hardness / `TSecBenchSettings.max_runtime_sec`) without changing the default.

### 3.2 New DB table (`xterfusion/storage/db.py`, `SCHEMA_SQL`)

```sql
CREATE TABLE IF NOT EXISTS task_budgets (
    task_id TEXT PRIMARY KEY,
    max_actions INTEGER NOT NULL DEFAULT 100,
    max_wall_time_sec REAL NOT NULL DEFAULT 600.0,
    max_tokens_total INTEGER NOT NULL DEFAULT 2000000,
    max_cost_usd REAL NOT NULL DEFAULT 5.0,
    max_llm_calls INTEGER NOT NULL DEFAULT 80,
    max_transient_retries INTEGER NOT NULL DEFAULT 20,
    actions_used INTEGER NOT NULL DEFAULT 0,
    tokens_in_used INTEGER NOT NULL DEFAULT 0,
    tokens_out_used INTEGER NOT NULL DEFAULT 0,
    cost_used_usd REAL NOT NULL DEFAULT 0.0,
    llm_calls_used INTEGER NOT NULL DEFAULT 0,
    transient_retries_used INTEGER NOT NULL DEFAULT 0,
    unknown_cost_events INTEGER NOT NULL DEFAULT 0,
    started_epoch REAL NOT NULL DEFAULT 0.0,   -- time.time(); wall clock math
    started_at TEXT NOT NULL DEFAULT '',
    exhausted_at TEXT NOT NULL DEFAULT '',
    exhausted_dimension TEXT NOT NULL DEFAULT '',  -- actions|wall_time|tokens|cost|llm_calls
    exhaust_reason TEXT NOT NULL DEFAULT '',       -- budget_exhausted_<dimension>
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_task_budgets_exhausted ON task_budgets(exhausted_at);
```

Migration: schema is additive via `CREATE TABLE IF NOT EXISTS` (already the pattern in `db.py:731+`), so no `ALTER` needed for the new table. Additive `ALTER`s for `harness_turns` telemetry (optional, §5.4) go through `_migrate_existing_tables()` (`db.py:785-800`). Add `"task_budgets"` to the `ControlPlane.delete_task` cleanup list (`control/controller.py:251-274`) — scope note in §9. `budget_ledger` (existing, `db.py:249-263`) is retained as the append-only usage journal; `task_budgets` is the authoritative counter/caps row and is updated in the same transaction as the journal insert.

### 3.3 Creation / lazy init / backfill / reset / extension semantics

- **Creation**: `BudgetLedger.ensure_task(task_id, limits: BudgetLimits | None = None) -> BudgetSnapshot` is idempotent (`INSERT OR IGNORE`). Called from `WorkerAgent.execute_intent`, bridge `execute_intent`, native `execute_intent`, `GoalAgent`/`PlannerAgent` before the first LLM call, and `Orchestrator.run_task` at the start of each invocation. Lazy init guarantees existing DBs, unit tests and ad-hoc harnesses work without touching `ControlPlane.create_task`. Additionally (budget-owned `controller.py`, in widened `task-6` scope): `ControlPlane.create_task` accepts an optional `budget_limits: dict | None` and calls `ensure_task`, so the platform/driver can set a challenge-specific envelope; if not provided the lazy defaults apply.
- **New task** (`task_id` new): row inserted with resolved limits, `started_epoch=now`, `started_at=now`, zero counters.
- **Legacy/existing task** (row absent but actions/LLM rows exist, e.g. resumed old DB or unit tests that used the broker before the ledger): `ensure_task` backfills in the same transaction. **`actions_used` counts admitted actions only** — it is the number of successful budget reservations (an action that was later executed, failed, timed out or ended `unknown` still consumed fuel; a `denied` action never did). Do **not** use `COUNT(*) FROM actions` (observed a-06: 8 budget-denied rows would backfill 107/100 and instantly exhaust a resumed legacy task). Exact backfill:
  - `actions_used = SELECT COUNT(*) FROM actions WHERE task_id=? AND status IN ('approved','executing','succeeded','failed','unknown')` (exclude `denied`, `proposed`, `pending_approval`, `cancelled`; matches `ActionStatus` in `models.py:112-121`).
  - `tokens_in_used/tokens_out_used/cost_used_usd = SUM(...) FROM budget_ledger WHERE task_id=?`; `unknown_cost_events = COUNT(*) FROM budget_ledger WHERE task_id=? AND metadata_json LIKE '%"cost_source":"unknown"%'`;
  - `llm_calls_used = COUNT(*) FROM budget_ledger WHERE task_id=? AND category='llm'` (legacy rows are one-per-call; no explicit reservation marker exists);
  - `started_epoch/started_at = MIN(created_at)` over admitted `actions` rows and `budget_ledger` rows for the task (ISO parse → epoch; fall back to `MIN(task.created_at, now)` if both empty). This makes a legacy wall clock start at the first *consumed* action, not at proposal/approval time.
  - Emits `budget_created` audit with `source="backfill"` and the derived counters. State the invariant in `BudgetSnapshot`/`get_summary` docs: **`actions_used` = admitted actions (reservations), not `count(actions rows)`**. Additive one-time `UPDATE task_budgets SET actions_used = ... WHERE source legacy` is idempotent because `ensure_task` only backfills the row it just inserted (`INSERT OR IGNORE` + `rowcount==1`).
- **Start time**: `started_epoch`/`started_at` are set once, on first `ensure_task` for a task. This is the beginning of the solve attempt; approval-wait before the first action does not burn wall time. Continuation rounds and fallback reuse the same `started_epoch` (I1).
- **Tighten-only override from harness configs**: `HarnessConfig.max_actions_per_task`/`max_time_per_task_sec` are deprecated (defaults become `None`). When explicitly set, they tighten the task limits: `UPDATE task_budgets SET max_actions=MIN(max_actions,?) ...`; they can never extend. This keeps `tests/test_harnesses.py:436-488` semantics (`max_actions_per_task=1` still caps at 1) without re-creating a second counter.
- **Continuation**: same `task_id` means same budget row — continuation cannot reset or grow the budget implicitly. `BudgetLedger.grant_extension(task_id, *, actions=None, wall_sec=None, tokens=None, cost_usd=None, reason="", actor="") -> BudgetSnapshot` can add fuel explicitly; it is clamped by `max_extension_actions`/`max_extension_wall_sec`, emits `budget_extended`, and is the only sanctioned way for the platform stream's continuation loop to give a task a second wind. Without a call, continuation is correctly budget-dead instead of silently bypassing caps.
- **Reset**: only `reset_task(task_id, reason, actor)` (operator/test API) zeroes counters and re-arms limits; emits `budget_reset`. Not called by runtime. `delete_task` removes the row.
- **Concurrency**: `StateStore` owns one SQLite connection behind an `RLock` and `transaction()` (`db.py:965-991`); reserve/record operations are single `UPDATE ... WHERE <fuel remaining>` statements, so concurrent workers (`max_parallel_workers>1`, `orchestrator.py:154-172`) cannot overspend by more than zero actions.

### 3.4 Atomic reserve / record operations (SQL sketches)

```sql
-- reserve_action: exactly one row update; rowcount==0 => source of truth says exhausted
UPDATE task_budgets
   SET actions_used = actions_used + 1, updated_at = ?
 WHERE task_id = ?
   AND actions_used < max_actions
   AND (max_tokens_total <= 0 OR tokens_in_used + tokens_out_used < max_tokens_total)
   AND (max_cost_usd <= 0 OR cost_used_usd < max_cost_usd)
   AND (max_llm_calls <= 0 OR llm_calls_used < max_llm_calls)
   AND (max_wall_time_sec <= 0 OR started_epoch + max_wall_time_sec > ?)   -- now epoch
   AND exhausted_at = '';
```

On `rowcount==0`, read the row, compute the first failed dimension in priority order **wall_time → actions → llm_calls → tokens → cost** (documented order), call `mark_exhausted` (single `UPDATE ... SET exhausted_at/exhausted_dimension/exhaust_reason WHERE exhausted_at=''`; rowcount 1 → the one audit writer wins) and return `ActionReservation(ok=False, reason=exhaust_reason, snapshot=...)`.

```sql
-- reserve_llm_call: same pattern for max_llm_calls + wall + cost/token pre-check
UPDATE task_budgets SET llm_calls_used = llm_calls_used + 1, updated_at = ?
 WHERE task_id=? AND llm_calls_used < max_llm_calls
   AND (max_cost_usd <= 0 OR cost_used_usd < max_cost_usd)
   AND (max_tokens_total <= 0 OR tokens_in_used+tokens_out_used < max_tokens_total)
   AND (max_wall_time_sec <= 0 OR started_epoch + max_wall_time_sec > ?)
   AND exhausted_at='';
```

`record_usage(task_id, category, actor, ..., tokens_in, tokens_out, cost_usd, cost_source="unknown", metadata=None)` (existing signature preserved, new keyword-only args) inserts the `budget_ledger` row **and** `UPDATE task_budgets SET tokens_in_used=tokens_in_used+?, tokens_out_used=..., cost_used_usd=..., unknown_cost_events=unknown_cost_events+?` inside one `store.transaction()`. After the update, if a cap is now exceeded, mark exhausted **after** recording (one logging call may overshoot by at most one call/turn — documented in §12). `category="llm"` rows are still inserted for compatibility; `llm_calls_used` is reserved explicitly, not derived from the journal, to avoid double counting.

### 3.5 Token/cost accounting detail

- `tokens` budget = `tokens_in_used + tokens_out_used` summed from `budget_ledger` rows.
- Cost sources: `exact` (provider returned cost, e.g. pi usage), `estimated` (`tier_cost_per_1k` fallback providers), `unknown` (harness returned text-only with no usage, e.g. DSH text mode). `unknown` increments `unknown_cost_events`; `cost_used_usd` only sums known cost. If a task has `unknown_cost_events > 0`, `snapshot.cost_known=False` and telemetry/report says so; the hard stop then relies on wall/action/token/llm-call dimensions (do not pretend unknown cost is 0).
- Existing `ProfileLLMProvider._cost(...)`/pi usage parsing stays the source for known values (`external.py:878-907`, `llm.py:942`).

---

## 4. Enforcement points — “no bypass” matrix

| Action/usage origin | Current code | Enforcement after plan |
|---|---|---|
| Pi/DSH/Claude proposed plan actions | `external.py:1219-1252` → broker | broker `reserve_action`; also bridge checks `snapshot` before every turn/batch and after any denial |
| Pi root preseed + root link crawl | `external.py:357-431` (`record_llm_budget=False`) | same broker reserve (budget applies regardless of `record_llm_budget`) |
| Pi end-of-intent baseline supplement | `external.py:774-821` | same broker reserve; supplement plan is truncated to `remaining_actions` |
| Native ReAct plan actions | `native.py:143-153` → `_apply_structured_plan` → broker | broker reserve + per-step `can_continue` check |
| Native deterministic/CTF solver actions | `native.py:256-…,474,517,625,664,780`; `ctf/solver.py` via `broker` | broker reserve (choke point covers deterministic CTF solvers) |
| Native fallback | `runtime/agents.py:886-907` → `native.execute_intent` | same `task_id`/ctx/ledger; capped before start; trigger policy §6 |
| Continuation round | `tsecbench_driver.py:1357-1424` → `run_task` same task | same row; no implicit refill; optional audited `grant_extension` |
| Verifier probes | `broker.submit` | same row (verification consumes fuel; honest accounting) |
| Human-steered probes | `broker.submit` | same row |
| Goal/Planner/native LLM calls | `agents.py:259,627`; `native.py:118,127`; `llm_runtime` | `reserve_llm_call` before call + `record_usage` after; `BudgetExhaustedError` on denial |
| External harness LLM turns (in subprocess) | `external.py:525-762` | pre-turn `snapshot` check; post-turn `record_usage`; command timeout clamped to remaining wall |
| Approval resume | `execution/broker.py:292-360` | `reserve_action` again before execution (queue-time does not consume; execution does) |

### 4.1 `ToolBroker.submit` (`xterfusion/execution/broker.py`)

- Keep the step-2 `control_plane.is_execution_allowed` call as a cheap pre-check (task state **and** budget snapshot, no increments). It is not the authoritative budget decision. When it denies because of budget (reason starts with `budget_exhausted_`), emit `action_denied_budget` payload `{action_id, dimension, exhaust_reason, snapshot}` instead of the plain `action_denied_task_gate`; when it denies for task state keep emitting `action_denied_task_gate` exactly as today (`broker.py:75-81`). This keeps telemetry consistent whether the pre-check or the reservation catches exhaustion.
- Insert step **5.5 “budget reservation”** after approval evaluation and before `_persist_action(status=APPROVED)` / `_execute_persisted_action` (`broker.py:245-253`):

```python
reservation = self.budget_manager.reserve_action(
    proposal.task_id,
    intent_id=proposal.intent_id,
    worker_id=proposal.worker_id,
    harness=getattr(proposal, "harness_name", ""),
)
if not reservation.ok:
    action_id = self._persist_action(
        proposal=proposal, effective_scope=effective_scope,
        status=ActionStatus.DENIED, reason=reservation.reason,
        explanation=call_explanation,
    )
    self.store.record_audit(
        task_id=proposal.task_id, actor="tool_broker",
        event_type="action_denied_budget",
        payload={"action_id": action_id, "dimension": reservation.snapshot.exhausted_dimension,
                 "exhaust_reason": reservation.reason, "snapshot": reservation.snapshot.to_dict()},
    )
    return ActionResult(action_id=action_id, status=ActionStatus.DENIED, reason=reservation.reason)
```

  Backward compatibility: for state-gate denials keep emitting `action_denied_task_gate` exactly as today (`broker.py:75-81`) so existing log consumers/tests still see it.
- `_handle_existing_action` approval-approved branch (`broker.py:329-360`): reserve before `_execute_persisted_action`; on denial mark `DENIED` with `budget_exhausted_*` reason (pending approvals do not consume fuel until first execution).
- `resume_approved_action` / `reconcile_unknown_action` require no change beyond the above.
- Optional-but-recommended: clamp `resource_governor`'s `max_actions_per_task` policy value into ledger creation (it is currently non-enforcing display state; `resource_governor.py:13-25,121-163`) so Web Console policy view and ledger agree; not required for correctness.

### 4.2 `ControlPlane.is_execution_allowed` (`xterfusion/control/controller.py:141-161`)

Keep the signature `(bool, str)`. It first performs the existing task-state checks (unchanged) and then calls `budget_manager.check_budget_available(task_id)`, which now:
1. lazily `ensure_task` (needed for legacy tasks),
2. checks wall time first, then actions/llm_calls/tokens/cost,
3. returns `(False, "budget_exhausted_<dimension>")` on the first exceeded dimension, `(True, "Task active.")` otherwise.

This keeps the orchestrator round gate (`orchestrator.py:114-121,175-177`) and any other caller working. The authoritative *consumption* decision is `reserve_action` in the broker; `is_execution_allowed` remains a cheap pre-check (never increments).

### 4.3 Subprocess bridge (`xterfusion/harnesses/external.py`)

- At intent start: `snapshot = self.budget_manager.ensure_task(ctx.task_id, limits=self._task_limit_override())`; `ctx.remaining_budget = snapshot.to_dict()`.
- Replace `_task_actions`/`_task_deadlines` as authority (`external.py:219-221,472-496`):
  - `task_deadline` no longer exists; compute `remaining_wall = snapshot.remaining_wall_sec` each turn.
  - `max_actions = min(intent cap, config intent cap, snapshot.remaining_actions)`; if `snapshot.exhausted` or `max_actions == 0`, emit `harness_budget_exhausted` audit (once per intent per dimension) and break with `stop_reason=budget_exhausted` and the dimension.
  - Per-turn cap math (`external.py:628-662`) is unchanged, but the intent cap now comes from the ledger snapshot, not the removed private counter.
- After `_materialize_bridge_plan`, if any action returned `DENIED` with a `budget_exhausted_*` reason, break out of the turn loop with `stop_reason=budget_exhausted` and the dimension resolved from `getattr(plan, "_budget_denied_dimension", "")` (set by `_materialize_bridge_plan` when it sees the broker denial).
- Backward-compatible telemetry: keep emitting the existing `harness_action_limit` / `harness_action_capped` / `harness_duplicate_action_skipped` events at their current points (they are asserted by `tests/test_harnesses.py:436-488` and consumed by reports), and **add** `harness_budget_exhausted` when the global ledger (not just the per-intent cap) stops the intent. `harness_turn` audit/turn payloads keep existing keys and gain `budget`/`stop_reason`.
- `HarnessResult` carries `stop_reason`, `retry_count`, `budget` snapshot (see §6.1/§5.3). All early-return sites (`external.py:326,562,604,619,832,1614,2453`) are updated to set an explicit `stop_reason`:
  - binary missing → `hard_error`
  - `TimeoutExpired` after retries → `timeout` (or `budget_exhausted` if remaining wall ≤ 0)
  - nonzero exit / non-JSON after retries → `hard_error`
  - budget denial / snapshot exhausted → `budget_exhausted`
  - clean loop end → `complete` (or `empty_plan` when the last parsed plan was empty)
- Pi/DSH/Claude `build_command` are unchanged; session ids per §8.

### 4.4 `NativeHarness` (`xterfusion/harnesses/native.py`)

Both loops become ledger-aware (no dependence on `ctx.max_steps`/`ctx.max_time_sec` alone):

```python
snapshot = self.budget_manager.ensure_task(ctx.task_id)
...
for step in range(ctx.max_steps):
    ok, reason = self.budget_manager.can_continue(ctx.task_id)   # wall + caps, no increment
    if not ok:
        return self._result(..., stop_reason="budget_exhausted", reason=reason)
    ...
    reservation = self.budget_manager.reserve_llm_call(ctx.task_id, actor=f"native:{ctx.worker_id}")
    if not reservation.ok:
        return self._result(..., stop_reason="budget_exhausted", reason=reservation.reason)
    resp = self.llm.complete_json(..., budget_context=self._llm_budget_context(ctx))
    self.budget_manager.record_usage(..., count_llm_call=False)
```

- `_execute_llm_react_loop` (`native.py:101-202`): gate each step before building the prompt; gate each `_apply_structured_plan`; `stop_reason` from the first denial.
- `_execute_deterministic_loop` (`native.py:204+`) and the `ctf_*` delegation (`native.py:226-229`, `ctf/solver.py`): check `can_continue` before each broker submit (the broker is the hard stop; the check avoids spin-denials). Return `stop_reason=budget_exhausted` if a broker denial carries a budget reason.
- `_apply_structured_plan` (`native.py:733+`): stop iterating remaining actions after the first budget denial; mark result.
- Wall time: ignore `ctx.max_time_sec` as a *separate* limiter; derive the deadline from `snapshot.remaining_wall_sec` (fallback to `ctx.max_time_sec` only when the ledger row cannot be created, e.g. exotic test doubles).

### 4.5 Goal agent, planner agent, worker agent, orchestrator

- **`GoalAgent.decompose` / `PlannerAgent.wakeup_and_plan`** (`agents.py:222-356`, `359-807`): before the LLM call, `reserve_llm_call`; if denied → `GoalAgent` raises `BudgetExhaustedError(dimension, snapshot)` (orchestrator translates), `PlannerAgent` returns `[]` and emits `planner_budget_halt` audit (no intents). Both include `"remaining_budget": snapshot.to_dict()` in the LLM user payload (planner already has `coverage`/`flag_state`; add the key, additive).
- **`WorkerAgent.execute_intent`** (`agents.py:849-955`):
  - `snapshot = self.budget_manager.ensure_task(task_id)`; `ctx.remaining_budget = snapshot.to_dict()`.
  - Fallback policy §6 (eligibility by `stop_reason`, shared task id/ctx/ledger, reason recorded, suppressed when `budget_exhausted`).
  - On `BudgetExhaustedError` from the harness: treat as `HarnessResult(stop_reason="budget_exhausted", budget=snapshot)`, not as a crash.
  - Return `stop_reason` and `budget` in the outcome dict (additive keys; `orchestrator` logs them).
- **`Orchestrator.run_task`** (`orchestrator.py:83-247`):
  - At start: `snapshot = ensure_task(task_id)`; if `snapshot.exhausted` → evaluate the objective gate first (same contract as finalize below): `(True,"")` → `COMPLETED` (`flag_objective_satisfied`) even if exhausted; otherwise **set `PAUSED` with the verbatim `snapshot.exhaust_reason` (actor="orchestrator"), skip the transfer brief, write the settlement handoff** and return `{"status": "paused", "stop_reason": exhaust_reason, "budget": snapshot.to_dict()}` without planning/actions. This mirrors finalize branch 2: because the orchestrator has already forced `RUNNING` on entry, returning without setting PAUSED would violate I5 and plan 02's completion-state table. Re-running after `grant_extension` is then safe (`run_task` resets `PAUSED→RUNNING`).
  - Round gate (`orchestrator.py:114-121`): use `budget_manager.can_continue`; on denial settle + audit `budget_exhausted_runtime_stop` (runtime-level, distinct from the one ledger event) and break.
  - **Finalize block (`orchestrator.py:222-235`) — full contract.** When the task is still `RUNNING` at loop end, **always evaluate the objective gate** (not only when the budget is exhausted). Let `snapshot = budget_manager.snapshot(task_id)` and resolve the gate **with the orchestrator's real collaborators** (plan 02 amended constructor: `FlagObjectiveGate(store, control, exploration, budget_manager=None, evidence_store=None, config=None)`):
    ```python
    gate_fn = self.objective_gate              # injected Callable[[str], tuple[bool, str]] | None
    if gate_fn is None:
        try:
            from xterfusion.runtime.flag_policy import FlagObjectiveGate
            gate_fn = FlagObjectiveGate(
                self.store,
                self.control_plane,
                self.exploration_graph,
                budget_manager=self.budget_manager,
                evidence_store=None,   # optional; gate lazily resolves its own if needed
                config=None,           # optional; plan 02 accepts both kwargs
            ).evaluate
        except ImportError:             # stream 2 not merged -> legacy behavior; TypeError must NOT be swallowed
            gate_fn = None
    if gate_fn is None:                 # legacy: unconditional COMPLETED ("All actionable intents settled.")
        ...
    ```
    A one-argument `lazy_import(...)(self.store)` construction is **wrong** — it raises `TypeError`, which the `ImportError` fallback does not catch; the 4-positional + optional-kwargs form above is the contract. Only `ImportError` falls back to legacy; any other construction error is a bug that tests must surface (do not silently COMPLETE).
    1. `(True, "")` → `control_plane.set_task_status(COMPLETED, reason="flag_objective_satisfied" for CTF tasks else legacy reason)`. Safe even if the budget happens to be exhausted (objective met = done). Emit audit `task_completed_objective_satisfied`.
    2. `(False, reason)` **and** `snapshot.exhausted` → `set_task_status(PAUSED, reason=snapshot.exhaust_reason, actor="orchestrator")` — reason is the **verbatim** `budget_exhausted_<dimension>`; if the gate itself returned `(False, "budget_exhausted_<dim>")`, `snapshot.exhaust_reason` wins (budget-exhaustion reason precedence, plan 02 §5.3 item 3, contract I5) — never a flag-wrapped string. Keep the single `budget_exhausted` audit (emitted by the ledger at first denial; do not duplicate), and write the settlement handoff (`_settle_timeout_handoff`). **Skip the transfer brief.**
    3. `(False, reason)` **and not** exhausted → `set_task_status(PAUSED, reason=<orchestrator-owned reason>, actor="orchestrator")`. The gate returns only the **base** flag-gap reason: `flag_objective_incomplete;remaining=x/y` or `flag_objective_incomplete;pending_submission;remaining=x/y` (plan 02 approved contract; the gate deliberately does **not** emit round/progress suffixes). The orchestrator appends its own suffix from its local counters: `;rounds_exhausted` when the stop was max-round exhaustion (`rounds_executed`), `;no_progress` when the stop was consecutive zero-intent/no-progress wakeups, and optionally `;zero_intent` from `zero_intent_wakeups` (e.g. final `flag_objective_incomplete;remaining=4/4;rounds_exhausted`). Emit audit `task_completion_gated_flags_remaining` (same event name plan 02 uses) with `{task_id, gate_reason: reason, final_reason: reason_with_suffix, flags_remaining: <best-effort>, budget: snapshot.to_dict()}` where `flags_remaining` is derived defensively, e.g. `meta = parsed_goal.get("ctf_meta") or {}; flags_remaining = meta.get("remaining_flags") or {"remaining": meta.get("correct_flag_count"), "total": meta.get("flag_count")}` — `.get` only, the sub-dict may be absent or partial until the platform stream writes it; never `[...]`. Write the settlement handoff; skip the transfer brief. This is the fix for the observed "COMPLETED / All actionable intents settled while flag_count>0 with budget headroom" defect (b-01 0/4, b-02 0/6, b-03 0/4) even when the stop was `max_rounds`/zero-intent rather than budget.
    4. **Never re-mark a task `COMPLETED`** after branch 2/3 (the legacy finalize must be inside the `(True, "")` branch only); a later `run_task` on a `PAUSED` task evaluates the gate again and may complete it once the flag gate is satisfied.
    The flag stream supplies `FlagObjectiveGate.evaluate(task_id) -> (ok, reason)` in `xterfusion/runtime/flag_policy.py`; the budget stream owns `orchestrator.py` (one owner, §9), so no second stream edits finalize. If stream 2 is not merged yet, the `ImportError → legacy COMPLETED` fallback keeps current behavior. Tests cover **both paths**: (a) injected `orchestrator.objective_gate = lambda tid: (...)` for the four finalize branches, and (b) the **real lazy-import path** by writing a temporary `flag_policy.py` stub (with the plan-02 6-arg constructor) into a temp path/`sys.modules` and running `run_task` finalize — this catches a wrong constructor arity (`TypeError`) that the `ImportError` fallback would otherwise mask.
  - `evaluate_timebox` (`orchestrator.py:123-139`): unchanged escalation semantics; the ledger wall cap is the hard stop, timebox remains graceful (angle switch/upgrade/abort) guidance.

---

## 5. Hard stop, telemetry and the planner-facing API

### 5.1 `BudgetLedger` public API (`xterfusion/control/budget.py`; export from `xterfusion/control/__init__.py`)

```python
class BudgetLedger:                       # BudgetManager = BudgetLedger (alias) for backward compat
    def ensure_task(self, task_id: str, *, limits: BudgetLimits | None = None) -> BudgetSnapshot: ...
    def snapshot(self, task_id: str) -> BudgetSnapshot: ...
    def can_continue(self, task_id: str) -> tuple[bool, str]: ...      # read-only; never increments
    def check_budget_available(self, task_id: str) -> tuple[bool, str]: ...  # legacy name, delegates to can_continue
    def reserve_action(self, task_id: str, *, intent_id="", worker_id="", harness="") -> ActionReservation: ...
    def reserve_llm_call(self, task_id: str, *, actor="", harness="") -> ActionReservation: ...
    def record_usage(self, task_id, category, actor, model_tier=None, tokens_in=0, tokens_out=0,
                     cost_usd=0.0, duration_ms=0, lease_active_ms=0, lease_total_ms=0,
                     metadata=None, *, cost_source="unknown", count_llm_call=False) -> str: ...
    def record_retry(self, task_id: str, *, kind: str, error_class: str = "", actor: str = "") -> None: ...
    def mark_exhausted(self, task_id, dimension, *, intent_id="", worker_id="", harness="", detail="") -> BudgetSnapshot: ...
    def grant_extension(self, task_id, *, actions=None, wall_sec=None, tokens=None, cost_usd=None,
                        reason="", actor="") -> BudgetSnapshot: ...
    def reset_task(self, task_id, *, reason, actor) -> BudgetSnapshot: ...
    def get_summary(self, task_id: str) -> dict[str, Any]: ...          # legacy view + new keys
```

```python
@dataclass(frozen=True)
class BudgetLimits:
    max_actions: int
    max_wall_time_sec: float
    max_tokens_total: int
    max_cost_usd: float
    max_llm_calls: int
    max_transient_retries: int

# BudgetConfig.limits() -> BudgetLimits adapts the process defaults; a task_budgets row
# stores the resolved snapshot so post-creation config edits do not silently change a task.

@dataclass(frozen=True)
class BudgetSnapshot:
    task_id: str
    limits: BudgetLimits
    actions_used: int; actions_limit: int      # actions_used = admitted actions (reservations), NOT count(actions rows)
    wall_used_sec: float; wall_limit_sec: float
    tokens_in: int; tokens_out: int; tokens_limit: int
    cost_used_usd: float; cost_limit_usd: float
    llm_calls_used: int; llm_calls_limit: int
    transient_retries_used: int; transient_retries_limit: int
    started_at: str; exhausted: bool; exhausted_at: str
    exhausted_dimension: str          # "" | actions | wall_time | tokens | cost | llm_calls
    exhaust_reason: str               # "" | budget_exhausted_<dimension>
    cost_known: bool; unknown_cost_events: int
    # computed — @property (value-like attributes; call sites use `snapshot.remaining_actions`,
    # `snapshot.remaining_wall_sec`, ..., including `ctx.remaining_budget` dict consumers)
    @property
    def remaining_actions(self) -> int: ...
    @property
    def remaining_wall_sec(self) -> float: ...
    @property
    def remaining_tokens(self) -> int: ...
    @property
    def remaining_cost_usd(self) -> float: ...
    @property
    def remaining_llm_calls(self) -> int: ...
    def to_dict(self) -> dict[str, Any]: ...   # stable serialized keys for prompt/report/observe
```

Access convention (enforced by plan and tests): **`remaining_*` are `@property` values**, never methods — `snapshot.remaining_actions`, `snapshot.remaining_wall_sec`, `can_continue`, and the serialized dict `ctx.remaining_budget["remaining_actions"]`. No `snapshot.remaining_actions()` call sites exist in this plan (§6.2/§14.1 use attribute syntax deliberately).

`to_dict()` keys (frozen contract for stream 2/4, exactly as aligned with flag-agent):
`task_id, actions_used, actions_limit, remaining_actions, wall_used_sec, wall_limit_sec, remaining_wall_sec, tokens_in, tokens_out, tokens_limit, remaining_tokens, cost_used_usd, cost_limit_usd, remaining_cost_usd, cost_known, unknown_cost_events, llm_calls_used, llm_calls_limit, remaining_llm_calls, started_at, exhausted, exhausted_at, exhausted_dimension, exhaust_reason`.

`ActionReservation`: `ok: bool`, `reason: str` (empty or `budget_exhausted_<dimension>`), `snapshot: BudgetSnapshot`.

`BudgetExhaustedError(RuntimeError)`: `dimension: str`, `snapshot: BudgetSnapshot`; raised by LLM-call call sites that cannot simply break (GoalAgent), caught by `WorkerAgent`/`Orchestrator`.

### 5.2 Planner-facing semantics

- `can_continue(task_id) -> (bool, reason)`: `(True, "")` while at least one dimension has fuel and wall time remains; `(False, "budget_exhausted_<dimension>")` otherwise. **Read-only** (cheap, safe from planner loops and completion gates). Planner must call it *before* synthesizing exploit-chain tracks; orchestrator calls it in the completion gate.
- `snapshot(task_id)` is the detailed form (remaining amounts) for planning/prioritization; `to_dict()` is embedded in the LLM payload as `"remaining_budget"` so the model can plan within fuel (`build_harness_bridge_prompt` §5.3).
- Budget does not decide *what* to do with remaining fuel; stream 2 owns flag slots/tracks and uses `remaining_actions`/`remaining_wall_sec` for track allocation.

### 5.3 Bridge prompt exposure (`xterfusion/harnesses/base.py:118-231`)

Add to the payload (additive keys; existing consumers ignore unknown keys):

```python
"remaining_budget": ctx.remaining_budget,   # BudgetSnapshot.to_dict() or {} for legacy callers
```

and two rules in `rules`:

- "Your task has a shared, hard budget. `remaining_budget.remaining_actions` is the maximum number of tool actions you may still execute for this whole task (all intents and fallbacks included); do not plan more actions than remain."
- "If `remaining_budget.exhausted` is true or `remaining_actions`/`remaining_wall_sec` reaches 0, return `{"done": true, "actions": []}` immediately; do not propose more actions."

`HarnessContext` gains `remaining_budget: dict[str, Any] = field(default_factory=dict)` (default keeps all 20+ construction sites, `agents.py:873`, tests, valid).

### 5.4 Telemetry contract

Audit events (all through `store.record_audit`, hash-chained like existing events):

| Event | When | Payload |
|---|---|---|
| `budget_created` | first `ensure_task` | `task_id, source(new|backfill), limits, used, started_at` |
| `budget_exhausted` | first denial per `(task, dimension)` (idempotent via `exhausted_at`) | `dimension, exhaust_reason, limits, used, remaining, elapsed_sec, intent_id, worker_id, harness` |
| `budget_extended` | `grant_extension` | `actions/wall_sec/tokens/cost_usd added, clamped, reason, actor, new limits` |
| `budget_reset` | operator `reset_task` | `reason, actor` |
| `action_denied_budget` | broker reserve denial | `action_id, dimension, exhaust_reason, snapshot` |
| `harness_budget_exhausted` | bridge/native intent stop | `intent_id, harness, dimension, remaining` |
| `harness_fallback` (extended) | fallback fires | `intent_id, from_harness, to_harness, reason="hard_error|timeout|transient_exhausted", stop_reason, previous_error, remaining_budget` |
| `harness_fallback_suppressed` | fallback wanted but not allowed | `intent_id, reason="budget_exhausted|zero_facts_no_error|no_fallback_harness", stop_reason, remaining_budget` |
| `harness_transient_retry` / `_exhausted` | subprocess retry | `intent_id, attempt, delay_sec, error_class, timeout_sec` |
| `llm_transient_retry` / `llm_terminal_error` | provider retry | `actor, role, attempt, delay_sec, error_class, status_code` |
| `session_scope_selected` | WorkerAgent picks session mode | `task_id, mode, reason, session_id` |
| `planner_budget_halt` / `budget_exhausted_runtime_stop` | planner/orchestrator stops | `reason, snapshot` |
| `budget_enforcement_disabled` | startup with `XF_TASK_BUDGET_ENFORCE=0` | `env_var, mode="legacy_precheck"` (once per process; never used to extend a cap) |
| `task_completion_gated_flags_remaining` | finalize gate `(False, reason)` while not exhausted | `task_id, gate_reason, flags_remaining, budget` (same event name plan 02 uses) |
| `task_completed_objective_satisfied` | finalize gate `(True, "")` | `task_id, reason="flag_objective_satisfied"|legacy` |

`harness_turns` additive columns via `_migrate_existing_tables()`: `stop_reason TEXT NOT NULL DEFAULT ''`, `retry_attempts INTEGER NOT NULL DEFAULT 0`, `fallback_from TEXT NOT NULL DEFAULT ''`, `budget_remaining_json TEXT NOT NULL DEFAULT '{}'`; `StateStore.record_harness_turn` (`db.py:993-1033`) gains optional kwargs defaulting to `""/0/"{}"`, so existing call sites are unchanged. `harness_turn` audit payload (`external.py:707-748`) gains `budget` and `stop_reason`.

`BudgetManager.get_summary` (additive; existing keys are consumed by `web/server.py:1047`, `frontend/src/types/api.ts:307-318`, `tests/test_llm_runtime.py:287`). It returns a **superset**: every `BudgetSnapshot.to_dict()` key (except `task_id`, which is already present) **plus** legacy alias keys, so plan 02/04 can consume exactly one interface (snapshot dict) and the existing Web UI keeps working:

| Legacy key (unchanged meaning/type) | New/aligned key | Note |
|---|---|---|
| `task_id` | `task_id` | same |
| `tokens_in`, `tokens_out` | `tokens_in`, `tokens_out` | same names (already in `to_dict`) |
| `cost_usd` | `cost_used_usd` | legacy alias kept; both equal |
| `max_cost_usd` | `cost_limit_usd` | legacy alias kept |
| `action_count` | `actions_used` | **both present, same value**; `action_count` semantics change from `COUNT(actions)` to admitted actions (reservations) — see §3.3/§10 |
| `max_actions` | `actions_limit` | legacy alias kept |
| `llm_calls` | `llm_calls_used` | legacy alias kept |
| `max_llm_calls` | `llm_calls_limit` | legacy alias kept |
| `duration_ms`, `lease_utilization` | — | legacy-only, unchanged |
| — | `wall_used_sec`, `wall_limit_sec`, `remaining_wall_sec` | new |
| — | `remaining_actions`, `remaining_tokens`, `remaining_cost_usd`, `remaining_llm_calls` | new (`@property` values from snapshot) |
| — | `started_at`, `exhausted`, `exhausted_at`, `exhausted_dimension`, `exhaust_reason` | new |
| — | `cost_known`, `unknown_cost_events` | new |

Additionally keep legacy `max_wall_time_sec`/`tokens_total`/`max_tokens_total`/`wall_time_sec` aliases only if the Web type needs them; the canonical names for streams 2/4 are `BudgetSnapshot.to_dict()` names. `action_count == actions_used` (admitted actions, **not** `COUNT(actions)`), and `tests/test_llm_runtime.py:287` (`>=1`) still holds.

---

## 6. Fallback policy fix

### 6.1 `HarnessResult` classification (`xterfusion/harnesses/base.py:97-115`)

Add fields with defaults (all 12 existing construction sites compile unchanged):

```python
stop_reason: str = ""      # "" legacy | complete | budget_exhausted | timeout | hard_error | transient_exhausted | empty_plan | action_limit | stopped
retry_count: int = 0
budget: dict[str, Any] = field(default_factory=dict)   # BudgetSnapshot.to_dict()
```

Classification helper (in `base.py`, used by both harnesses and tests):

```python
FALLBACK_ELIGIBLE_STOP_REASONS = {"timeout", "hard_error", "transient_exhausted"}

def infer_stop_reason(result: HarnessResult) -> str:
    if result.stop_reason: return result.stop_reason
    if result.error: return "hard_error"     # legacy harnesses report only error
    if result.fact_ids or result.finding_ids: return "complete"
    return "unknown"                          # zero-fact, no error: NOT fallback-eligible
```

### 6.2 Eligibility matrix

| Stop reason | Fallback? | Why |
|---|---|---|
| `timeout` | ✅ | hard infrastructure failure |
| `hard_error` | ✅ | hard error (binary failure, persistent non-JSON, remote disconnect exhausted) |
| `transient_exhausted` | ✅ | retry budget spent on SSL/timeout |
| `budget_exhausted` | ❌ (+`harness_fallback_suppressed` audit) | fallback must never bypass the shared budget (this is the a-06..a-09 bug) |
| `action_limit` (per-intent cap) | ❌ | not an error; planner re-dispatches a new intent that continues within the shared task budget |
| `empty_plan` | ❌ | model-level `fallback_model` (existing `external.py:504-523`) already handles it; a second harness isn't a fix |
| `unknown` / legacy zero facts with no error | ❌ (+`early_fact_anomaly`, existing `agents.py:909-921`) | "zero new facts" is not a hard error — the other required fix |
| `complete` | ❌ | success |
| `stopped` (user/paused) | ❌ | respects control plane |

Pseudo-code (`WorkerAgent.execute_intent`, replaces `agents.py:886-907`):

```python
stop_reason = infer_stop_reason(h_res)
snapshot = self.budget_manager.snapshot(task_id)
fallback_ok = (
    self.fallback_harness is not None
    and self.fallback_harness is not active_harness
    and stop_reason in FALLBACK_ELIGIBLE_STOP_REASONS
    and not snapshot.exhausted
    and snapshot.remaining_actions > 0
    and snapshot.remaining_wall_sec > 0
)
if fallback_ok:
    ctx.remaining_budget = snapshot.to_dict()
    ctx.max_steps = min(ctx.max_steps, snapshot.remaining_actions)
    ctx.max_time_sec = min(ctx.max_time_sec, snapshot.remaining_wall_sec)
    audit("harness_fallback", {..., "reason": stop_reason, "previous_error": h_res.error[:500],
                               "remaining_budget": snapshot.to_dict()})
    fallback_res = self.fallback_harness.execute_intent(ctx)
    ...
elif self.fallback_harness is not None and stop_reason in {"budget_exhausted", "unknown", "action_limit"}:
    audit("harness_fallback_suppressed", {"reason": stop_reason, "remaining_budget": snapshot.to_dict()})
```

- **Shared context**: fallback receives the same `HarnessContext` instance (task_id, intent_id, scope, distilled facts, peer traces, budget snapshot) — it must not create a new task or scope. The native fallback is already the same app-level harness object sharing `BudgetManager`/`ToolBroker` (`app.py:303-313`), so once native is ledger-aware (§4.4) sharing is automatic.
- **Shared budget**: native honors `task_budgets` from the first action; the worker caps its input sizes as above. No new in-memory counters.
- **Reason recorded**: `harness_fallback` payload gets `reason`/`stop_reason`/`remaining_budget`; `HarnessResult.harness_name` on the final result makes the consuming report show which harness actually produced facts.
- **Model fallback** (`HarnessConfig.fallback_model`, `external.py:504-523`) is orthogonal and stays: it is a same-harness second model for non-JSON/empty turns, not a task-level fallback, and does not reset budgets.

---

## 7. Transient retry/backoff and adaptive Pi timeout

### 7.1 Error taxonomy (`xterfusion/runtime/llm.py`)

```python
class LLMError(RuntimeError): ...                       # base, keeps str(exc) readable
class LLMTransientError(LLMError):                      # retryable
    retry_after_sec: float | None
    status_code: int | None
    error_class: str                                    # ssl_eof | remote_disconnected | connection_reset | timeout | http_429/5xx | incomplete_read
class LLMTerminalError(LLMError): ...                   # not retryable
class LLMBudgetExhaustedError(LLMError): ...            # internal signal; carries BudgetSnapshot
```

`_post_json` (`llm.py:809-846`) classification:

| Condition | Class | Retry |
|---|---|---|
| `urllib.error.HTTPError` 408/425/429/500/502/503/504 (parse `Retry-After`) | transient | ✅ |
| `HTTPError` 400/401/403/404/405/409/410/413/415/422 | terminal (after existing optional-field strip retry `_maybe_strip_optional`) | ❌ |
| `urllib.error.URLError` whose `reason` is/contains `ssl.SSLError`, `SSLEOFError`, `SSLZeroReturnError`, `ConnectionResetError`, `ConnectionRefusedError`(transient if network), `socket.gaierror`(transient), `TimeoutError` | transient | ✅ |
| `http.client.RemoteDisconnected`, `ConnectionResetError`, `BrokenPipeError`, `http.client.IncompleteRead`, `TimeoutError`, `socket.timeout` | transient | ✅ |
| non-JSON body `json.JSONDecodeError` | terminal | ❌ |
| unconfigured profile / 4xx auth | terminal | ❌ |

`LLMResponse` gains `retry_attempts: int = 0` and `provider_error_class: str = ""` (additive; `llm.py:89-100`). `OpenAICompatibleProvider`/`AnthropicProvider` reuse the same helper; `ProfileLLMProvider` is the production path for Goal/Planner/native/verifier/chat.

### 7.2 Bounded same-session retry

```python
@dataclass(frozen=True)
class LLMRetryPolicy:
    max_attempts: int = 3            # initial + 2 retries
    base_delay_sec: float = 1.0
    max_delay_sec: float = 8.0
    jitter_ratio: float = 0.2        # delay *= 1 ± ratio, deterministic per attempt for tests
    def delay_for(self, attempt: int, retry_after_sec: float | None = None) -> float: ...
```

- Env/config overrides: `XF_LLM_MAX_ATTEMPTS`, `XF_LLM_RETRY_BASE_DELAY_SEC`, `XF_LLM_RETRY_MAX_DELAY_SEC`. Constructor kwargs `retry_policy=None, sleeper=time.sleep` added to providers (`LLMProvider` implementations), so tests inject a fake sleeper.
- **Budget-aware retries without coupling providers to agents**: add an optional keyword-only `budget_context: LLMBudgetContext | None = None` to `complete_json`/`complete_text` (default `None`; chat/other callers unchanged). `LLMBudgetContext` is a small protocol implemented by a `BudgetManager` adapter:
  ```python
  class LLMBudgetContext(Protocol):
      def llm_retry_allowed(self, *, delay_sec: float) -> tuple[bool, str]: ...  # wall/retry-fuel check
      def record_retry(self, *, kind: str, error_class: str, actor: str = "") -> None: ...  # audit + counter
  ```
  `GoalAgent`, `PlannerAgent`, the verifier LLM path and `NativeHarness` pass `budget_context=self._llm_budget_context(ctx)` when they call the provider; the provider retry loop calls `record_retry` per retry and stops early with the original `LLMTransientError` when `llm_retry_allowed` is false. This keeps the retry decision and the ledger in one place without importing control types into the provider (duck-typed protocol, `TYPE_CHECKING` import only).
- Wrapping both `complete_json` and `complete_text`: attempt loop; on `LLMTransientError` if `attempt < max_attempts-1` and budget allows (`snapshot.remaining_wall_sec > delay + min_call_floor_sec`, `transient_retries_used < limit`, `llm_calls_used < limit`) → sleep(delay), audit `llm_transient_retry`, retry **in the same process/session**; otherwise raise `LLMTransientError` (callers map to `transient_exhausted`/hard error).
- Same-session for external harnesses: the provider code is not in the subprocess; the bridge retries the whole command with the **same** `session_id`/`session_dir`/argv/prompt (Pi resumes the same session; Claude `--resume`; DSH SDK session). This is the "same session" semantic for external harnesses.
- Retry fuel is task-scoped: `BudgetLedger.record_retry(task_id, kind, actor)` increments `transient_retries_used` and emits the audit; `BudgetConfig.max_transient_retries_per_task` caps it, so a permanently broken endpoint can't loop forever.

### 7.3 Subprocess retry classification (`xterfusion/harnesses/external.py`)

```python
_RETRYABLE_STDERR = re.compile(
    r"(SSL:|SSLEOFError|SSLError|UNEXPECTED_EOF|RemoteDisconnected|Remote end closed|"
    r"Connection reset|Connection aborted|IncompleteRead|timed out|TimeoutError|"
    r"ECONNRESET|EPIPE|502 Bad Gateway|503 Service Unavailable|504 Gateway Timeout)",
    re.IGNORECASE,
)

def _is_retryable_process_failure(run_res: SubprocessRunResult) -> bool:
    if run_res.returncode == 0:
        return False
    text = f"{run_res.stderr}\n{run_res.stdout}"
    return bool(_RETRYABLE_STDERR.search(text))
```

In the turn loop (`external.py:525-568`, replacing the immediate timeout branch):

1. Build `effective_timeout` (§7.4).
2. Run command. On `subprocess.TimeoutExpired`: retry once (`attempt=1`) with `effective_timeout * 1.5` if remaining wall allows and `retry budget` allows; audit `harness_transient_retry` with `error_class="timeout"`. If still timing out → `harness_timeout` audit, `stop_reason="timeout"` (or `budget_exhausted` if `remaining_wall_sec<=0`), break/return.
3. On nonzero exit/no stdout: if `_is_retryable_process_failure` and retry fuel/attempts remain → sleep backoff, audit `harness_transient_retry`, retry same session. Else `harness_transient_retry_exhausted` (if it was retryable) or plain hard error; `stop_reason="transient_exhausted"|"hard_error"`.
4. Terminal failures (no matching signature, binary missing, repeated non-JSON): no retry, `stop_reason="hard_error"` (non-JSON after retries) or `empty_plan` handling (existing model-fallback path unchanged).
5. Backoff: `base * 2**attempt` capped `max_delay`, ±20% jitter; injectable `sleeper` (new optional `SubprocessBridgeHarness(..., sleeper=...)` constructor kwarg — backward compatible) so tests run instantly.

### 7.4 Adaptive Pi command timeout

New `HarnessConfig` fields (`base.py:24-36`): `max_command_timeout_sec: float = 180.0`, `command_timeout_per_action_sec: float = 12.0`, `transient_retry_attempts: int = 2`, `transient_retry_base_delay_sec: float = 1.0`, `transient_retry_max_delay_sec: float = 8.0`. Keep `timeout_sec: float = 60.0` as the legacy lower bound.

```python
def _effective_command_timeout(self, ctx, remaining_wall_sec: float, timeout_attempt: int = 0) -> float:
    base = float(self.config.timeout_sec or 60.0)                       # 60
    cap = float(self.config.max_command_timeout_sec or 180.0)           # 180
    per_action = float(self.config.command_timeout_per_action_sec)      # 12
    planned = max(1, min(int(self.config.max_actions_per_turn or 8),
                         int(self.config.max_actions_per_intent or 20)))
    target = min(cap, max(base, base + per_action * planned))           # 156 for 8/turn
    target = min(cap, target * (1.5 ** timeout_attempt))                # retry escalation
    return max(5.0, min(remaining_wall_sec, target))
```

Call site becomes `command_timeout = self._effective_command_timeout(ctx, snapshot.remaining_wall_sec, timeout_attempt)` replacing `min(config.timeout_sec, remaining_sec)` (`external.py:548-549`). If `remaining_wall_sec <= 5` → do not launch, `stop_reason="budget_exhausted"` (wall). This removes the observed 60 s premature kills for 20-action turns (b-02/a-07/a-11) without letting a hung subprocess exceed the adaptive cap.

### 7.5 Retry accounting rules

- Subprocess retry costs wall time (naturally consumed by the wall clock) and increments `transient_retries_used`; the retry attempt's LLM usage is unknown → `cost_source=unknown` for that turn if no usage returned; never fake $0.
- LLM transport retries: failed attempts have no usage; count the logical call once (`llm_calls_used` reserved before the attempt); retries tracked in `transient_retries_used` and audit. Tokens from the successful attempt are recorded normally.
- `max_attempts` default 3 (2 retries) for LLM; 2 attempts (1 retry) for the pi command timeout, per evidence that a single 60 s kill was usually a slow-but-progressing turn.

---

## 8. Session scope recommendation (intent vs task) and flag-planner interface

### 8.1 Recommendation

| Task shape | Recommended `session_mode` | Rationale |
|---|---|---|
| Ordinary single-intent / short task | `intent` (default) | bounded context; no cross-intent contamination; current behavior |
| **TSecBench/CTF multi-flag chain (`ctf_meta.flag_count > 1`)** | **`task`** | one model-side conversation across the whole challenge retains earlier credentials/paths/hypotheses; continuation rounds and follow-up intents benefit; this is the b-01/b-02/b-03 (0/4, 0/6, 0/4 flags) design gap |
| Multi-stage enterprise chain (`intranet_pivot`, stage gates) | `task` when explicitly configured | same reason; stage handoffs already carry facts, session is a bonus |
| DSH/Claude where session resume is not proven | respect `supports_session`; DSH SDK supports resume (`V2 §14`), Claude uses `--resume` | no fake continuity |
| Stateless debugging | `stateless` | explicit |

The recommendation is a **context optimization only**. Stream 2 passes an explicit `ExploitState` digest in `intent.params`, so correctness must not depend on session persistence. Session mode must be selectable per task, not just globally.

### 8.2 Implementation (in-scope files)

- `xterfusion/harnesses/base.py`: add
  ```python
  @dataclass(frozen=True)
  class SessionDecision:
      mode: str        # stateless | intent | task
      reason: str
  class SessionPolicy:
      @staticmethod
      def recommend(task: dict[str, Any]) -> SessionDecision:
          meta = (task.get("parsed_goal") or {}).get("ctf_meta") or {}
          if meta.get("is_tsecbench_task") and int(meta.get("flag_count") or 0) > 1:
              return SessionDecision("task", "multi_flag_ctf_chain")
          return SessionDecision("intent", "default")
  ```
  and `HarnessContext.session_mode_override: str = ""` (default keeps all construction sites valid).
- `xterfusion/harnesses/external.py`: `_session_enabled`/`session_id` (`external.py:238-251`) prefer `ctx.session_mode_override` when set; `task` mode → deterministic `session_id = "xf-" + task_id` (already supported) and **no per-intent cleanup**; `intent` mode keeps current cleanup (`PiHarness.cleanup_session`).
- `xterfusion/runtime/agents.py` (`WorkerAgent.execute_intent`): load task via `self.control.get_task(task_id)`, call `SessionPolicy.recommend`, set `ctx.session_mode_override`; emit `session_scope_selected` audit with mode/reason/session_id. Env/CLI override (`XF_TSECBENCH_SESSION_MODE=intent|task|auto`, default `auto`) is read by the platform stream and reflected in `ctf_meta` if desired; the runtime default stays `auto`→recommendation.
- Cleanup: task-mode session files live under the task sandbox `.sessions`; deletion on task archive/delete is a P2 item (platform stream owns task lifecycle). No DB table is required for session correctness (deterministic id + persisted files); if the platform wants restart-safe bookkeeping it can add `task_sessions` later.
- **Flag-planner interface**: stream 2 reads `BudgetSnapshot` (§5.1) and `can_continue`; when `can_continue` is false with flags remaining it requests `PAUSED` with that `exhaust_reason` (§14.1). Stream 2 may pass `intent.params["session_scope"]` to force per-intent stateless tracks; this plan's `SessionPolicy` is the default and can be overridden without code changes via `XF_TSECBENCH_SESSION_MODE`.

---

## 9. Exact files/interfaces changed

| File | Change | Notes |
|---|---|---|
| `xterfusion/storage/db.py` | `SCHEMA_SQL` + `task_budgets`; `_migrate_existing_tables` entries for `harness_turns`; `StateStore.record_harness_turn` optional kwargs | budget-owned (`task-6`), additive; existing DBs auto-migrate |
| `xterfusion/control/budget.py` | `BudgetLedger`/`BudgetLimits`/`BudgetSnapshot`/`ActionReservation`/`BudgetExhaustedError`; extended `BudgetConfig`; `BudgetManager = BudgetLedger` compat alias; keep `EscalationDecision`/`evaluate_timebox` | budget-owned (`task-6`) |
| `xterfusion/control/__init__.py` | export new symbols | additive |
| `xterfusion/control/controller.py` | `is_execution_allowed` uses new `check_budget_available`; `observe` budget summary extended; `delete_task` cleans `task_budgets`; optional `create_task(budget_limits=...)` | budget-owned (`task-6`) |
| `xterfusion/execution/broker.py` | step 5.5 `reserve_action`; `action_denied_budget`; approval-resume reservation; step-2 keeps task-state gate only | **budget-owned (`task-6`) — the no-bypass chokepoint; other streams (notably tooling) must not edit this file; their broker-side defense-in-depth requests are handed to budget (§14.2)** |
| `xterfusion/runtime/llm.py` | `LLMError`/`LLMTransientError`/`LLMTerminalError`; `LLMRetryPolicy`; `_post_json` classification; retry wrapper + optional `budget_context` kwarg (`LLMBudgetContext` protocol); `LLMResponse.retry_attempts`; provider constructor `retry_policy`/`sleeper` | budget-owned (`task-6`) |
| `xterfusion/runtime/llm_runtime.py` | pass `retry_policy` from env/config into `ProfileLLMProvider` (`build_for_profile`) | budget-owned (`task-6`), small |
| `xterfusion/runtime/agents.py` | `WorkerAgent` budget injection/fallback policy; `GoalAgent`/`PlannerAgent` `reserve_llm_call` + payload `remaining_budget` + halt audits; session-mode selection | budget-owned (`task-6`) |
| `xterfusion/runtime/orchestrator.py` | ledger start/round gate/finalize contract incl. unconditional objective-gate hook; PAUSED on exhausted/flag-gap; `objective_gate` attribute | **budget-owned (`task-6`) — single owner; flag stream supplies `FlagObjectiveGate`, it does not edit this file (§14.1)** |
| `xterfusion/harnesses/base.py` | `HarnessConfig` new fields/deprecations; `HarnessContext.remaining_budget` + `session_mode_override`; `HarnessResult.stop_reason/retry_count/budget`; prompt budget section; `SessionPolicy`/`infer_stop_reason` | budget-owned (`task-6`) |
| `xterfusion/harnesses/external.py` | ledger authority, per-turn checks, adaptive timeout, subprocess retry, stop_reason, task-session mode | budget-owned (`task-6`); shared sequentially with stream 3 (budget first; stream 3 must not edit) |
| `xterfusion/harnesses/native.py` | ledger gates in both loops, `reserve_llm_call`, stop_reason | budget-owned (`task-6`); stream 3 must not edit (see plan 03 review B2) |
| `tests/test_budget_ledger.py`, `tests/test_harnesses.py`, `tests/test_verifier_and_runtime.py` | new tests §11 + regression fixtures | all in widened `task-6` writeScope |
| `xterfusion/ctf/tsecbench_driver.py` | **stream 4 owns**; interface: create task with optional `budget_limits`, call `grant_extension` on continuation, report `budget`/`budget_exhausted` | cross-stream, not this task |
| `xterfusion/runtime/flag_policy.py` | **stream 2 owns**; `FlagObjectiveGate.evaluate(task_id) -> (ok, reason)` consumed by the budget-owned orchestrator hook | cross-stream |

**Ownership (resolved).** Lead has already widened `task-6` writeScope to `control/budget.py`, `control/controller.py`, `execution/broker.py`, `runtime/llm.py`, `runtime/llm_runtime.py`, `runtime/orchestrator.py`, `tests/test_budget_ledger.py` (in addition to harnesses/agents/db/tests). **The budget stream is the single owner of `execution/broker.py` and `runtime/orchestrator.py`.** If plan 03 keeps broker-side output-cap/artifact-evidence-linking defense-in-depth (review 4.B1 option b), that work is **handed to the budget stream** and landed as a separate, explicitly listed item in `task-6` (tested in `tests/test_budget_ledger.py`/`tests/test_harnesses.py`) — tools-agent must not edit `execution/broker.py`; the preferred plan-03 path is (a) tool self-cap + evidence linking via `node_audit["artifacts"]` with no broker edit. Same for `harnesses/native.py`: budget-owned; tooling exposes tools through the bridge prompt/default catalog in `base.py`/`external.py` only. **Implementation order across streams stays “budget first”**, then flag/tooling/platform consume the interfaces.

---

## 10. Backward compatibility

- `BudgetManager` import/name/constructor and `BudgetConfig` fields: unchanged; new fields append with defaults. `BudgetManager` becomes an alias/subclass of `BudgetLedger` (no call-site changes; `app.py:116`, 9 tests).
- `check_budget_available`/`get_summary` signatures and existing keys unchanged; new keys additive (`web/server.py:1047`, frontend type, `tests/test_llm_runtime.py:287`).
- `HarnessConfig`: `timeout_sec` remains the lower bound; `max_actions_per_task`/`max_time_per_task_sec` default to `None` (means "use ledger") and, when explicitly set, tighten the ledger (existing test with `=1` still passes; `external.py:472-496` references updated).
- `HarnessContext`/`HarnessResult` gain optional fields with defaults; all existing constructors (`agents.py:873`, `external.py`, `native.py`, `ctf/solver.py`, tests) compile untouched.
- Providers keep `complete_json(role, system_prompt, user_payload, tier)` signature; new keyword-only args default to `None`/`time.sleep`; `LLMTransientError` subclasses `RuntimeError`, so existing `except RuntimeError`/string logging still works.
- DB: new table + additive columns only; old code reading the same DB ignores them; `budget_ledger` untouched → **rollback is a code revert with the DB still readable**.
- Legacy tasks/DBs: lazy `ensure_task` + backfill means an upgraded binary on an old DB behaves like before (100-action/5-USD/80-call defaults, wall 600 s), except the bypasses are now closed.
- Report/UI: tsecbench report extension is stream 4's; `get_summary` extras are opt-in for consumers. No existing HTTP API field removed; `get_summary` now returns the `BudgetSnapshot.to_dict()` superset plus legacy aliases (`action_count==actions_used`, `cost_usd==cost_used_usd`, `max_actions==actions_limit`, `llm_calls==llm_calls_used`, `max_llm_calls==llm_calls_limit`).
- Behavior changes to call out in release notes: **`action_count` now means admitted actions (successful budget reservations), not `COUNT(actions)` rows** — pre-existing pre-change rows may include denied/proposed/pending actions, so a migrated UI counter can look lower by the number of denied proposals; `tests/test_llm_runtime.py:287` only requires `>=1` and is unaffected. Default pi per-task action cap effectively becomes `BudgetConfig.max_actions=100` (was 60) unless harness config sets an explicit lower value; native/fallback now obey a wall clock and action cap; fallback on "zero facts" is replaced by planner re-dispatch; CTF tasks with flags remaining no longer end `COMPLETED`/"settled" (they end `PAUSED` with the gate reason). The platform stream should set `budget_limits` (e.g. actions 60–80, wall 600) to preserve the previous per-challenge envelope until flag-aware planning proves more actions are worthwhile.

---

## 11. Test plan

Runner: stdlib `unittest` (no pytest in this repo). Baseline before changes: `python -m unittest discover -s tests` → **106 tests, 1 pre-existing failure** = `tests.test_proxy_and_resource_control.TestProxyScriptVcsAndResourceControl.test_global_recording_proxy_forwards_blocks_and_rate_limits` (known proxy `404 != 403`, documented in `HARNESS_LEVEL_REVIEW_V2.md`). All new tests use temp `StateStore`/`LocalSandboxChannel` like `tests/test_harnesses.py:32-96`; external harnesses use fake `command_runner` (`SubprocessRunResult`) and injected `sleeper` so no network/model is required.

### 11.1 Unit tests — `tests/test_harnesses.py`

Harness/bridge-integration tests live here (fake `command_runner`, prompt exposure, stop-reason, session ids). Ledger-only tests listed in §11.1a are implemented in the new `tests/test_budget_ledger.py`; the ledger rows kept in the table below describe harness-side integration behavior and may be duplicated/moved to §11.1a during implementation (no behavior lost).

| Test | Setup | Key assertions |
|---|---|---|
| `test_budget_ledger_shared_action_cap_across_pi_and_native` | ledger max 3; Pi fake runner emits 2-action plans; native deterministic concurrency | `actions` executed across both harnesses == 3; 4th broker call denied with `budget_exhausted_actions`; exactly one `budget_exhausted` audit per dimension |
| `test_budget_ledger_legacy_backfill_counts_existing_rows` | broker executes 2 actions before `ensure_task`; seed 1 `budget_ledger` LLM row | snapshot `actions_used==2`, tokens/cost backfilled, `budget_created.source=="backfill"` |
| `test_budget_ledger_backfill_is_idempotent` | call ensure 3× | one row, counters unchanged, one `budget_created` event |
| `test_budget_ledger_hard_stops_on_cost` | `BudgetConfig(max_cost_usd=0.001)`; `record_usage(cost=.002)` | snapshot exhausted cost; `can_continue==(False,"budget_exhausted_cost")`; later `reserve_action` denied; `action_denied_budget` audit |
| `test_budget_ledger_wall_time_is_persisted_and_positive` | backdate `started_epoch` by 601 s | snapshot exhausted `wall_time`; `wall_used_sec>=600`; audit `elapsed_sec>=600` (guards b-02 negative `max_time_sec`) |
| `test_budget_ledger_tokens_and_llm_call_caps` | max_tokens small / max_llm_calls=1 | token/llm exhaustion dimensions and reasons correct; no overshoot beyond documented one-call allowance |
| `test_budget_extension_audited_and_clamped` | `grant_extension(actions=1000, wall_sec=99999)` | limits clamped to `max_extension_*`; `budget_extended` audit; no automatic extension anywhere |
| `test_bridge_uses_global_ledger_not_private_counters` | `HarnessConfig(max_actions_per_task=None)`, ledger max 2; two `execute_intent` calls | 2 total actions across intents; second intent sees 0 remaining |
| `test_bridge_legacy_task_caps_tighten_only` | config `max_actions_per_task=1` (existing test `tests/test_harnesses.py:436-488` preserved) | 1 action then `harness_action_limit`; cannot raise a ledger cap |
| `test_effective_command_timeout_adaptive_and_clamped` | helper with remaining wall 20/100/1000, attempt 0/1 | 60 ≤ t ≤ 180, t ≤ remaining_wall, retry attempt larger |
| `test_bridge_retries_transient_ssl_failure_same_session` | fake runner returns `(1, "", "SSL: UNEXPECTED_EOF_WHILE_READING")` once then plan | 2 invocations, same `session_id` in argv, sleeper delay ≥ base, `harness_transient_retry` audit, final result ok |
| `test_bridge_does_not_retry_terminal_failure` | runner returns `(1, "", "unknown option --bogus")` | exactly 1 invocation, `stop_reason=="hard_error"`, `harness_transient_retry_exhausted` absent |
| `test_bridge_timeout_retried_once_with_larger_timeout` | runner raises `subprocess.TimeoutExpired` first, plan second | second `timeout_sec` arg > first; no `harness_timeout` error result; retry audit `error_class=="timeout"` |
| `test_prompt_exposes_remaining_budget` | `ctx.remaining_budget = ledger.snapshot().to_dict()` | parsed prompt JSON has `remaining_budget.remaining_actions/remaining_wall_sec/exhausted` and the budget rules |
| `test_stop_reason_inference_legacy_and_budget` | `HarnessResult(error=...)` vs no-facts-no-error vs `stop_reason="budget_exhausted"` | `hard_error` / `unknown` / unchanged; eligibility set §6.2 |
| `test_session_policy_recommends_task_for_multi_flag_ctf` | `parsed_goal.ctf_meta` flag_count 4 vs 1 | `task`/`intent`, reasons recorded |
| `test_task_session_mode_reuses_session_across_intents` | mode `task`: two intents | identical `session_id`; mode `intent`: different ids; `session_scope_selected` audit |
| `test_bridge_retry_reuses_pi_session_id` | Pi `build_command` + fake retryable runner | both invocations carry the same `--session-id` (`xf-<task>:<intent>` / task-mode id) and `--session-dir` |
| `test_bridge_retry_reuses_claude_resume` | Claude `build_command` first `--session-id`, retry after a retryable failure | retry command uses `--resume <same uuid>` (not a new `--session-id`) |
| `test_bridge_retry_reuses_dsh_sdk_session` | DSH SDK helper argv/env on first and retry | same `session_id`/SDK resume argument; same `DSH_HOME`; key only via env |

### 11.1a Ledger/telemetry unit tests — new `tests/test_budget_ledger.py`

This new file (in widened `task-6` writeScope) owns the ledger-centric tests; harness/runtime integration tests stay in the two files below. It also hosts the optional budget-owned broker defense-in-depth tests if plan 03's broker-side request is accepted (§14.2).

| Test | Assertions |
|---|---|
| `test_task_budget_created_lazily_with_defaults` | new task id → one row, `budget_created` with `source="new"`, limits == `BudgetConfig.limits()` |
| `test_legacy_backfill_counts_admitted_actions_only` | seed 100 succeeded/failed + 8 denied actions + LLM ledger rows → `actions_used == admitted count (100)`, not `107`; `started_epoch` = earliest admitted action; `budget_created.source=="backfill"`; resumed task has 0 remaining (correct, not 107/100 "over-budget by 7") |
| `test_backfill_excludes_pending_and_proposed_actions` | pending_approval/proposed rows do not consume; approved/executing/succeeded/failed/unknown do |
| `test_reserve_action_is_atomic_under_concurrency` | N threads try N+1 reservations at cap N → exactly N succeed, 1 denied, counter == N |
| `test_reserve_action_hard_stops_each_dimension` | actions / wall_time / tokens / cost / llm_calls each exhaust in isolation; dimension priority order wall→actions→llm_calls→tokens→cost matches plan |
| `test_budget_exhausted_audit_once_per_task_dimension` | repeated denials → exactly one `budget_exhausted` event; subsequent denials reuse `exhaust_reason` |
| `test_approval_resume_denied_when_budget_consumed` | create ASK action → consume remaining fuel via other actions → approve → `resume_approved_action` returns `DENIED` with `budget_exhausted_<dim>`, action never executes (`succeeded` absent), `action_denied_budget` audit |
| `test_record_usage_updates_counters_and_journal_atomically` | one `budget_ledger` row + counters updated in same transaction; `get_summary` aligned keys equal `snapshot.to_dict()` |
| `test_unknown_cost_not_priced_as_zero` | usage without cost → `cost_used_usd` unchanged, `unknown_cost_events==1`, `cost_known==False`, telemetry says unknown |
| `test_grant_extension_clamped_and_audited` | extension adds fuel up to `max_extension_*`; `budget_extended`; no reset |
| `test_xf_task_budget_enforce_kill_switch` | env `XF_TASK_BUDGET_ENFORCE=0` → legacy pre-check only, `budget_enforcement_disabled` audit recorded once at startup; default/unset = enforce |
| `test_get_summary_superset_contract` | legacy keys (`action_count`, `max_actions`, `cost_usd`, `max_cost_usd`, `llm_calls`, `max_llm_calls`, `duration_ms`, `lease_utilization`) + every `to_dict()` key present; `action_count == actions_used` |

### 11.2 Unit tests — `tests/test_verifier_and_runtime.py`

| Test | Assertions |
|---|---|
| `test_fallback_only_on_hard_error_not_zero_facts` | fake external harness variants: `error="boom"` → fallback fires; zero facts/no error → no fallback + `early_fact_anomaly`; `stop_reason="budget_exhausted"` → no fallback + `harness_fallback_suppressed` with reason |
| `test_fallback_shares_task_budget_and_context` | Pi-like fake consumes N-1 actions then `budget_exhausted`; fallback receives same `ctx.task_id`/`ctx.remaining_budget`; any fallback action denied at ledger cap; `harness_fallback` payload has `reason`/`remaining_budget` |
| `test_orchestrator_stops_on_budget_exhaustion_and_pauses` | `BudgetConfig(max_actions=1)`; `run_task` → no further rounds, task status `PAUSED`, reason `budget_exhausted_actions`, no "All actionable intents settled" completion, settlement summary written |
| **`test_orchestrator_finalize_gates_completion_when_flags_remain_not_exhausted`** | inject `orchestrator.objective_gate = lambda tid: (False, "flag_objective_incomplete;remaining=1/4")`; run a CTF-shaped task to a max-rounds/zero-intent stop **with budget headroom**; assert status `PAUSED`, reason **starts with** the gate base reason and (for a max-rounds stop) ends with the orchestrator-owned `;rounds_exhausted` (never "All actionable intents settled"), audit `task_completion_gated_flags_remaining` present with base+final reasons, `COMPLETED` never set, transfer brief skipped, settlement handoff written |
| `test_orchestrator_finalize_injects_gate_ok_completes` | fake gate `(True, "")` → `COMPLETED` reason `flag_objective_satisfied` for CTF, legacy reason for non-CTF, even with exhausted budget |
| `test_orchestrator_finalize_exhausted_uses_verbatim_exhaust_reason` | gate `(False, "flag_objective_incomplete")` + exhausted budget → `PAUSED` reason exactly `budget_exhausted_<dim>`, one `budget_exhausted` audit (no duplicate), `task_completion_gated_flags_remaining` absent |
| `test_orchestrator_finalize_gate_import_error_falls_back_to_completed` | no flag_policy module + no injected gate → legacy `COMPLETED` (current behavior) |
| **`test_orchestrator_finalize_real_lazy_import_path`** | write a temporary `flag_policy.py` stub into a temp dir/`sys.modules` defining `FlagObjectiveGate(store, control, exploration, budget_manager=None, evidence_store=None, config=None)` whose `evaluate` returns `(False, "flag_objective_incomplete;remaining=1/4")`; construct `Orchestrator` with **no injected gate** and run a CTF-shape task → real lazy construction succeeds (no `TypeError`) → `PAUSED`; assert constructor received the orchestrator's real collaborators (`store is orch.store`, `control is orch.control_plane`, `exploration is orch.exploration_graph`, `budget_manager is orch.budget_manager`) |
| **`test_orchestrator_finalize_appends_rounds_exhausted_suffix`** | inject gate returning base reason `(False,"flag_objective_incomplete;remaining=1/4")`; stop via max rounds → PAUSED reason starts with base and ends `;rounds_exhausted`; audit `task_completion_gated_flags_remaining` has `gate_reason` (base) and `final_reason` (with suffix) |
| **`test_orchestrator_run_task_on_already_exhausted_task_pauses`** | ledger pre-exhausted (`wall_time`/`actions`) + task RUNNING; `run_task` → gate evaluated, status becomes `PAUSED` (not RUNNING), reason exactly the verbatim `budget_exhausted_<dim>`, settlement handoff written, transfer brief skipped, no actions executed; re-run after `grant_extension` proceeds |
| `test_orchestrator_finalize_flags_remaining_payload_tolerates_missing_meta` | gate `(False,"flag_objective_incomplete")` with `ctf_meta` missing `remaining_flags`/counts → audit `flags_remaining` is `None`/partial (no `KeyError`), finalize still PAUSED |
| `test_planner_sees_remaining_budget_and_halts_when_exhausted` | fake LLM captures `user_payload["remaining_budget"]`; with exhausted ledger `wakeup_and_plan` returns `[]`, zero provider calls, `planner_budget_halt` audit |
| `test_goal_agent_budget_exhausted_raises_typed_error` | no LLM call; `BudgetExhaustedError.dimension` correct; orchestrator converts to PAUSED |
| `test_llm_transient_retry_succeeds_on_ssl_eof` | fake transport raises `LLMTransientError("ssl_eof")` twice then returns plan; attempts==3; sleeps `[1.0, 2.0]`; `llm_transient_retry` audits |
| `test_llm_terminal_error_not_retried` | 401 → exactly 1 attempt, `LLMTerminalError` |
| `test_llm_retry_respects_remaining_wall_and_retry_budget` | retry pre-check refuses when wall/retry fuel exhausted; raises original transient error |
| `test_transient_error_does_not_abort_run_task` | fake provider raises SSL EOF once, then deterministic plan; `run_task` completes; no `solver_error` warning (regression for b-01/b-03) |
| `test_worker_execute_includes_stop_reason_and_budget` | outcome dict has `stop_reason`/`budget`, `harness_turns`/audit get them |

### 11.3 Focused evidence-derived regression fixtures

1. **a-07-style bypass regression (`tests/test_harnesses.py`)**: Pi fake runner keeps returning an empty plan / action-limit stop after the ledger's action cap is consumed (simulating the 60/100 mismatch: pi stops at 60, fallback would run ~40 more). Use `WorkerAgent` with `fallback_harness=NativeHarness` and a registered `http_probe` channel. Assert: total reserved actions ≤ `max_actions` (no 107-row replay), native fallback either not invoked or capped to remaining fuel, `harness_fallback_suppressed`/`budget_exhausted` audits present, and `actions` table has no `succeeded` rows after the cap. This is the direct regression for 107→≤cap.
2. **b-02-style wall regression**: backdate the ledger's `started_epoch` by 610 s before `execute_intent`; assert immediate stop with `budget_exhausted_wall_time`, `elapsed_sec>=600`, **no** negative `max_time_sec` payload, and fallback suppressed.
3. **b-01/b-03-style SSL regression**: fake provider transport raises `LLMTransientError("ssl_eof")` on the first Goal/Planner call and succeeds on retry; `run_task` completes (no `solver_error` in driver warning path when simulated).
4. **Retry-exhaustion regression**: permanent SSL EOF raises after `max_attempts`; `LLMTransientError` surfaces as `transient_exhausted` harness stop; worker fallback eligible exactly once; retries bounded by `max_transient_retries_per_task`; no infinite loop (test timeout).

### 11.4 Commands / acceptance gates

```bash
python -m unittest tests.test_budget_ledger -v        # new ledger/telemetry/backfill/kill-switch tests
python -m unittest tests.test_harnesses -v
python -m unittest tests.test_verifier_and_runtime -v
python -m unittest tests.test_control_and_broker -v
python -m unittest discover -s tests                  # expect 106 + N tests, only the known proxy failure
```

Implementation acceptance additionally requires a synthetic end-to-end: two harnesses (fake pi + native fallback) on one task, assert `task_budgets` counters equal the `budget_ledger` sums and the count of **admitted** `actions` (status != denied/pending/proposed) and that `get_summary()["exhausted"]` is set with exactly one `budget_exhausted` event. Real-benchmark re-run is desirable but not required for this stream (VPN/platform state; stream 4 owns it).

---

## 12. Risks and mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Broker-level reservation changes existing tests/flows (verifier probes now consume fuel) | low | defaults unchanged (100 actions), tests assert low counts; document action_accounting = attempts; add/adjust test fixture budgets where needed |
| One-call overshoot on tokens/cost (pre-check then record) | bounded | cap wall/actions also enforced; record then mark exhausted; document bounded overshoot; optional prompt-size estimate (`len(prompt)/4`) pre-check for known models |
| `unknown` cost makes USD cap unenforceable | medium | token/action/wall caps still bind; `cost_known=false` in telemetry/report; no fake zeros; pi pricing already exact in binding (`V2 §14`) |
| Wall clock uses `time.time()` → clock jumps | low | store epoch; clamp negative/impossible values (`max(0, now-started)`); wall is advisory fallback when `started_epoch<=0`; tests freeze by injecting epoch |
| Fallback now rare/never for intent-cap stops; planner must re-dispatch | medium | planner already creates new intents on zero-intent wakeups; add `action_limit` handling to re-dispatch a fresh intent within remaining task budget (stream 2 overlap; note as dependency) |
| Paired per-intent cap of 20 actions might exhaust a 100-action task in 5 intents | medium | planner should balance per-intent caps; `BudgetSnapshot.remaining_actions` in planner payload enables it |
| Task wall cap 600 s could starve continuation rounds | medium | `grant_extension` contract with platform stream (§14.3); default per-challenge envelope documented; driver can pass larger limits |
| `orchestrator.py`/`broker.py` scope ownership conflicts | blocking | explicit §9 note; lead must widen task-6 scope or split; interface contract §14.1 lets stream 2 own orchestrator if preferred |
| Task-mode Pi session context grows unbounded for long chains | medium | `session_mode=intent` default; task mode only for multi-flag CTF; existing prompt delta + `distilled_facts` bound the per-turn prompt; context-window/delta cursor already governed (`V2 §12`); add session cleanup on task delete (P2) |
| Retry storms on a down provider | low | bounded attempts + per-task retry fuel + backoff cap + wall cap; `llm_terminal_error` for auth/4xx |
| Schema change on long-lived DB | low | additive `CREATE TABLE IF NOT EXISTS` + `ALTER`-free; rollback = code revert; no destructive migration |

---

## 13. Rollout and rollback

**Rollout order** (each phase independently shippable/testable; no phase depends on stream 2/3/4 landing):

1. **Phase A — ledger core + persistence + compat view** (`storage/db.py`, `control/budget.py`, `control/__init__.py`): new table, `ensure_task`, backfill, `snapshot`/`can_continue`/`record_usage` counters, `get_summary` extras. Behavior-neutral except diagnostics (`budget_created`). Tests §11.1a (`tests/test_budget_ledger.py`).
2. **Phase B — hard stop at broker** (`execution/broker.py`, `control/controller.py`): `reserve_action` step 5.5, `action_denied_budget`, approval-resume reservation, delete cleanup. This closes the fallback/native action bypass. Add env kill-switch **`XF_TASK_BUDGET_ENFORCE`** (default `1`/enabled after green tests). Documented operational semantics: `=0` disables only the broker reservation hard-stop and falls back to the legacy pre-check (`BudgetConfig` action/cost/llm-call gate), still records usage/journal but **cannot extend a cap**; startup logs/audits `budget_enforcement_disabled` once per process so a disabled run is never mistaken for an enforced one. Rollout monitoring checks the absence of that event; rollback sets it to `0` (and reverts code if needed).
3. **Phase C — harness budget awareness** (`base.py`, `external.py`, `native.py`, `runtime/agents.py`): remove private counters, snapshot-driven caps, prompt `remaining_budget`, stop_reason, planner/goal reserve.
4. **Phase D — fallback policy** (`runtime/agents.py`, `base.py`): eligibility matrix, shared context/limits, suppression audits (green after Phase C).
5. **Phase E — retry/backoff + adaptive Pi timeout** (`runtime/llm.py`, `llm_runtime.py`, `external.py`): typed errors, policy, subprocess retry, adaptive timeout.
6. **Phase F — orchestrator stop/finalize + session policy** (`runtime/orchestrator.py`, `base.py`, `external.py`, `agents.py`): PAUSED-on-exhaustion, **unconditional `objective_gate` finalize contract (gate-ok→COMPLETED `flag_objective_satisfied`; exhausted+flag-gap→PAUSED verbatim `exhaust_reason`; not-exhausted+flag-gap→PAUSED gate base reason + orchestrator-appended `;rounds_exhausted`/`;no_progress`/`;zero_intent` + `task_completion_gated_flags_remaining`; real lazy import with plan-02 6-arg constructor, ImportError→legacy)**, `SessionPolicy`, task-mode session ids.
7. **Phase G — regression + doc update**: full suite, synthetic fixture, update `HARNESS_LEVEL_REVIEW_V2.md` status section, report template interface note for stream 4.

**Envelope defaults**: keep `BudgetConfig` defaults (100 actions / 600 s / 2M tokens / $5 / 80 LLM calls / 20 retries) for backward compatibility; platform stream may override per challenge. Announce that pi's effective task cap changes 60→ledger limit (usually 100) unless the harness config/ledger sets 60–80; benchmark envelope should be pinned by the driver in the same release.

**Rollback**: all changes are code + additive schema. Revert the code (or set `XF_TASK_BUDGET_ENFORCE=0` in Phase B before Phase C lands) → old counters/behavior return; `task_budgets` table and `harness_turns` columns remain harmlessly unused. No data rewrite is performed. If Phase B is rolled back after actions were denied, no action state is corrupted (denied rows are normal rows). Emergency operator escape hatch: `BudgetLedger.reset_task`/`grant_extension` (audited) rather than direct DB edits.

**Monitoring after rollout**: `budget_exhausted` count per run/challenge and dimension; `harness_fallback` count + reasons (expect near-zero on budget stops); actions per task distribution (expect ≤ cap, no 105+); `transient_retry` success ratio; `unknown_cost_events`; task wall duration vs cap. Stream 4 should surface these in the per-challenge JSONL/report.

---

## 14. Cross-stream interfaces, assumptions, open questions

### 14.1 Flag planner (stream 2, `task-2`/`task-7`)

- **Consumes** `BudgetLedger.snapshot(task_id)` / `can_continue(task_id)` / `remaining_*` (§5.1, frozen `to_dict` keys) and `ctx.remaining_budget` in intents. `can_continue` is read-only and safe before synthesizing tracks.
- **Completion gate contract (owner: budget stream; consumer: flag stream)**: `FlagObjectiveGate.evaluate(task_id) -> (ok: bool, reason: str)` lives in `xterfusion/runtime/flag_policy.py` (stream 2) and is called **unconditionally at finalize** (not only on budget exhaustion) via the budget-owned `Orchestrator.objective_gate` hook / lazy import (§4.5). Constructor contract (plan 02 approved, do not change plan 02): `FlagObjectiveGate(store, control, exploration, budget_manager=None, evidence_store=None, config=None)`; the orchestrator's lazy path constructs `FlagObjectiveGate(self.store, self.control_plane, self.exploration_graph, budget_manager=self.budget_manager)` (optional `evidence_store`/`config` accepted as `None`) — never a one-arg `FlagObjectiveGate(self.store)` (would raise `TypeError`, not `ImportError`). Four branches:
  - `(True, "")` → `COMPLETED` (CTF reason `flag_objective_satisfied`; legacy reason for non-CTF) even if the budget is exhausted.
  - `(False, reason)` **and** `snapshot.exhausted` → `PAUSED`, reason **verbatim** `snapshot.exhaust_reason` (`budget_exhausted_<dim>`); if the gate returned `(False, "budget_exhausted_<dim>")`, `snapshot.exhaust_reason` wins (precedence, never flag-wrapped); single `budget_exhausted` audit; settlement handoff; no transfer brief.
  - `(False, reason)` **and not** exhausted → `PAUSED` with an **orchestrator-owned** reason built from the gate's **base** reason + orchestrator-appended suffix: `;rounds_exhausted` (from `rounds_executed`), `;no_progress` (consecutive zero-intent/no-progress wakeups), optionally `;zero_intent` (from `zero_intent_wakeups`); e.g. gate returns `flag_objective_incomplete;remaining=4/4` and the orchestrator sets `flag_objective_incomplete;remaining=4/4;rounds_exhausted`. Audit `task_completion_gated_flags_remaining` with `{task_id, gate_reason: base_reason, final_reason, flags_remaining: <best-effort>, budget}`; settlement handoff; no transfer brief. This covers the observed "COMPLETED/All actionable intents settled while flags remain" defect for max-round/zero-intent stops, not just budget stops.
  - Gate import unavailable (`ImportError`, stream 2 not merged) → legacy unconditional `COMPLETED` (current behavior).
  Flag stream must not mark a task complete while `can_continue` is true and flags remain. **Gate base-reason vocabulary** (approved plan 02; the gate must return only these, never the suffixes): `(True,"")`, `(False,"budget_exhausted_<dim>")`, `(False,"flag_objective_incomplete;pending_submission;remaining=x/y")`, `(False,"flag_objective_incomplete;remaining=x/y")`. The `;rounds_exhausted`/`;no_progress`/`;zero_intent` suffixes are **orchestrator-owned and appended by plan 01's finalize**, so plan 02 never emits them (R2 resolved; no plan 02 change). `flags_remaining` in the audit is intentionally best-effort (`.get` chain over `parsed_goal.ctf_meta`, possibly absent until the platform stream writes `remaining_flags`; `null` acceptable) — never assume the key exists. The budget stream owns `orchestrator.py`; the flag stream must not edit finalize.
- **Session**: stream 2 recommends `session_mode="task"` for `ctf_meta.flag_count>1`; its `ExploitState` digest in `intent.params` keeps correctness independent of session; session selection is in `SessionPolicy` and overridable by env/`ctf_meta` (no code dependency from stream 2 on session internals).
- **Open question**: does stream 2 want per-track budget allocation (e.g. reserve half the remaining actions for an unexplored flag track)? If yes, add `BudgetLedger.sub_reserve(task_id, track_id, actions)` later; **not** part of this plan (would complicate no-bypass accounting). Default: stream 2 reads remaining fuel and self-balances.

### 14.2 Tooling (stream 3, `task-3`/`task-8`)

- Every new tool invoked through `ToolBroker` consumes exactly 1 action from the same ledger (uniform accounting; no tool-specific multiplier in v1). If artifact tools need weighted cost (bytes/time), add an optional `budget_cost_units` field to the tool spec later; this plan keeps `reserve_action` × 1.
- Tool approval/tool-spec denials happen **before** reservation (broker order: spec → resource → scope → approval → budget) so rejected proposals don't burn the action budget; only admitted executions count.
- Tool results/evidence unchanged; no budget data in tool output. New tools must not spawn `broker.submit` internally outside the same task.
- **Ownership**: `execution/broker.py` and `harnesses/native.py` are budget-owned (`task-6`); tools-agent must not edit them (review 4.B1/4.B2). Preferred broker-independent traceability: tools self-cap stdout/stderr, register artifacts via the channel's `EvidenceStore`, and put `{sha256, media_type, size_bytes, rel_path, source}` into `node_audit["artifacts"]` (the broker already persists `node_audit_json`). If broker-side output-cap/artifact-evidence linking is still wanted, it is a **budget-stream `task-6` addition** (defense-in-depth), listed and tested there; tools-agent lists it as a dependency only. Tooling exposure for native goes through the bridge prompt/default catalog in `harnesses/base.py`/`external.py` (budget-owned, sequential “budget first”).

### 14.3 Platform (stream 4, `task-4`/`task-9`)

- `ControlPlane.create_task(..., budget_limits: dict | None)` / `app.budget.ensure_task(task_id, limits=...)` lets the driver pin a per-challenge envelope (recommended `actions=60–80, wall_sec=max(min(600, challenge budget), 600), tokens, cost`). Without it, `BudgetConfig` defaults apply.
- **Continuation**: same `task_id` = same ledger; driver must call `app.budget.grant_extension(task_id, actions=..., wall_sec=..., reason="continuation_round", actor="tsecbench_driver")` if it wants additional fuel, subject to `max_extension_*` caps. No implicit refill; a continuation with no fuel must be recorded as `budget_exhausted`, not a silent no-op.
- **Report**: read `app.budget.get_summary(task_id)` (existing) + the new keys (`wall_time_sec`, `remaining_*`, `exhausted`, `exhausted_dimension`, `exhaust_reason`, `cost_known`) and per-turn `harness_turns`/audit fields; add `budget`/`budget_exhausted`/`fallbacks`/`limits` to the per-challenge record. This plan does not edit the driver/report.
- **Status semantics**: driver should treat `run_task` returning `status=PAUSED` + `stop_reason=budget_exhausted_*` as a normal partial result (score without flag), not a `solver_error` crash.
- **Isolation**: per-challenge task id already isolates budgets; stream 4's per-challenge exception isolation must not reset/delete `task_budgets` between attempts (only `delete_task` does).
- **Open question**: continuation extension amounts and whether a continuation should instead be a fresh sibling task with a fresh budget. Recommendation: same task + audited bounded extension (preserves the per-challenge envelope); sibling task would double-count cost per challenge, so not recommended.

### 14.4 Repo-level assumptions

- `StateStore` is SQLite with one connection + `RLock`; no multi-process writers to the same DB (assumption of the atomic `UPDATE` design).
- The only action execution path is `ToolBroker.submit`/`_execute_persisted_action` (verified: harnesses, CTF solver, verifier, approval resume all go through it).
- `BudgetConfig` remains the process-level default source; per-task DB row is authoritative after creation.
- Extending `run_task` finalization to `PAUSED` assumes the driver/platform accepts `PAUSED` as a terminal-ish state for a challenge attempt (control plane already has `PAUSED`, `controller.py:141-161`; no new enum needed).
- Retry assumes transient provider faults are recoverable within 2 retries; permanent SSL failures terminate as `transient_exhausted` and are reported, not silently swallowed.

### 14.5 Open questions for lead/reviewer

1. **Ownership (resolved)**: lead widened `task-6` to all needed files; the budget stream owns `execution/broker.py`, `runtime/orchestrator.py` and `harnesses/native.py` (single owner, §9). Open sub-question only: whether plan 03's optional broker output-cap/artifact-evidence linking is accepted — if yes, it is a budget-owned `task-6` addition, not a tools-agent edit.
2. **Default envelope**: keep `BudgetConfig` defaults (100 actions/600 s) or pin benchmark envelope at 60 actions/600 s to preserve the pi envelope? Recommendation: defaults unchanged; driver pins benchmark envelope in the platform stream.
3. **`action_limit` re-dispatch**: after a per-intent cap the planner must dispatch a follow-up intent (no native fallback). This is a small stream-2 behavior change; confirm it is in `02_flag_planner.md`.
4. **Cost `unknown` policy**: is it acceptable that USD caps are best-effort for unknown-cost harnesses (DSH text/Claude without usage) while tokens/actions/wall stay hard? Recommendation: yes; surface `cost_known=false` rather than fake pricing.
5. **Flag-gate reason strings (RESOLVED, no plan 02 change)**: plan 02's `FlagObjectiveGate` returns only the base contract — `(True,"")`, `(False,"budget_exhausted_<dim>")`, `(False,"flag_objective_incomplete;pending_submission;remaining=x/y")`, `(False,"flag_objective_incomplete;remaining=x/y")`. The `;rounds_exhausted`/`;no_progress`/`;zero_intent` suffixes are **orchestrator-owned** (plan 01) and appended at PAUSED-time from `rounds_executed`/`zero_intent_wakeups`; report/telemetry aggregates on the full `final_reason` while tests assert base and suffix separately.

---

## 15. Acceptance criteria (definition of done)

1. A single `task_budgets` row exists per task and `actions_used` equals **admitted actions** (successful reservations: `approved`/`executing`/`succeeded`/`failed`/`unknown`; denied/pending/proposed rows are excluded), while `tokens_*`/`cost_used_usd` equal the `budget_ledger` sums for that task at all times; wall time is derived from `started_epoch` (checked by unit tests in `tests/test_budget_ledger.py` and a `get_summary()` superset assertion). Legacy backfill uses the same admitted-action query (`a-06`-style 8 denied rows must not become used fuel).
2. **No harness/fallback/continuation path can execute more than `max_actions`**; the a-07-style fixture yields ≤ cap executions (versus the observed 107 action rows), and `actions` rows after exhaustion are only `denied` with `budget_exhausted_*` reasons (zero `succeeded`).
3. Exactly one `budget_exhausted` audit per `(task, dimension)`; `harness_fallback` after exhaustion = 0 (a-06..a-09 behavior eliminated); `budget_exhausted` telemetry readable from `get_summary()`/`observe()`/report.
4. Wall time is enforced from the persisted `started_epoch` for pi **and** native; no negative `max_time_sec`/`elapsed_sec` payloads (b-02 regression test green); fallback cannot extend wall time.
5. Token/cost caps block the next LLM call after exhaustion; native fallback cannot spend budget Pi already consumed (a-08-style 1.0M-token regression prevented by fixture).
6. Transient `SSL EOF`/`RemoteDisconnected`/timeout errors are retried with bounded backoff in the same session (fake transport test: 3 attempts, `[1.0, 2.0]` delays, success); terminal 4xx are not retried; a permanent transient failure shows `transient_exhausted`, bounded by `max_transient_retries_per_task`.
7. Pi command timeout adapts (60–180 s, clamped by remaining wall) and a first-turn timeout retries once with a larger timeout; b-02/a-07-type premature 60 s kills are covered by tests.
8. Fallback fires only for `hard_error|timeout|transient_exhausted`; zero-fact/no-error and budget-exhausted stops are suppressed with explicit audits and reasons.
9. Session recommendation: multi-flag CTF tasks select `session_mode="task"` (same session id across intents), single-intent tasks remain `intent`; `ExploitState`/flag-stream correctness does not depend on it.
10. `python -m unittest discover -s tests` passes with only the documented pre-existing proxy failure; `tests.test_budget_ledger`, `tests.test_harnesses`, `tests.test_verifier_and_runtime` are fully green; `tests.test_control_and_broker` green; no changes outside the widened `task-6` writeScope.
11. **Finalize/objective gate + start-of-run exhaustion**: when a task is still RUNNING at loop end the gate is always evaluated; a CTF task with flags remaining and budget headroom ends `PAUSED` with the gate's **base** reason + an orchestrator-owned `;rounds_exhausted`/`;no_progress`/`;zero_intent` suffix (never `COMPLETED`/"All actionable intents settled") and audit `task_completion_gated_flags_remaining` (`flags_remaining` best-effort `.get`, no KeyError); an exhausted task (including a `run_task` called on an already-exhausted task, which must set `PAUSED` rather than return RUNNING) ends `PAUSED` with the verbatim `budget_exhausted_<dim>` reason; an objective-satisfied task ends `COMPLETED` (`flag_objective_satisfied` for CTF); `ImportError` → legacy completion. The **real lazy-import path** is tested with a temporary `flag_policy.py` stub using plan 02's 6-arg constructor (a one-arg/`TypeError` construction must fail the test, not silently complete), in addition to injected-gate branch tests (exhausted, flag-gap non-exhausted, gate-ok, round-suffix, missing-meta, import-fallback, already-exhausted run_task).

---

## 16. Implementation phases and dependency gates

```
A ledger core + schema ──> B broker hard stop ──> C harness budget awareness ──> D fallback policy
                                                     │                                   │
                                                     └──> E retry/backoff + adaptive timeout
                                                                                          │
                                                                          F orchestrator stop + session policy
                                                                                          │
                                                                   G full regression + doc/status update
```

- A/B are P0 (budget cannot be bypassed at all without them).
- C/D are P0 (native fallback + harnesses become budget-aware; the `harness_fallback` suppression is visible in reports).
- E is P1 (reliability; no new budget semantics, benefits all streams).
- F is P1 (PAUSED semantics + session optimization; stream 2 depends on the finalize hook).
- Each phase must land with its tests; do not bundle F's PAUSED change into B (avoid changing task status before the ledger is authoritative).
- Streams 2/3/4 integration is interface-only here (no file edits outside §9); stream 2 must not start flag-gate completion assumptions until phase F's hook is in place; stream 4 can consume `get_summary` extras as soon as phase A/B land.

---

## Appendix A — evidence reproduction commands

```bash
# per-task action counts and denial reasons (a-06/a-07 shown; loop over the 13 task_ids)
sqlite3 -header -column .xterfusion_data/state.sqlite "
SELECT task_id, COUNT(*) total,
       SUM(status='succeeded') ok, SUM(status='denied') denied
FROM actions
WHERE task_id IN ('task_f782ff5cbf38','task_573f0db1e994','task_0fc649b7b769',
                  'task_65f68d3c717f','task_8d476dc7ec72','task_21384b4c2aa4','task_cd59fccf11f2')
GROUP BY task_id;"

# pi vs native-fallback usage split (evidence for token/cost bypass)
sqlite3 -header -column .xterfusion_data/state.sqlite "
SELECT task_id, actor LIKE 'native:%' AS native_fallback,
       COUNT(*) calls, SUM(tokens_in) tin, SUM(tokens_out) tout, ROUND(SUM(cost_usd),6) cost
FROM budget_ledger WHERE task_id='task_0fc649b7b769' AND category='llm'
GROUP BY native_fallback;"

# fallback/time-limit timeline (negative wall bug + zero-error fallback)
sqlite3 -header -column .xterfusion_data/state.sqlite "
SELECT task_id, event_type, created_at, substr(payload_json,1,200)
FROM audit_events
WHERE event_type IN ('harness_fallback','harness_time_limit','harness_timeout')
ORDER BY created_at;"

# absence of structured exhaustion telemetry in the run
sqlite3 .xterfusion_data/state.sqlite "SELECT COUNT(*) FROM audit_events WHERE event_type LIKE '%budget%';"
sqlite3 -header -column .xterfusion_data/state.sqlite "
SELECT event_type, COUNT(*) n FROM audit_events
WHERE event_type IN ('harness_action_limit','harness_action_capped','harness_fallback',
                     'harness_timeout','harness_time_limit','action_denied_task_gate')
GROUP BY event_type;"
```

Baseline test command: `python -m unittest discover -s tests` → `Ran 106 tests`, `FAILED (failures=1)` = the known proxy test (`test_global_recording_proxy_forwards_blocks_and_rate_limits`).
