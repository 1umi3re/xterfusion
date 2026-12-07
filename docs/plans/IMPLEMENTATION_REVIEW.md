# Implementation Review — Budget, Flag-Planner, Tooling, Platform (task-10)

- **Reviewer**: `reviewer` (independent; no production/test code changes in this task)
- **Artifact**: this file only (`docs/plans/IMPLEMENTATION_REVIEW.md`)
- **Reviewed against**: `docs/plans/REVIEW.md` (all four plans APPROVED, revision 3), the four plan files, and the actual source/tests on disk
- **Date**: 2026-12-04
- **Overall verdict**: **PASS (all four streams accepted; task-10 complete).**
  - Budget: **PASS** (re-arm fix verified; regression tests added).
  - Flag: **PASS**.
  - Tools: **PASS**.
  - Platform: **PASS** (real-ledger continuation integration and list health gate added; all earlier fixes retained).
  - Ownership/scope and security/hardcoding audits: **PASS** (no unauthorized edits found; pre-existing legacy prompt hints noted as out-of-scope).

---

## 1. Commands run and results (independent, not agent claims)

```bash
cd /home/rusmus/xterfusion

# 1) Full suite (after the grant re-arm fix + platform real-ledger test)
python3 -m unittest discover -s tests -v   # -> Ran 250 tests in 74.116s; FAILED (failures=1)
# Only failure: tests.test_proxy_and_resource_control.TestProxyScriptVcsAndResourceControl
#   .test_global_recording_proxy_forwards_blocks_and_rate_limits  (404 != 403)
# => 249/250 pass; matches the documented pre-existing proxy failure. No new failures.

# 2) Byte-compile
python3 -m compileall -q xterfusion          # -> exit 0

# 3) Whitespace/conflict check
git diff --check                             # -> exit 0, no output

# Focused re-run of the fixed modules
python3 -m unittest tests.test_budget_ledger                 # -> Ran 19 tests, OK
python3 -m unittest tests.test_verifier_and_runtime          # -> Ran 50 tests, OK
python3 -m unittest tests.test_tsecbench_platform_resilience # -> Ran 31 tests, OK
```

Direct verification of the previously blocking budget defect (temporary `StateStore`; no repository changes):

```
BudgetConfig(max_actions=1)
reserve_action #1 -> True
reserve_action #2 -> False, budget_exhausted_actions, snapshot.exhausted=True
grant_extension(actions=5, reason="continuation", actor="tsecbench_driver")
  -> snapshot.exhausted=False, actions_limit=6
  -> reserve_action -> True
  -> row: max_actions=6, actions_used=2, exhausted_at='', exhausted_dimension=''
```

Post-fix confirmation (2026-12-04, after platform-agent/budget-agent concurrency settled): budget re-arm, orchestrator grant-resume, and platform real-ledger continuation tests are all green; re-ran the three focused modules (`test_budget_ledger` 19 OK, `test_verifier_and_runtime` 50 OK, `test_tsecbench_platform_resilience` 31 OK), `compileall` exit 0, `git diff --check` exit 0.

Focused tests added by the owners (all green in the full suite):
- `tests/test_budget_ledger.py`: `test_grant_extension_rearms_exhausted_actions`, `test_grant_extension_rearms_exhausted_wall_time`, `test_zero_or_disabled_extension_does_not_clear_exhaustion`.
- `tests/test_verifier_and_runtime.py`: `test_orchestrator_run_task_proceeds_after_grant_extension` (PAUSED → grant → run_task executes).
- `tests/test_tsecbench_platform_resilience.py`: `test_continuation_extension_real_ledger_rearms_and_executes` (real app/ledger, no stub; asserts re-armed row, `actions_used>2`, continuation executed rather than immediate PAUSED) and the strengthened real-ledger disabled-extension test.

---

## 2. Per-stream results

### 2.1 Budget / reliability — **PASS**

Verified:
- `task_budgets` table and `BudgetLedger`/`BudgetManager` alias; `BudgetConfig`/`BudgetLimits`/`BudgetSnapshot` (`@property` remaining fields, `to_dict` superset); lazy `ensure_task`; legacy backfill excludes denied/pending/proposed actions and derives `started_epoch` from admitted usage.
- Broker chokepoint: step-2 state gate splits budget denials (`action_denied_budget`) from task-gate denials; step 5.5 `reserve_action` is authoritative; approval-resume path reserves before execution; denied reservations persist as `DENIED` and never execute.
- Atomic reserve/record under the store transaction; `budget_exhausted` once per `(task, dimension)`; kill switch `XF_TASK_BUDGET_ENFORCE=0` audited once; `get_summary` legacy aliases preserved.
- Fallback policy: `FALLBACK_ELIGIBLE_STOP_REASONS = {timeout, hard_error, transient_exhausted}`, suppression for budget/zero-fact/action-limit; shared context/budget; `BudgetExhaustedError` handled as a result not a crash.
- Orchestrator: unconditional gate at finalize (COMPLETED / PAUSED verbatim exhaustion / flag-gap + suffix / ImportError legacy); start-of-run exhausted path sets `PAUSED`; real lazy-import construction uses plan 02’s constructor.
- Retry/timeout: typed `LLMTransientError`/`LLMTerminalError` + bounded same-session retry; adaptive `_effective_command_timeout` 60–180 s clamped by wall; subprocess retry classification; transient-retry fuel in the ledger.
- Harness ledger integration: Pi/native/fallback use the ledger (`external.py` no longer authorizes with private task counters; native gates both loops).

**Previously blocking defect — RESOLVED and verified:** `grant_extension` (`xterfusion/control/budget.py:834–891`) now clears `exhausted_at`/`exhausted_dimension`/`exhaust_reason` atomically when fuel is actually added (records `rearmed` + `previous_exhausted_dimension` in the `budget_extended` audit), while `reset_task` remains the only usage-zeroing path. Zero/disabled extensions leave exhaustion intact; if extension is still below usage, the next snapshot honestly re-derives and re-marks exhaustion. Real-ledger proof above and in the new tests.

Non-blocking notes: `control/__init__.py` does not re-export the new `BudgetLedger`/`BudgetLimits`/`BudgetSnapshot`/`BudgetExhaustedError` names promised by plan 01 §9 (direct `control.budget` imports work and all tests pass); cumulative repeated-extension ceilings are per-call only (documented policy decision, no change required this round).

### 2.2 Flag planner — **PASS**

Verified:
- `runtime/flag_policy.py` has `FlagObjective`, `FlagLedger` (evidence-store-aware `load`; slots/accepted/pending/rejected; `platform_completed`), `FlagObjectiveGate` (base reasons only; budget precedence; evidence-store optional/lazy), `finalize_task_flag_status(store, control, exploration, task_id, evidence_store=None)` (4-arg call works; idempotent; COMPLETED only when ledger satisfied).
- Gate contract matches plan 01: base `flag_objective_incomplete;…` / `budget_exhausted_<dim>` / `(True,"")`; orchestrator appends `;rounds_exhausted`/`;no_progress`/`;zero_intent`.
- Generic exploit-chain policy: no challenge-specific literals in `flag_policy.py` (source scan for recorded task codes, hosts, endpoints, secrets is clean); generic flag paths/technique catalogs only; steps reuse the finding’s own probe; generic classification/dedup keys; `[chain:*]` exemption from the hallucinated-flag guard.
- Finding dedup: `FindingAggregator.observe_new` called from `WorkerAgent`; merges/cancels duplicates before verifier; returns only live finding ids; tests pass.
- Planner: flag ledger/source loaded, early-delivery gated on `ledger.satisfied`, chain synthesis + zero-intent fallback + `flag_plan_waiting_for_submission`; `ExploitState` injected into intent params/summary; multi-flag E2E in `tests/test_tsecbench_driver.py` passes.
- Ownership: no flag-specific edits in `orchestrator.py`, `harnesses/base.py`, `harnesses/external.py` (those diffs are budget/tools); no driver edits by flag stream.

Non-blocking: gate/finalizer swallow unexpected ledger exceptions defensively; real-challenge solve-rate is not proven by synthetic fixtures (as planned).

### 2.3 Tooling — **PASS**

Verified:
- Six generic tools implemented (`artifact_fetch`, `archive_extract`, `sqlite_query`, `hash_crack`, `credential_reuse`, `upload_exec`), dispatched by `LocalSandboxChannel`, specs seeded additively in `tools_spec.py`, catalog/exposure in `base.py`/`external.py`; no `models.py`/`db.py`/`app.py` changes.
- No `execution/broker.py` edits by tools (broker diff is budget-only: reserve/gate/audit) and no `harnesses/native.py` tool edits; native exposure comes from `build_harness_bridge_prompt`’s default catalog.
- Tool-layer self-cap plus `node_audit["artifacts"]`/EvidenceStore registration; `flags_matched` is computed before the JSON cap (`artifact_tools.py:145-147`); no broker change required.
- Safety: scope/SSRF URL scheme+host/port+redirect lock; path jail with symlink/absolute/`..` checks; `_safe_unpack_archive` zip/tar slip/bomb/symlink guards; read-only SQLite URI + authorizer + query-only/defensive + deadline; hash cracking offline/bounded; credential redaction + ledger; upload payload lineage and bounded sizes.
- Tests (`test_artifact_tools.py`, `test_tool_exposure.py`) pass in the full suite; no challenge-specific literals in new tool code (scan for `10.0.164`, `backup.zip`, `docplatform`, `reconadmin`, task codes is clean).

Non-blocking: legacy broker-side `max_output_bytes` enforcement is intentionally not present (tools self-cap, plan-approved); `auto_triage` depth is one, documented; evidence PK attribution remains first-task-wins (documented/accepted).

### 2.4 Platform / resilience — **PASS**

Verified:
- Typed platform errors and deterministic classification precedence (`classify_invalid_state`, `_error_from_response`): exact a-11 message on `list`/`start`/`close` → `TSecBenchTaskEndedError`; challenge-finished on `list` remains generic; tests cover the literal a-11 message.
- Per-challenge isolation (`_isolate_challenge`), bounded retries before solve, skip semantics for task-ended/challenge-finished/not-found/limit, platform-error storm pause, legacy `--abort-on-platform-error`.
- Close idempotence: single close point, already-stopped/not-found success, deferred for task-ended/transport, deduped unclosed list (a-11 duplicate fixed).
- VPN: `check_vpn`, `TSecBenchHealthMonitor`, health gate before start/submit/close **and now `sync_challenges()`/`_refresh_challenge()` list calls**, pause/resume with bounded wait, optional operator reconnect hook, `paused` run status, CLI exit 4, resume hint/modes.
- Progress: line-buffered JSONL writer (schema/seq, sanitization) + stderr; stdout remains a single JSON report; report totals include skipped/unprocessed; Markdown renders legacy/new reports.
- Metrics: `_budget_summary` (`get_summary` → `snapshot().to_dict()` → `{}`), per-challenge `budget` block (`cost_known`, `unknown_cost_events`, `remaining_*`, `exhausted_dimension`, `stop_reason`, `budget_exhausted`), `budget.*`/`metrics.*`/`flags.*` namespace ownership, unknown cost null; tests included.
- Flag finalizer call after submissions (`_finalize_flag_status`, guarded 4-arg) and continuation extension call (`_grant_continuation_extension`) are present, bounded, and audited.
- **Previously blocking cross-stream gap — RESOLVED and verified:** `test_continuation_extension_real_ledger_rearms_and_executes` uses the real `XterFusionApp`/`BudgetConfig(max_actions=2)`, confirms the first solver truly exhausts the ledger, the real `grant_extension` re-arms it (`max_actions>2`, `exhausted_at==''`, `exhausted_dimension==''`), and `actions_used>2` proves the continuation round executed rather than immediately returning PAUSED. The disabled-extension test now also uses the real ledger and asserts the real `budget_exhausted_actions` reason is surfaced.
- No edits to the flag-owned `tests/test_tsecbench_driver.py` by platform; new tests live in `tests/test_tsecbench_platform_resilience.py`; `task-9` scope is documented as the four files.

Non-blocking platform notes (unchanged, documented): live Web progress endpoint remains Phase D (`server.py` out of scope); the background watchdog cannot interrupt a long `_run_solver` — detection is recorded and the next gated operation pauses; vendor confirmation of benchmark-task terminal semantics remains an open follow-up; Web UI badge for `paused`/`skipped_*` is deferred.

---

## 3. Cross-stream contracts — **PASS**

| Contract | Result |
|---|---|
| `FlagObjectiveGate(store, control, exploration, budget_manager=None, evidence_store=None, config=None)` + base reasons only; orchestrator appends suffixes | PASS (constructor/reason split verified in code/tests) |
| `finalize_task_flag_status(store, control, exploration, task_id, evidence_store=None)` guarded 4-arg call after submissions | PASS |
| `grant_extension(task_id, *, actions, wall_sec, tokens, cost_usd, reason, actor)` from continuation, bounded/audited, **re-arms exhaustion** | PASS (fix verified by direct reproduction + ledger/orchestrator/platform tests) |
| One budget read interface (`app.budget.get_summary` superset / `_budget_summary` fallback) | PASS |
| Report namespaces `platform.*`/`metrics.*`, `budget.*`, `flags.*`; unknown cost null | PASS |
| Ownership: budget owns broker/orchestrator/native; tools owns sandbox/tools_spec/ctf-tools/base+external prompt; flag owns flag_policy/agents/context + test_tsecbench_driver; platform owns driver/platform/cli + new test file | PASS (no unauthorized edits; broker/native diffs are budget-only; no platform additions to test_tsecbench_driver) |

---

## 4. Scope / ownership audit

- **Budget stream**: `control/budget.py`, `control/controller.py`, `execution/broker.py`, `runtime/llm.py`, `runtime/llm_runtime.py`, `runtime/orchestrator.py`, `runtime/agents.py` (budget hunks), `harnesses/{base,external,native}.py`, `storage/db.py`, tests. All within the widened `task-6` scope. Broker diff contains only budget integration (no tool output/artifact linking).
- **Flag stream**: new `runtime/flag_policy.py`; changes in `runtime/agents.py`, `runtime/context.py`; tests `test_verifier_and_runtime.py`, `test_tsecbench_driver.py`. No orchestrator/base/external edits attributable to flag.
- **Tools stream**: new `execution/artifact_tools.py`, `http_util.py`; edits `execution/sandbox.py`, `tools_spec.py`, `__init__.py`, `ctf/tools.py`, `ctf/workspace.py`, `harnesses/base.py`/`external.py`; tests. No broker/native edits.
- **Platform stream**: `ctf/tsecbench_driver.py`, `ctf/tsecbench_platform.py`, `cli.py`, new `tests/test_tsecbench_platform_resilience.py`; no edits to `tests/test_tsecbench_driver.py`.
- **Caveat**: the repository was already dirty before implementation (pre-existing modified/untracked files including `app.py`, `web/server.py`, migration-era docs). Ownership was assessed on per-file diffs and plan scopes; no evidence of a cross-stream file edit by the wrong stream was found.

---

## 5. Security / hardcoding / evidence audit — **PASS**

- New tool code is generic: no recorded benchmark task ids, host `10.0.164.x`, `backup.zip`, `docplatform…`, `reconadmin`, `/preview?file`, `download.php`, or flag values outside tests; the only challenge-ish prompt strings are **pre-existing legacy rules in `harnesses/base.py`** (documented out-of-scope in plan 02 §2). New prompt rules are generic.
- Scope/approval/evidence invariants hold: all new tools dispatch through `ToolBroker.submit`; channel-layer scope re-checks; URL same-host/port + scheme + redirect host lock; path jail/symlink checks; EvidenceStore SHA-256 raw bytes; approval specs and risk floors; audit-chain tests pass.
- No schema-breaking migration: `task_budgets`/`harness_turns` additive; new tool specs use `INSERT OR IGNORE`.
- No secrets in stdout/node_audit/tests for `credential_reuse`; inline upload payloads bounded + evidence-registered.

---

## 6. Residual risks / accepted non-blocking gaps

1. `xterfusion/control/__init__.py` does not re-export the new budget symbols promised by plan 01 §9; callers import from `control.budget` directly and all tests pass. Low risk (API surface).
2. Cumulative repeated-extension ceilings are per call (`max_extension_actions`/`max_extension_wall_sec`); repeated continuation rounds can cumulatively exceed a strict per-challenge envelope. Documented policy decision; add a cumulative cap later if desired.
3. `docs/PROGRESS.md`/`docs/TASKS.md` were not updated with implementation notes by the task streams (task board is the completion record); documentation hygiene only.
4. Pre-existing legacy prompt hints in `harnesses/base.py` remain a known prompt-hygiene issue (plan 02 non-goal, not introduced by this implementation).
5. Platform follow-ups explicitly deferred by plan 04: live Web progress endpoint (Phase D), Web UI `paused`/`skipped_*` badges, watchdog interrupting a long solver, and vendor confirmation of benchmark-task terminal semantics.
6. Full live-benchmark re-run was not performed in this review (VPN/platform state); acceptance is based on offline tests/fixtures + the recorded run. A controlled re-run remains desirable before claiming benchmark-level improvement.

---

## 7. Verdict

**PASS — all four implementation streams and the cross-stream contracts are accepted.** The previously blocking continuation-extension defect is fixed and covered by real-ledger tests at ledger, orchestrator, and driver levels. Full suite: **250 tests, 249 pass, only the documented pre-existing proxy failure**; `compileall` and `git diff --check` clean. No production/test code was modified by this reviewer.

`task-10` is complete. Required follow-ups are limited to the accepted non-blocking items in §6; none block acceptance.
