# Plan Review — Budget, Flag-Planner, Tooling, Platform (task-5)

- **Reviewer**: `reviewer` (independent; no production/test/plan edits in this task)
- **Review artifact**: this file only (`docs/plans/REVIEW.md`)
- **Reviewed plans**:
  - `docs/plans/01_budget_reliability.md` (budget-agent, implementation `task-6`)
  - `docs/plans/02_flag_planner.md` (flag-agent, `task-7`)
  - `docs/plans/03_tooling.md` (tools-agent, `task-8`)
  - `docs/plans/04_platform_observability.md` (platform-agent, `task-9`)
- **Review date**: 2026-12-04
- **Baseline checked**: `python3 -m unittest tests.test_proxy_and_resource_control.TestProxyScriptVcsAndResourceControl.test_global_recording_proxy_forwards_blocks_and_rate_limits` fails with the documented `404 != 403`; suite has 106 `def test_` methods. Plans 03/04 say “105” — cosmetic baseline drift, non-blocking.
- **Evidence inspected** (not just read from plans): `docs/reports/tsecbench_pi_all_20261204.{json,md}`, `.temp/tsecbench_pi_all_20261204.log`, `.xterfusion_data/state.sqlite` (run `tsbrun_1bdb87daefb6`), `task_2026121xz2liaol8_vpn_config.ovpn`, and current source of `xterfusion/{control,execution,runtime,harnesses,ctf,storage}`.

## 0. Verdict summary

| Plan | Verdict (revision 3) | Can implementation start? |
|---|---|---|
| `01_budget_reliability.md` | **APPROVED** (rev 3; R1–R3 verified against plan 02/actual orchestrator attributes) | Yes for `task-6` once lead sends GO; it is the first stream. |
| `02_flag_planner.md` | **APPROVED** (rev 2; no changes since approval) | Yes for `task-7` after `task-6` lands and lead GO. |
| `03_tooling.md` | **APPROVED** (rev 2; no changes since approval) | Yes for `task-8` after `task-6` lands and lead GO; lead should update `task-8` writeScopes with the exact new files (§3.6) before/at start. |
| `04_platform_observability.md` | **APPROVED** (rev 3; R1–R3 verified against plans 01/02) | Yes for `task-9` after lead GO; Phase A independent, Phase B finalizer/extension after `task-6`/`task-7` interfaces land. |

**All four plans are APPROVED.** `task-5` is complete; implementation can start after the lead sends the per-stream GO. No plan needs further editing; the two implementation-coordination items below are task-board/scope hygiene, not plan blockers.

### 0.1 Re-review log (revision 2, 2026-12-04)

- **Plan 01 rev2** — B1–B4 present and substantially fixed (full 4-branch finalize contract, admitted-action backfill, `@property` + `get_summary` superset, resolved ownership). **Still blocking:** §4.5 lazy construction is `FlagObjectiveGate(self.store)`, while the amended plan 02 defines `FlagObjectiveGate(store, control, exploration, budget_manager=None, evidence_store=None, config=None)`; and plan 01 §14.1/§14.5 still says the gate itself returns `rounds_exhausted`/`no_progress`/`zero_intent`, while plan 02 (option (a), reviewer-recommended) explicitly returns only base reasons and the orchestrator appends `;rounds_exhausted`/`;no_progress`. Exact edits in §2.4.
- **Plan 02 rev2** — APPROVED. Evidence-store-aware `FlagLedger.load`/`FlagObjectiveGate`/`finalize_task_flag_status`, `FlagObjective` defined, base-reason contract (option (a)), Q6 recorded as platform `task-9` action, rejected-flag/status constraints, kind-count and chain-guard fixes verified. No plan-02 edits required for plan 01’s remaining fix.
- **Plan 03 rev2** — APPROVED. No `execution/broker.py` or `harnesses/native.py` edits; tool-layer self-cap + `node_audit["artifacts"]` + EvidenceStore registration; base.py default catalog for native; exact new-file list in §3.6; exposure tests #5/#6 and auto-triage tests #16/#17 updated; no challenge literals; evidence PK caveat and Q1 accepted. Condition: lead must update `task-8` writeScopes with the exact new paths before implementation.
- **Plan 04 rev2** — B1 classification precedence (including list/a-11), §4.9 finalizer, and §4.10 grant_extension are present and match the amended plan 02/plan 01 signatures. B4/B5 were initially missing and became blockers.
- **Revision 3 acceptance (2026-12-04):** plan 01 R1–R3 verified — `FlagObjectiveGate(self.store, self.control_plane, self.exploration_graph, budget_manager=self.budget_manager)` is now the lazy construction (matches plan 02’s 6-arg constructor; TypeError not swallowed), the gate returns only base reasons with orchestrator-owned `;rounds_exhausted`/`;no_progress`/`;zero_intent` suffixes (matches plan 02 option (a)), and start-of-run exhaustion sets `PAUSED` with verbatim `exhaust_reason`; tests for all three are listed. Plan 04 R1–R3 verified — `_budget_summary` = `app.budget.get_summary` → `snapshot().to_dict()` → `{}` fallback defined in §6.2 and used by §4.10/metrics, `budget.*`/`metrics.*` namespace table added, §11.2 now states the exact plan-01 read/write contracts (no `app.store.budget_snapshot`), §11.4 has the resolved-by-reviewer block, §8.4 adds tests #32–#35 (finalizer, continuation extension, budget metrics/namespace, summary fallback), §12 adds the matching acceptance items, and §8.2 #5/#6 pin the list/task-ended classification. All four plans are now APPROVED.


**Review method:** cross-checked every material root-cause/evidence claim against the raw DB/report/log and current code; then checked each plan against the agreed cross-stream ownership contract, its own acceptance criteria, and the other three plans. Findings below are grouped as **Blocking** (must edit plan text/interfaces before implementation) and **Non-blocking** (recommended, may land in implementation).

---

## 1. Cross-stream ownership contract (binding)

This is the contract the lead established. After revision 2, plans 02/03 comply; plan 04 complies with test/file ownership but still needs its budget-interface/resolved-question edits; plan 01 needs the two cross-stream edits in §2.4.

| File / area | Owner | Evidence / notes |
|---|---|---|
| `xterfusion/control/budget.py`, `control/controller.py`, `execution/broker.py`, `runtime/llm.py`, `runtime/llm_runtime.py`, `runtime/orchestrator.py`, `runtime/agents.py` (budget hunks), `harnesses/`, `storage/db.py`, `tests/test_harnesses.py`, `tests/test_verifier_and_runtime.py`, new `tests/test_budget_ledger.py` | **budget-agent (`task-6`)** | Verified `task-6` writeScopes on disk cover all of these. Plan 01 rev2 now records this ownership as resolved; only the two cross-stream edits in §2.4 remain. |
| `runtime/flag_policy.py` (new), `runtime/agents.py` (planner/worker flag hunks), `runtime/context.py`, `tests/test_verifier_and_runtime.py`, `tests/test_tsecbench_driver.py` | **flag-agent (`task-7`)** | Plan 02 complies. `task-7` is blocked by `task-6`, so the shared `agents.py`/test file is sequential (rebase after budget). |
| `execution/sandbox.py`, `execution/channels.py`, `execution/tools_spec.py`, new `execution/artifact_tools.py`/`http_util.py`, `ctf/tools.py`, `ctf/workspace.py`, **prompt exposure in `harnesses/base.py`/`external.py` only**, tool test files | **tools-agent (`task-8`)** | Plan 03 rev2 complies: zero `execution/broker.py` and zero `harnesses/native.py` edits; native exposure via `base.py` default catalog. Lead still needs to add the exact new paths to `task-8` writeScopes (§3.6). |
| `ctf/tsecbench_driver.py`, `ctf/tsecbench_platform.py`, `cli.py`, new `tests/test_tsecbench_platform_resilience.py` | **platform-agent (`task-9`)** | Plan 04 complies with “do not edit `tests/test_tsecbench_driver.py`”; `task-9` writeScopes should be narrowed to the new test file (currently broad `tests`). |
| `execution/broker.py` budget reservation (`reserve_action`), optional output cap/artifact-evidence linking | **budget-agent only** | Plan 03 rev2 dropped broker edits and uses tool-layer self-cap + `node_audit["artifacts"]`; plan 01 rev2 records the optional defense-in-depth hand-off. No tools edit. |
| `runtime/orchestrator.py` generic `objective_gate` hook + PAUSED-on-exhaustion | **budget-agent only** | Plan 01 owns; flag stream only provides `FlagObjectiveGate.evaluate` + `finalize_task_flag_status`. Plans are directionally aligned but the hook’s full contract is underspecified (see 2.B1 and 3.B2). |

---

## 2. Plan 01 — Global task budget & reliability

### 2.1 Verdict: **APPROVED** (revision 3; was CHANGES_REQUIRED in revisions 1–2)

The diagnosis is correct and verified; the design is feasible in this codebase and is the mandatory foundation for streams 2–4. Revision 2 addressed the revision-1 B1–B4 items; revision 3 resolves the remaining cross-stream interface mismatches: the lazy gate is constructed with `FlagObjectiveGate(self.store, self.control_plane, self.exploration_graph, budget_manager=self.budget_manager)` (plan 02’s exact constructor), the gate returns only base reasons while the orchestrator owns `;rounds_exhausted`/`;no_progress`/`;zero_intent` suffixes, and the start-of-run exhausted path now sets `PAUSED` with the verbatim `exhaust_reason`. Tests `test_orchestrator_finalize_real_lazy_import_path`, `test_orchestrator_finalize_appends_rounds_exhausted_suffix`, and `test_orchestrator_run_task_on_already_exhausted_task_pauses` cover these. §2.4 is retained only as the resolved history.

**Evidence verification (all confirmed):**

- Two incompatible action counters exist: `HarnessConfig.max_actions_per_task=60` (`harnesses/base.py:28`), private `_task_actions`/`_task_deadlines` (`harnesses/external.py:219-221`), broker/DB cap `BudgetConfig.max_actions=100` (`control/budget.py:97-99,123-131` + `execution/broker.py:65-81`); `NativeHarness` has no task-level check.
- Fallback bypass is real: 42 × `action_denied_task_gate` with `Action budget exhausted (100..106 >= 100)`, **zero** `budget_exhausted` audits, and fallbacks fire with `previous_error: ""` right after action-limit stops. Example: task `task_0fc649b7b769` (a-08) has 102 action rows (97 succeeded / 4 denied), 60 pi actions then native fallback; native side spent `1,004,054` input tokens / `$0.3368` vs pi `261,083` / `$0.0385`.
- Negative deadline is real: `harness_time_limit {"elapsed_sec": 0.0, "max_time_sec": -16.785}` on `task_8d476dc7ec72` (b-02).
- No LLM transport retry: `runtime/llm.py:_post_json` maps `URLError`/`TimeoutError` to generic `RuntimeError`; the run log/report shows `SSL: UNEXPECTED_EOF_WHILE_READING` aborting Goal/Planner/continuation rounds (b-01/b-03), and the 60 s hard Pi command timeout is at `external.py:548-568`.
- Owner scope is now sufficient: `task-6` writeScopes include `control/budget.py`, `control/controller.py`, `execution/broker.py`, `runtime/llm.py`, `runtime/llm_runtime.py`, `runtime/orchestrator.py`, `tests/test_budget_ledger.py`.

### 2.2 Blocking changes (exact)

**B1 — Write the full finalize/objective-gate contract in §4.5 + §14.1.**
Current text only says “do not mark COMPLETED when `snapshot.exhausted` and the gate is not satisfied”. Plan 02 expects the gate to be evaluated at finalize **whether or not budget is exhausted**, and expects PAUSED with a flag-gap reason for rounds-exhausted/zero-intent stops. As written, the central defect (`COMPLETED` / “All actionable intents settled.” while `flag_count>0`) remains unfixed for non-budget stops. Required edit: specify exactly:

- At finalize, when the task is still `RUNNING`, always call `objective_gate(task_id)` (hook if injected; otherwise lazy import `xterfusion.runtime.flag_policy.FlagObjectiveGate`; `ImportError` → legacy unconditional COMPLETED).
- `(True, "")` → `COMPLETED` (`reason="flag_objective_satisfied"` for CTF, legacy reason for non-CTF); safe even if budget happened to be exhausted.
- `(False, reason)` **and** `snapshot.exhausted` → `PAUSED`, reason **verbatim** `exhaust_reason` (`budget_exhausted_<dim>`), emit/keep single `budget_exhausted` audit, skip transfer brief.
- `(False, reason)` **and not** exhausted → `PAUSED`, reason = gate reason (e.g. `flag_objective_incomplete;remaining=x/y`), audit `task_completion_gated_flags_remaining` (same name plan 02 uses), skip transfer brief.
- `PAUSED` must not be re-marked `COMPLETED` by the legacy block; add one test at orchestrator level for the non-exhausted flag-gap case (currently plan 01 tests only budget-exhausted finalize).

**B2 — Fix legacy backfill semantics in §3.3.**
`actions_used = SELECT COUNT(*) FROM actions WHERE task_id=?` counts **denied** rows, which never consumed budget. The observed a-06 task has 8 budget-denied rows and would backfill as 107/100 “used”, immediately budget-exhausting a resumed legacy task. Required edit: backfill `actions_used` from admitted/executed actions only (e.g. `status != 'denied'`), derive `started_epoch` from the earliest admitted action/ledger row, and update `test_budget_ledger_legacy_backfill_counts_existing_rows`/acceptance #1 accordingly. State explicitly that “actions_used” = successful reservations (including later failed/timeout executions), not denied attempts.

**B3 — Make `BudgetSnapshot.remaining_*` access consistent.**
§5.1 declares them as methods (`def remaining_actions(self) -> int: ...`), but §6.2/§14.1 use attribute syntax (`snapshot.remaining_actions > 0`, `ctx.remaining_budget.remaining_actions`). Required edit: make them `@property` (preferred; matches frozen value-like snapshot and plan 02/04 usage) or change every call site to `()`. In the same edit, align `BudgetManager.get_summary` added keys with `BudgetSnapshot.to_dict()` names (`actions_used`, `wall_used_sec`/`wall_limit_sec` or `remaining_wall_sec`, `tokens_total`, `exhausted_dimension`, `exhaust_reason`, `cost_known`, `unknown_cost_events`) so plan 04 can consume one interface.

**B4 — Update the stale scope note in §9/§14.5.**
Remove “outside declared task-6 write scope / blocking for implementation” language: lead has already widened `task-6` to every file the plan needs. Record that `task-6` owns `execution/broker.py` and `runtime/orchestrator.py` (one owner), and — if plan 03’s broker output/evidence-linking work is accepted — add those two responsibilities here (see 4.B1) rather than letting tools edit the broker.

### 2.3 Non-blocking recommendations

- Add `tests/test_budget_ledger.py` to the test plan (it is already in `task-6` writeScope and is a natural home for ledger tests).
- Reword acceptance #1 to “admitted actions / recorded usage” rather than “sums of `actions` table” (denied rows are in the table but not budget-used).
- Add an approval-resume budget-denial test: approve a pending action after fuel is consumed; assert execution is denied with `budget_exhausted_*` and the action does not run.
- Document the `XF_TASK_BUDGET_ENFORCE` kill-switch in Phase B monitoring/rollback.
- Clarify `get_summary` `action_count` semantic change in release notes; note that the pre-existing `tests/test_llm_runtime.py:287` assertion only needs `>=1`.
- The plan’s Pi-timeout retry and LLM retry policies are sound; ensure the bridge retry “same session id” is asserted for Pi/DSH/Claude separately (plan currently tests only a fake runner argv), because Claude uses `--resume` and DSH SDK uses a profile.

### 2.4 Revision-2 blockers (all RESOLVED in revision 3 — kept for audit trail)

**R1 — Align lazy `FlagObjectiveGate` construction with plan 02’s amended constructor.**
Plan 01 §4.5 currently says `gate = self.objective_gate or lazy_import("xterfusion.runtime.flag_policy.FlagObjectiveGate")(self.store).evaluate`. The amended plan 02 defines `FlagObjectiveGate(store, control, exploration, budget_manager=None, evidence_store=None, config=None)`; a one-argument construction raises `TypeError` at the real finalize path (the ImportError fallback would not catch it). Required edit: construct with the orchestrator’s existing collaborators, e.g. `FlagObjectiveGate(self.store, self.control_plane, self.exploration_graph, self.budget_manager)` and flag the optional `evidence_store`/`config` as accepted; if the lead instead wants the gate to self-resolve collaborators from `store`, plan 02 must be amended to that contract. Add a test that exercises the real lazy-import path (not only an injected lambda) with a temporary `flag_policy` stub.

**R2 — Align gate-reason suffix ownership with plan 02 option (a).**
Plan 02 (approved) explicitly returns only `(True,"")`, `(False,"budget_exhausted_<dim>")`, `(False,"flag_objective_incomplete;pending_submission;remaining=x/y")`, `(False,"flag_objective_incomplete;remaining=x/y")`; the orchestrator appends `;rounds_exhausted`/`;no_progress` from its own counters. Plan 01 §14.1 still says “Plan 02 reason vocabulary to align (gate returns one of): … `rounds_exhausted`, `no_progress`, `zero_intent` …” and §14.5 item 5 still asks plan 02 to emit those tokens. Required edit: state that the gate returns only the base contract, the orchestrator owns and appends `;rounds_exhausted`/`;no_progress` suffixes (and, if desired, `;zero_intent` from `zero_intent_wakeups`), and update §14.5 item 5 to a resolved statement. This is the same mismatch reviewer 3.B2 resolved in plan 02; do not send plan 02 back for it.

**R3 (required clarification, small) — Start-of-run exhausted path must set PAUSED.**
§4.5 start path says if `snapshot.exhausted` and gate is not satisfied, “settle handoff and return `{"status": observed status…}` without planning/actions”. At that point the orchestrator has already forced `RUNNING`, so it would return `RUNNING` with `stop_reason=budget_exhausted_*` instead of `PAUSED`, contrary to I5 and plan 02’s completion-state table. Required edit: set `PAUSED` with the verbatim `exhaust_reason` (and skip the transfer brief) on that path, mirroring finalize branch 2; add an orchestrator test for “run_task called on an already-exhausted task”.

---

## 3. Plan 02 — Flag-aware planner / multi-flag / exploit chains / dedup

### 3.1 Verdict: **APPROVED** (revision 2; was CHANGES_REQUIRED in revision 1)

Root-cause analysis is accurate and strongly evidence-checked; the design (flag ledger, completion gate, chain policy, dedup, exploit-state) is the right fix and is feasible without schema changes. **Re-review verification:** B1 is resolved — `FlagObjective` is defined and `FlagLedger.load(store, control, exploration, task_id, evidence_store=None, config=None)`, `FlagObjectiveGate(store, control, exploration, budget_manager=None, evidence_store=None, config=None)` and `finalize_task_flag_status(store, control, exploration, task_id, evidence_store=None)` are explicit, with a lazy sibling-`EvidenceStore` fallback for absent app wiring and `evidence_store_available`/`include_candidate_findings=False` behavior stated. B2 is resolved via option (a): the gate returns only the base reasons and the orchestrator appends `;rounds_exhausted`/`;no_progress`; plan 02 explicitly says it never emits those suffixes. B3/Q6 is resolved as an owner-agreed platform `task-9` action — the exact guarded 4-arg call site is in plan 04 §4.9 and plan 02 §5.5/§12.3; the “accept PAUSED locally” escape is removed. Non-blocking items (10-kind count, `[chain:*]` exemption from the hallucinated-flag guard, rejected-only-from-`status='rejected'`, synthetic-fixture honesty, Q5) are present. The only remaining cross-stream mismatch is plan 01’s stale constructor/reason text (§2.4 R1/R2), which is a plan-01 edit, not a plan-02 change.

**Evidence verification (all confirmed):**

- Multi-flag flags were never modelled: `ctf_meta.flag_count` 4 on b-01 (`task_21384b4c2aa4`), 6 on b-02 (`task_8d476dc7ec72`), 4 on b-03 (`task_cd59fccf11f2`); all unsolved tasks ended `completed` / `All actionable intents settled.`; 31 `planner_zero_intent_wakeup`, 6 `planner_ctf_flag_verified_early_delivery`, 9 `planner_early_delivery_zero_intent`.
- Zero flag-string hits: scanning all 727 action rows for the unsolved tasks (`stdout`/`stderr`/`params_json`) found **0** flag-regex matches.
- Findings existed and duplicated: a-06 8 findings (3–4 file-read variants + API key), a-08 9 findings (3× mass-assignment file read, SQLite lead), a-09 5 findings (3× `$2y$10$…` hash disclosure, IDOR), b-01 2, b-02 1; `WorkerAgent` verifies every finding and `Orchestrator` re-verifies candidates each round.
- Finalize bug confirmed at `runtime/orchestrator.py:222-235` (unconditional COMPLETED); early-delivery shortcut at `runtime/agents.py:440-491`; dedup/state absence confirmed in current planner/worker code.
- `task-7` scope is correctly `flag_policy.py` + `agents.py` + `context.py` + its two test files; no orchestrator ownership.

### 3.2 Blocking changes from revision 1 (resolved in revision 2 — kept for audit trail)

**B1 — Complete the flag interfaces (missing evidence store / undefined type).**
`FlagLedger.load(store, control, exploration, task_id)` cannot derive candidates from evidence text (rule 6 explicitly uses `EvidenceStore.get_text`), and `FlagObjectiveGate.__init__` likewise has no evidence store, yet `evaluate` must distinguish `pending_submission` from “no candidate yet”. `FlagObjective` is listed in §8 but never defined. Required edit: add `evidence_store` (or `app.evidence`) to `FlagLedger.load`, `FlagObjectiveGate.__init__`, `FlagObjectiveGate.evaluate`/`finalize_task_flag_status` where needed; either define `FlagObjective` or remove it from the file/interface list; update all §9/§12 constructor examples. Also state whether candidate scanning of CANDIDATE findings is included (plan defaults `include_candidate_findings=False`).

**B2 — Resolve the gate-reason contract with plan 01.**
Plan 02’s `evaluate` is supposed to return `flag_objective_incomplete;remaining=x/y;rounds_exhausted` and `;no_progress`, but plan 01’s hook signature is `Callable[[str], tuple[bool,str]]` — the gate only receives `task_id` and cannot know round count/zero-progress state. Required edit (pick one, align plans 01/02 and tests #28/#29/#31):

- (a) Gate returns `flag_objective_incomplete;remaining=x/y` (and `;pending_submission` when `open_slots==0`); `Orchestrator` appends `;rounds_exhausted` / `;no_progress` from its own counters when pausing, or
- (b) Extend the hook to pass a small `OrchestratorStopContext(task_id, rounds_executed, zero_intent_wakeups, last_stop_reason)` and update plan 01 §4.5/§14.1 accordingly.

**B3 — Record Q6 as an owner-agreed cross-stream action, not “if not”.**
The plan correctly identifies that solved CTF tasks will otherwise remain `PAUSED pending_submission` because `run_task` finalizes before the driver submits. This review resolves it: platform stream (`task-9`) **will** add the guarded 2-line `flag_policy.finalize_task_flag_status(...)` call into `tsecbench_driver.py` after submissions/`_update_ctf_meta` (see 5.B2), and plan 04/`task-9` acceptance will include it. Plan 02 must update §5.5 item 5, §12.3, §12.4 Q6 to record this as resolved, remove the “or accept PAUSED locally” escape, and define the helper signature/import guard precisely (including `app.evidence` if needed).

### 3.3 Non-blocking recommendations

- `ExploitKind` table has 10 kinds (including `SURFACE_DISCOVERY`); §9.8 says “all 9 kinds”. Fix count/labels.
- The planner’s existing `planner_hallucinated_flag_verification_suppressed` regex (`(?:captur|extract|verif)[^.]{0,50}flag|flag[^.]{0,50}(?:verif|captur)`) can suppress chain intents whose titles mention “capture/verify … flag”; make chain titles/templates avoid those verbs or exempt `[chain:*]` todos, and add a test.
- Clarify rejected-flag policy in §4.1/§9 (see §6 Q11 below): only `ctf_flag_submissions.status='rejected'` (an actual platform rejection) re-opens slots; `error_validation`/`error_state`/`unknown_transport` must not be treated as definitive negatives.
- Add an acceptance check that accepted/duplicate submissions count once and that a later accepted identical flag is not masked by a rejected row for the same sha.
- Note expected effectiveness honestly: generic chain policy + generic flag paths improve capability but do not guarantee a-06/b-01-style solves; the recorded-run fixtures are explicitly synthetic and must not encode benchmark flag values.
- Q5 (source-level dedup) stays post-step; note as accepted, since harness edits are out of flag scope.

---

## 4. Plan 03 — Artifact / DB / archive / credential tooling

### 4.1 Verdict: **APPROVED** (revision 2; was CHANGES_REQUIRED in revision 1)

The tool design, safety model, and evidence are strong and match the observed failures. The revision-1 blocking problems were **ownership violations against the agreed cross-stream contract**, not tool viability. **Re-review verification:** B1 resolved — plan 03 now contains zero `execution/broker.py` edits: new §5.4 replaces broker-side truncation/evidence-linking with tool-layer self-capping + `node_audit["artifacts"]` registration through the channel’s `EvidenceStore` (broker already persists `node_audit_json`; `actions.evidence_hash` unchanged); broker defense-in-depth is documented as an optional budget-owned hand-off, not this stream’s work. B2 resolved — zero `harnesses/native.py` edits; native exposure comes from a `default_tool_catalog()` fallback inside `build_harness_bridge_prompt` (base.py), while `external.py` passes the registry-derived catalog; the static-native limitation is documented. B3 resolved — new §3.6 lists the exact new/edited/excluded paths and records `task-8`’s dependency on `task-6`. B4 resolved — §8.2 tests #5/#6 were rewritten as tool-layer tests, §8.4 #1 explicitly requires zero broker/native edits, and §8.1 #16/#17 cover auto-triage depth-1 and one-action semantics. Non-blocking fixes (baseline 106 tests, Q1 accounting, secret/upload evidence handling, evidence-PK acceptance) are present.

**Approval conditions (non-blocking for the plan, required before/at implementation start):** the lead should update `task-8` writeScopes to name `xterfusion/execution/http_util.py`, `xterfusion/execution/artifact_tools.py`, and `xterfusion/execution/__init__.py` (the two new test files are already listed); and implementation should ensure `flags_matched` is computed over the full decoded body *before* the 512 KiB self-cap (or document that flags beyond the cap are not scanned) so the cap cannot hide a flag. Implementation remains gated on `task-6` and the lead’s GO.

**Evidence verification (all confirmed):**

- Tool mix on unsolved tasks is ~95% `http_probe`: a-06 (`task_f782ff5cbf38`) 104 `http_probe` + 2 `sandbox_cmd` + 1 `sandbox_write_script`; a-08 (`task_0fc649b7b769`) 97 `http_probe` + 2 `sandbox_write_script` + 2 `sandbox_cmd`; a-09 (`task_65f68d3c717f`) 107 `http_probe`; b-02 103 `http_probe`.
- Denials match the diagnosis: 4× missing `sandbox_write_script.script_path`, 1× missing `language`, plus `sandbox_cmd` at cap; action cap denials at 100–106.
- a-08 DB was fetched as `Content-Type: application/x-sqlite3`, 12 KB, but `_decode_http_body` lossy-decoded it in `sandbox.py:110`; a-09 bcrypt hash and a-06 API key/DB password were observed in findings but never became next actions; b-01 `/backup/backup.zip` was probed but not materialized/extracted.
- `_safe_unpack_archive` (count/byte/slip guards) and `_resolve_ctf_file` exist and can be reused; `EvidenceStore.put_bytes/put_json` exist; `evidence.sha256` is the primary key (per-task attribution caveat is real); `LocalSandboxChannel` already receives `store` in `app.py`, so the lazy `EvidenceStore(store, sandbox_root.parent/"evidence")` path works without `app.py` changes.
- `ToolRegistry._seed_defaults` is `INSERT OR IGNORE`; `param_schema` is currently loose (`required` + prose `properties`), so additive richer schema for new tools is feasible.

### 4.2 Blocking changes from revision 1 (resolved in revision 2 — kept for audit trail)

**B1 — Remove `execution/broker.py` from this stream (ownership).**
§3.1, §5.4, §9.3 and `tests/test_tool_exposure.py` #5/#6 currently require broker edits (`max_output_bytes` enforcement, artifact-evidence linking) that this stream must not make; `execution/broker.py` belongs to budget stream (`task-6`) and is already being edited there for `reserve_action`. Required edit: remove all broker edits from plan 03 and choose one:

- (a) Self-cap stdout/stderr in the six new tools (`artifact_tools` returns bounded JSON) and register raw artifacts via the channel/tool's `EvidenceStore`; put `{sha256, media_type, size_bytes, rel_path, source}` in `node_audit["artifacts"]` — the broker already persists `node_audit_json`, so no broker change is needed for traceability. Drop or re-scope exposure tests #5/#6.
- (b) If broker-side defense-in-depth is still wanted, add it explicitly to plan 01 §14.2/§9 and `task-6` writeScope (budget stream owns it), with the tests owned there; plan 03 then lists it as a dependency, not an edit.

`harnesses/base.py`/`external.py` prompt exposure remains valid (after `task-6`), but broker is off-limits.

**B2 — Remove `harnesses/native.py` from this stream (scope).**
§3.1/§6.3/§9.3 list `native.py` edits (“pass catalog; structured observation”), but `native.py` is budget stream's harness surface and is not in `task-8` writeScopes. Required edit: drop `native.py`; achieve native exposure via a default catalog inside `build_harness_bridge_prompt` (base.py) when no `tool_catalog` is passed (derive from `DEFAULT_TOOL_SPECS`/registry-free static list), and pass a registry-derived catalog from `external.py` only. If a registry-derived catalog is required for native, the plan must request an explicit lead-approved scope widening — do not silently edit a budget-owned file.

**B3 — Make the new-file/scope list exact.**
Plan 03 creates `execution/http_util.py`, `execution/artifact_tools.py`, `execution/__init__.py` exports, and both new test files; `task-8` writeScopes list individual execution files and do not name these. Required edit: state the exact new paths and ask lead to add them to `task-8` writeScopes (or rely on the directory-level “keep changes within `xterfusion/execution/`” wording and say so explicitly). The same applies to `external.py`/`base.py`: they are in scope but shared sequentially with `task-6`; keep the “budget first” ordering.

**B4 — Update acceptance/tests that depended on broker edits.**
Acceptance #1 “producing evidence + audit rows” and tool-exposure #5/#6 must be reworded to the chosen B1 path (tool self-cap / artifact registration in channel). Keep determinism, quota, path-jail, SSRF, zip-slip, sqlite read-only, credential-redaction tests unchanged — they are strong.

### 4.3 Non-blocking recommendations

- Add an explicit recursion-depth=1 / no-nested-extraction rule for `artifact_fetch.auto_triage` and assert it in tests (bounded, avoids archive-of-archive blowups inside a single action).
- Fix the baseline count in §8 (106 tests, 1 known proxy failure), matching plans 01/02.
- Clarify `upload_exec` inline payload is bounded to 8 MiB and always evidence-registered; `credential_reuse` must not echo the secret in `node_audit`/history (only fingerprint); `hash_crack` must never touch network/host files (both already specified).
- Note `artifact_fetch` is one broker action even with `auto_triage` extraction; the budget stream has accepted “1 tool = 1 action, no sub-request counting” (plan 01 §14.2), so Q1 is resolved — record it in plan 03 §7.1.
- Note the a-08/a-09 fixture replay is a manual post-approval check, not CI; that is acceptable but must not be the only evidence of effectiveness.
- Evidence PK attribution (same bytes, two tasks) is accepted for this round; per-task attribution remains in `actions`/`node_audit`/metadata.

---

## 5. Plan 04 — Platform resilience & observability

### 5.1 Verdict: **APPROVED** (revision 3; was CHANGES_REQUIRED in revisions 1–2)

The plan is feasible, well-scoped, and its evidence is accurate. Revision 2 fixes the classification contradiction and adds the flag finalizer + continuation extension sections. **Re-review verification:** B1 is resolved — §3.2 now has an explicit “first match wins” precedence, classifies the exact a-11 `task ... already finished` message on **any** operation (including `list`) as `TSecBenchTaskEndedError`, and updates the tests; B2 is resolved — §4.9 `_finalize_flag_status` with guarded 4-arg `finalize_task_flag_status(store, control, exploration, task_id)` call after `_update_ctf_meta` matches plan 02; B3 is resolved — §4.10 `_grant_continuation_extension` calls `app.budget.grant_extension(..., reason="tsecbench_continuation_round", actor="tsecbench_driver")` with bounded options, defaults, and budget-dead handling matching plan 01. **Revision 3 resolves B4/B5:** §6.2 now defines `_budget_summary` (`app.budget.get_summary` → `snapshot().to_dict()` → `{}` fallback) and the per-challenge `budget` block/namespace-ownership table; §11.2 states plan 01’s exact `get_summary`/`grant_extension` contracts and no longer uses `app.store.budget_snapshot`; §11.4 has the resolved-by-reviewer block with non-blocking follow-ups; §8.4 adds finalizer/extension/budget-interface tests #32–#35; §12 adds the matching acceptance items; §8.2 #5/#6 pin the correct list/task-ended classification. §5.4 is retained only as resolved history.

**Evidence verification (all confirmed):**

- Run `tsbrun_1bdb87daefb6`: `status="aborted"`, `error="invalid_state: task task_2026121xz2liaol8 already finished"`, `totals.selected=59`, `processed=13`, 46 unprocessed; a-11 record is `fatal`, `task_id="task_1123d521f979"`, `closed=false`, `solver.ok=true`, `continuation.error="RemoteDisconnected..."`, `error="task task_2026121xz2liaol8 already finished"`.
- The error id is a benchmark task id, not a local one: XterFusion creates `task_<12 hex>` (`models.new_id`), and `task_2026121xz2liaol8` contains non-hex letters and matches the on-disk `task_2026121xz2liaol8_vpn_config.ovpn`. The plan’s A1 inference is sound; the run-level fatal path is `tsecbench_driver.py:1861-1872` + loop break `:1714-1721`, close duplication is visible (`unclosed_challenges: ["a-11","a-11"]`, two `close_failed:a-11`).
- VPN died ~57 s before report (`Halt` 10:58:46), preflight runs once (`tsecbench_platform.py:965-1004`); progress log `.temp/tsecbench_pi_all_20261204.log` is byte-for-byte the final JSON (22303 vs 22302 bytes) because `cli.py` only `print`s the final report.
- Feasibility confirmed: `TSecBenchRunOptions.from_dict`/`to_dict`, `clock`/`sleeper` injection (`tsecbench_driver.py:161-176`), `tsecbench_runs.report_json` for resume, `harness_turns` columns for metrics, `reports_dir` wiring from `server.py:524-526`, and `render_tsecbench_markdown`/`test_markdown_rendering` compatibility all exist.

### 5.2 Blocking changes from revision 1 (resolved in revision 2 — kept for audit trail)

**B1 — Fix the error-classification precedence contradiction (§3.2 vs §8.3 test 1).**
§3.2 says “message matches `task ... already finished` → `TSecBenchTaskEndedError`”, but the same table also says `operation == "list"` → generic `TSecBenchStateError`; the observed a-11 fatal came from a refresh/list-style call, and §8.3 test 1 expects a `list` fault with the task-ended message to yield `skipped_task_ended`. Required edit: state a deterministic precedence, e.g.:

1. structured `payload.code` (`task_not_found` → TaskEnded; `challenge_not_found` → NotFound; `duplicate`/`invalid_state`/5xx as today);
2. then, for `invalid_state`, message patterns **regardless of operation** (task-ended, then challenge-finished (operation != list), then active-limit);
3. only unmatched `invalid_state` on `list`/`preflight` → generic StateError.

Add tests for: task-ended message on `list` (expected pause/skip per chosen policy), task-ended message on `start`/`close`, generic invalid_state on `list`, and the exact a-11 message. Keep `TSecBenchTaskEndedError(TSecBenchAuthError)` compatibility; it is safe for existing `assertRaises(TSecBenchStateError)` tests.

**B2 — Add the flag finalizer call required by plan 02 Q6.**
Plan 02’s only production-driver dependency is `flag_policy.finalize_task_flag_status(...)` after submissions, otherwise solved CTF tasks stay `PAUSED pending_submission` locally. Add to plan 04 §4/§5/§9/§12: in `_process_challenge`, after the final `_update_ctf_meta`/submission step, a guarded import/call `from xterfusion.runtime.flag_policy import finalize_task_flag_status; finalize_task_flag_status(self.app.store, self.app.control, self.app.exploration, task_id)` (add `self.app.evidence` if the helper needs it — coordinate exact signature with plan 02 B1). Add one new-file resilience test (fake platform, single-flag solve) asserting local task `COMPLETED flag_objective_satisfied` after submission and idempotence on repeat; keep platform scoring authority unchanged.

**B3 — Add the continuation `grant_extension` contract (plan 02 Q3).**
Plan 04 does not call `grant_extension`, so under a hard task budget every continuation round after the first is budget-dead. Add to `_continue_for_flags`: before each continuation `_run_solver`, call `app.budget.grant_extension(task_id, actions=<option>, wall_sec=<option>, reason="tsecbench_continuation_round", actor="tsecbench_driver")` (guarded by `hasattr`, bounded by `max_extension_actions/wall`, audited), with option defaults documented (recommend a small per-round fuel, e.g. actions=20/wall=120, configurable; 0 = disabled and explicit “budget-dead continuation” behavior). Update table/acceptance + add a fake-budget test. If the lead instead decides continuations must stay budget-dead, record that explicitly as the owner-agreed alternative (then plan 02 Q3 must say so too) — but that materially reduces multi-flag score, so the recommended resolution is the bounded extension.

**B4 — Align the budget/metrics read interface with plan 01.**
§11.2 invents `app.store.budget_snapshot(task_id)` “budget plan may name it differently”, while plan 01 provides `app.budget.get_summary(task_id)` (extended keys) and `BudgetLedger.snapshot(task_id).to_dict()` with a frozen key set. Required edit: specify the exact call (recommend `app.budget.get_summary(task_id)` plus the new keys, or `app.budget.snapshot(task_id).to_dict()` if plan 01 exposes it on the manager) and define `budget.*` report fields / `cost_known`/`unknown_cost_events`; keep `metrics.available=false`/null degradation if absent. Resolve the report namespace ownership (`platform.*`/`metrics.*` platform; `budget.*`/cost totals budget; `flags.*` flag) in the plan, not only in implementation.

**B5 — Record resolved open questions in §11.4/acceptance.**
Add a short “resolved by reviewer” block:

- A1: benchmark-task semantics confirmed as the most likely reading from evidence (id matches VPN config, not local task); keep vendor confirmation open but implement conservative pause + resume hint; never treat a single challenge error as benchmark-task-ended.
- Pause/skip: task-ended → pause; challenge-finished/not-found/active-limit → skip (bounded reconcile/retry); generic invalid_state → challenge failed + continue, pause after 5 consecutive.
- VPN reconnect: operator-owned command hook only, no built-in OpenVPN; bounded pause (default 180 s) + full preflight after recovery; no mutations while health down.
- Exit code/resume: accept `paused=4`; keep `--abort-on-platform-error` legacy; default `retry-unsolved` for compatibility, print `only-unattempted` resume hint.
- Progress store: accept JSONL under `reports_dir` + final report; no `server.py` live endpoint or DB migration this round (P2).
- DSH/Pi session scope: session is optimization only; correctness via flag stream’s `ExploitState`; platform resume never reuses a stale LLM session on its own.

### 5.3 Non-blocking recommendations

- Narrow `task-9` writeScopes from broad `tests` to `tests/test_tsecbench_platform_resilience.py` (the plan already says only that file is edited; make scope match).
- Clean the §4.3 pseudo-code (`ok`/`unchanged` placeholders; `_isolate_challenge(fn)` has no phase parameter, so define how `solve_started`/phase is exposed by `_process_challenge_once` and how retry avoids double submit after solve starts).
- The watchdog cannot interrupt a long `_run_solver`; document that it detects/records and the next platform operation pauses (this is exactly what happened with a-11). Optionally add a bounded solver-side health check in a later phase.
- Initial `sync_challenges()` failure in `run()` is still treated as run-fatal; if the benchmark task is gone at start, pausing is more consistent with §2.1. Either change it or scope the principle to “after selection”.
- Metrics tests should assert unknown cost is `null` (not 0) and that progress contains no token/raw flag; the plan already lists both — keep them.
- `_report_record`/totals additions are additive; preserve `processed=len(challenges)` and existing status names for old dashboards.

### 5.4 Revision-2 blockers (all RESOLVED in revision 3 — kept for audit trail)

These were the only reasons plan 04 was not approved in revision 2; revision 3 applied all of them (text/interface only, no rework of §4.9/§4.10/§3.2).

**R1 — Actually define and use the plan-01 budget read interface (B4).**
- §11.2 still says “Proposed read interface: `app.store.budget_snapshot(task_id) -> dict`”. Replace it with the plan-01 contract: `app.budget.get_summary(task_id)` (which revision 2 of plan 01 makes a `BudgetSnapshot.to_dict()` superset with legacy aliases `action_count==actions_used`, `cost_usd==cost_used_usd`, etc.) or `app.budget.snapshot(task_id).to_dict()`; state the defensive fallback when `hasattr` fails (return `{}` and mark metrics `available=false`/`null`, warning `metrics_unavailable:budget`).
- §4.10/§6.2 use `_budget_summary(task_id)` but never define it. Add the exact helper definition (one line calling `app.budget.get_summary(task_id)` with the defensive fallback) or replace the call.
- Add the per-challenge `budget` block / `metrics` fields required by the plan: `budget_exhausted`, `stop_reason`, `exhausted_dimension`, `remaining_actions`, `remaining_wall_sec`, `cost_known`, `unknown_cost_events`, and the `budget.*`/`metrics.*`/`flags.*` namespace ownership. Unknown cost must stay `null` (not 0); metrics degrade to `available=false` when the API/table is absent.

**R2 — Add the resolved-open-question block and matching tests/acceptance (B5).**
- §11.4 still lists all seven questions as open. Add a “Resolved by reviewer (2026-12-04)” block: A1 = benchmark-task semantics accepted from evidence (id matches VPN config, not local task), conservative pause + resume hint, vendor confirmation tracked as follow-up; pause/skip = task-ended pause, challenge-finished/not-found/limit skip, generic invalid_state fail+continue then pause after 5; VPN reconnect = operator command only; exit 4 + default `retry-unsolved` (docs-only `only-unattempted` hint); progress store = JSONL under `reports_dir` + final report, no `server.py` endpoint/DB migration this round; session = optimization only, `ExploitState` is correctness. Keep A1’s vendor item as an explicit “open follow-up”, not a blocker.
- Add the missing tests to §8: (a) `test_flag_finalizer_completes_solved_task_after_submission` — fake platform, single-flag solve, assert local task `COMPLETED flag_objective_satisfied` after the guarded 4-arg call, idempotent second call, import-absent path leaves the legacy behavior; (b) `test_continuation_extension_grants_bounded_fuel_and_stops_on_budget_dead` — fake budget manager with `grant_extension`, assert the exact kwargs (`actions`/`wall_sec` capped, `reason="tsecbench_continuation_round"`, `actor="tsecbench_driver"`), disabled (`0`) writes `tsecbench_continuation_budget_dead`, and `budget_exhausted_*` stops further continuation rounds.
- Add the corresponding acceptance checklist items to §12 (finalizer; grant_extension; budget block/interfaces; resolved open questions). The current §12 has none of them.

**R3 — Fix the remaining classification-test wording.**
§8.2 test #5 says “same message on `list` remains generic (avoid classifying a list failure as challenge-finished)”, but the new precedence classifies a **task-ended** message on `list` as `TSecBenchTaskEndedError` (only unmatched/challenge-style messages stay generic). Reword #5 to “challenge-finished-style message on `list` remains generic; task-ended message on `list` is `TSecBenchTaskEndedError`” and add the positive list case to the classification tests, so the test suite pins the exact a-11 behavior rather than the old contradiction.

---

## 6. Open questions — reviewer resolution / flag status

| # | Open item | Resolution in this review |
|---|---|---|
| Q1 | Platform semantics of “task already finished” | **Accepted with evidence, vendor confirmation still open.** `task_2026121xz2liaol8` is not an XterFusion task id (local ids are `task_<12 hex>`), matches the on-disk VPN config, and the a-11 local id is `task_1123d521f979`. Treat as benchmark-task-scoped: pause + resumable hint, never a per-challenge fatal. Platform must fix classification precedence (4.B1) and cannot retry forever. |
| Q2 | Pause vs skip policy | **Resolve as:** task-ended → run pause; challenge-finished/not-found/container-limit → skip (one reconcile/retry, never fatal); generic `invalid_state` → challenge `failed` + continue; pause after 5 consecutive. Submit transport ambiguity → `unknown_transport` + reconcile via list/ledger, never blind double-submit. |
| Q3 | VPN reconnect ownership | **Accepted:** operator-supplied `--vpn-reconnect-cmd`/`TSECBENCH_VPN_RECONNECT_CMD` only, no built-in OpenVPN management; bounded wait default 180 s, full preflight after recovery; otherwise pause + resume hint. |
| Q4 | Paused exit code / resume default | **Accepted:** new exit code 4 for `paused` (0/1/2/3 preserved); default `retry-unsolved` for compatibility; print `only-unattempted` hint. No `--strict` mapping required this round; document for CI. |
| Q5 | Continuation `grant_extension` | **Required platform-stream integration (5.B3)**, bounded/audited from `_continue_for_flags`; otherwise multi-flag continuations are budget-dead. If lead chooses otherwise, record the concrete owner-agreed alternative in both plans. |
| Q6 | Progress store | **Accepted:** line-buffered JSONL under `reports_dir` + final JSON; stdout stays one JSON object; no `server.py` endpoint/DB migration this round; report path included in run report. |
| Q7 | DSH/Pi session scope | **Accepted:** `SessionPolicy` default `task` for `ctf_meta.flag_count>1`, `intent` otherwise; session is a context optimization only; correctness must not depend on it (`ExploitState` digest). Plan 04 resume never reuses a stale LLM session. |
| Q8 | Unknown cost | **Accepted:** `cost_known=false` / `unknown_cost_events++`; USD cap best-effort while actions/wall/tokens/LLM-call caps stay hard; reports/metrics show `null`, never fake $0. |
| Q9 | Archive/DB tool safety | **Accepted:** reuse guarded `_safe_unpack_archive` (zip-slip/bomb/limits), read-only SQLite URI + authorizer + deadline + size cap, no host execution of fetched content, bounded `auto_triage` (depth 1 recommendation), path jail/symlink checks. |
| Q10 | Flag submission finalization | **Resolved as required integration:** platform stream adds guarded `finalize_task_flag_status` call after submissions (`task-9`); plan 02 updates Q6 to record it; solved tasks must not stay locally `PAUSED` unless a concrete owner-agreed alternative is recorded. |
| Q11 | Rejected-flag semantics | **Accepted with constraint:** only actual platform `ctf_flag_submissions.status='rejected'` is a definitive negative and re-opens the slot; transport/validation/unknown errors must not. Rejected candidates are recorded by hash/preview and never re-proposed; `accepted`/`duplicate` count as accepted. |
| Q12 | Write-scope widening (plan 01) | **Resolved:** `task-6` scope includes all required budget/broker/LLM/orchestrator files + `tests/test_budget_ledger.py`; plan 01 rev2 now records the resolved ownership (2.B4 verified). |
| Q13 | Orchestrator ownership | **Resolved:** budget stream owns `runtime/orchestrator.py` and the generic `objective_gate`; flag stream only defines `FlagObjectiveGate`/`finalize_task_flag_status`. Plan 02 complies; the lazy constructor/base-reason alignment is tracked as plan-01 rev3 (§2.4 R1/R2), not a plan-02 change. |
| Q14 | tools/broker + tools/native ownership | **Resolved in plan 03 rev2 (APPROVED):** zero `execution/broker.py` / `harnesses/native.py` edits; tool-layer self-cap + `node_audit["artifacts"]`, native exposure via `base.py` default catalog. |

---

## 7. Implementation order / dependency graph (after re-review approval)

```
task-6 (budget: A ledger -> B broker hard stop -> C harness -> D fallback -> E retry -> F orchestrator/session gate)
   ├──> task-7 (flag planner; rebase on budget agents.py/context.py/test file)
   ├──> task-8 (tooling; budget hunks in base/external first; no broker/native edits)
   └──> task-9 (platform: Phase A isolation + close/resume can start against current API;
                 Phase B finalizer requires task-6/flag_policy interface;
                 Phase B grant_extension requires task-6 BudgetLedger; Phase C progress independent)
task-7 + task-9 driver finalizer: required joint integration (5.B2)
task-8 external/base prompt exposure: strictly after task-6
```

- **All four plans approved.** Implementation may start after the lead sends GO. Order remains: `task-6` first (budget ledger/broker/harnesses/orchestrator gate); `task-7` and `task-8` after `task-6`; `task-9` Phase A (error taxonomy, per-challenge isolation, close/reconcile, paused/resume modes) can start in parallel once GO is given because it is independent of budget/flag/tools, while Phase B finalizer/grant_extension waits for `task-6`/`task-7` interfaces.
- Coordination hygiene before/at start (not plan blockers): lead should update `task-8` writeScopes with `execution/http_util.py`, `execution/artifact_tools.py`, `execution/__init__.py` (test files already listed) and narrow `task-9` writeScopes to the four files in plan 04’s header; `task-8` implementation must also compute `flags_matched` before the self-cap or document the cap limitation.

---

## 8. Final review checklist (all satisfied)

1. **Plan 01 rev3 (APPROVED):** full 4-branch finalize contract + real lazy-import construction matching plan 02’s 6-arg constructor + gate-base-reason/orchestrator-suffix split + start-of-run exhausted→`PAUSED`; tests cover all. Backfill excludes denied rows; `remaining_*` properties; `get_summary` superset; ownership resolved.
2. **Plan 02 rev2 (APPROVED):** evidence-store-aware ledger/gate/finalizer, `FlagObjective` defined, base-reason contract option (a), Q6 recorded as platform `task-9` action, rejected-only-from-`status='rejected'`, chain-guard exemption, synthetic-fixture honesty.
3. **Plan 03 rev2 (APPROVED):** zero `execution/broker.py` / `harnesses/native.py` edits; tool-layer self-cap + `node_audit["artifacts"]`/EvidenceStore; native exposure via `base.py` default catalog; exact new-file request §3.6; no challenge literals; safety guards intact.
4. **Plan 04 rev3 (APPROVED):** list/task-ended classification precedence + a-11 literal tests; §4.9 finalizer 4-arg signature; §4.10 `grant_extension` bounded contract; `_budget_summary`/`get_summary` read interface + `budget.*`/`metrics.*` namespace ownership; §11.4 resolved questions; §8.4 tests #32–#35; §12 acceptance items; no edits to `tests/test_tsecbench_driver.py`.
5. **Cross-stream consistency:** `FlagObjectiveGate(store, control, exploration, budget_manager=None, evidence_store=None, config=None)`; gate base reasons only + orchestrator suffix ownership; `finalize_task_flag_status(store, control, exploration, task_id, evidence_store=None)`; `grant_extension(task_id, *, actions=None, wall_sec=None, tokens=None, cost_usd=None, reason="", actor="")`; one budget read interface (`app.budget.get_summary` superset); report namespaces (`platform.*`/`metrics.*`, `budget.*`, `flags.*`); no overlapping file ownership (budget owns broker/orchestrator/native; tools owns sandbox/tools_spec/ctf-tools/base+external prompt after budget; platform owns driver/platform/cli + new test file; flag owns flag_policy/agents/context + test_tsecbench_driver).

**Status: all four plans APPROVED; `task-5` complete; implementation may start after lead GO.**

---

## 9. Re-review record

| Round | Date | Plan 01 | Plan 02 | Plan 03 | Plan 04 | task-5 |
|---|---|---|---|---|---|---|
| 1 | 2026-12-04 | CHANGES_REQUIRED | CHANGES_REQUIRED | CHANGES_REQUIRED | CHANGES_REQUIRED | in_progress |
| 2 | 2026-12-04 | CHANGES_REQUIRED (B1–B4 fixed; cross-stream R1/R2/R3 left) | **APPROVED** | **APPROVED** | CHANGES_REQUIRED (B1–B3 fixed; B4/B5 missing) | in_progress |
| 3 | 2026-12-04 | **APPROVED** | **APPROVED** (unchanged) | **APPROVED** (unchanged) | **APPROVED** | **complete** |
