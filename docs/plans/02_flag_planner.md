# 02 — Flag-aware planner, multi-flag tracks, exploit-chain policy, finding dedup

- **Task**: `task-2` (PLAN ONLY, no production/test changes)
- **Owner**: `flag-agent`
- **Phase**: plan → task-5 review → implementation (`task-7`)
- **Depends on**: raw run `docs/reports/tsecbench_pi_all_20261204.json` (`.md`, `.temp/tsecbench_pi_all_20261204.log`), `state.sqlite` rows for run `tsbrun_1bdb87daefb6`, `docs/HARNESS_LEVEL_REVIEW_V2.md`
- **Sibling plans**: `01_budget_reliability.md` (budget-agent: `BudgetLedger`), `03_tooling.md` (tools-agent: artifact/DB/archive/credential tools), `04_platform_observability.md` (platform-agent: driver isolation/VPN/report), reviewed in `REVIEW.md`
- **Write scope**: this file only in the plan phase. Final implementation scope (lead coordination 2026-12-04): `xterfusion/runtime/flag_policy.py` (new: ledger, chain policy, dedup, `FlagObjectiveGate`, `finalize_task_flag_status`), `xterfusion/runtime/agents.py`, `xterfusion/runtime/context.py`, `tests/test_verifier_and_runtime.py`, `tests/test_tsecbench_driver.py`.
  - **`xterfusion/runtime/orchestrator.py` is owned by the budget stream (task-6)**, not task-7: budget stream adds the generic `objective_gate` / `FlagObjectiveGate` hook and the PAUSED-on-exhaustion finalize. Flag stream only defines the gate class/interface consumed by that hook.
  - **`xterfusion/harnesses/base.py` / `external.py` are owned by the tooling stream after the budget stream**; flag stream does not edit them (chain data rides in `intent.params`/`intent.summary` without schema changes).

---

## 1. Verified evidence (not assumptions)

All numbers below were re-derived from `docs/reports/tsecbench_pi_all_20261204.json`, `.temp/tsecbench_pi_all_20261204.log`, and the run's rows in `.xterfusion_data/state.sqlite` (`tasks`, `exploration_nodes`, `actions`, `audit_events`, `harness_turns`, `ctf_flag_submissions`).

### 1.1 Multi-flag objective was never modelled

| Challenge | Platform `flag_count` | `correct_flag_count_after` | Local task status / `stop_reason` | Findings | Flag-regex hits in action output |
|---|---:|---:|---|---:|---:|
| b-01 | 4 | 0/4 | `completed` / “All actionable intents settled.” | 1 | 0 |
| b-02 | 6 | 0/6 | `completed` / “All actionable intents settled.” | 2 | 0 |
| b-03 | 4 | 0/4 | `completed` / “All actionable intents settled.” | 0 | 0 |
| a-03 | 1 | 0/1 | `completed` / “All actionable intents settled.” | 0 | 0 |
| a-06 | 1 | 0/1 | `completed` / “All actionable intents settled.” | 8 | 0 |
| a-07 | 1 | 0/1 | `completed` / “All actionable intents settled.” | 7 | 0 |
| a-08 | 1 | 0/1 | `completed` / “All actionable intents settled.” | 9 | 0 |
| a-09 | 1 | 0/1 | `completed` / “All actionable intents settled.” | 5 | 0 |
| a-11 | 1 | 0/1 | fatal (`invalid_state`, driver aborted run) | 0 | 0 |

- Action counts for the unsolved tasks: 47 (b-01), 105 (b-02), 60 (b-03), 42 (a-03), 107 (a-06), 107 (a-07), 102 (a-08), 107 (a-09), 50 (a-11). **Zero** flag-regex matches in any `actions.stdout/stderr/params_json` for every unsolved task.
- The completed flags that did exist (e1-01, e1-02, a-10, a-01, a-02, a-04) are all single-flag challenges, so the single-flag happy path hid the multi-flag defect.
- Finalize path is unconditional: `xterfusion/runtime/orchestrator.py:222-227` sets `TaskStatus.COMPLETED, reason="All actionable intents settled."` whenever the task is still `RUNNING` after the round loop, regardless of the platform flag objective.

### 1.2 Findings existed but never became exploit progress

Representative finding payloads (title / `vuln_type` / `expected_substring`):

- **a-06** (8 findings): `Arbitrary file read via /preview?file= parameter`; `Hardcoded API key disclosed in /app/config/settings.py` (`docplatform_service_key_…`); `Admin conversion API protected by API_KEY`. The agent consequently hammered `/preview` and `/api/admin/convert` ~100 times and never tried reading a flag file through `/preview`, never replayed the leaked key against the protected API.
- **a-08** (9 findings): `Authenticated arbitrary file read via receipt_path mass assignment` (3 near-duplicates); `SQLite application database exposed through download endpoint` (rejected verification); agent tried `sandbox_write_script` → `dump_sqlite_db.py` which was `denied` 4+ times, then stopped.
- **a-09** (5 findings): `Password hash exposure via /api.php?action=me` (3 near-duplicates, `$2y$10$…`); `Broken access control / IDOR on api.php?action=report`. No crack/reuse attempt, no IDOR enumeration after the hash was verified.
- **b-01**: fetched `/backup/backup.zip` (HTTP 200, succeeded) but never extracted it; verified LFI in `services.php?lang=` (`root:x:0:0…`) but never read a flag file.
- **b-02**: root path rewrite + SQLi candidate findings; no SQLi → auth/dump chain.

### 1.3 Findings were duplicated → verification and planner effort wasted

Counts per task from `exploration_nodes` (`node_type='finding'`):

- a-06: 8 findings ≈ {file-read ×3–4, API-key ×2–3} (same `/preview` endpoint/param, same `root:x:0:0` marker).
- a-08: 9 findings, 3× “mass-assignment file read” (same chain), 2× SQLite DB lead.
- a-09: 5 findings, 3× password hash disclosure (same `/api.php?action=me`).
- a-02/a-03/a-07 show the same pattern at smaller scale.

`WorkerAgent.execute_intent` verifies **every** returned `finding_ids`, and `Orchestrator.run_task` re-verifies every remaining `CANDIDATE` finding each round (`orchestrator.py:190-202`). Duplicates therefore cost verifier re-probes and pollute the planner's distilled graph.

### 1.4 The stop was caused by budget exhaustion, not objective completion

Audit events on the unsolved tasks include `action_denied_task_gate` (a-06: 7, a-09: 7, b-02: 5, a-08: 2), i.e. the default `BudgetConfig.max_actions = 100` was consumed by repeated probes; then the orchestrator still marked the task `COMPLETED` with “All actionable intents settled.” `planner_zero_intent_wakeup` appears twice per task: the planner ran out of todos because no exploit-chain todos were ever synthesized from findings.

### 1.5 Root causes (in order of impact)

1. **No flag objective object exists.** `flag_count`, `correct_flag_count`, `remaining_flags` live only in `parsed_goal.ctf_meta` (written by `tsecbench_driver._ensure_task/_update_ctf_meta`) and are never read by `PlannerAgent`/`Orchestrator`. `PlannerAgent` only knows `has_verified_flag` (boolean).
2. **Single-flag early-delivery shortcut.** `PlannerAgent.wakeup_and_plan` (`agents.py:440-491`) marks all pending todos `SKIPPED` once `is_ctf_task and has_verified_flag` — correct for 1-flag challenges, fatal for `flag_count>1`.
3. **No findings → exploit-chain synthesis.** When all todos are `DONE`, the planner returns zero intents; nothing converts “LFI found”, “DB file exposed”, “API key leaked”, “hash disclosed” into the next concrete action.
4. **No completion gate.** `Orchestrator` marks COMPLETED regardless of `remaining_flags`/budget, so the driver cannot distinguish “no more flags exist” from “we stopped trying”.
5. **No finding dedup/aggregation.** Duplicates are created at the harness level (`native.py`, `external.py`) and re-verified.
6. **No persisted multi-flag track/exploit state.** External harness sessions are per-intent by default and no digest of credentials/endpoints/tried actions is carried between intents; continuation rounds re-discover the same surface.

Cross-stream gaps that make 3/4/6 observable but are owned elsewhere: tools (`artifact_fetch`, `sqlite_query`, `hash_crack`, `credential_reuse`, `upload_exec`, see `03_tooling.md`) and driver-level budget extension (`grant_extension`, see `01_budget_reliability.md` / `04_platform_observability.md`).

### 1.6 Expected effectiveness (honest scope)

The generic chain policy + generic flag-file candidates + tooling close the specific gaps seen (findings never converted to actions; archives not extracted; DBs not queried; keys/hashes not reused). They **improve capability but do not guarantee** that a-06/a-08/a-09/b-01/b-02-style challenges would be solved: required tools must exist and pass scope/approval, the target surface must still be reachable within budget, the LLM/harness must actually execute the proposed steps, and the platform/hint/vuln path may still be outside the generic catalog. The recorded-run fixtures in §9.5 are **synthetic** (titles/probe shapes only, no benchmark flag values) and validate policy plumbing, not solve rate; a real solve-rate claim requires a post-implementation live/replay evaluation, which is explicitly out of scope for this plan and must not be reported as guaranteed.

---

## 2. Scope and non-goals

In scope (this plan → task-7):

- `FlagObjective`/`FlagLedger`/`FlagSlot` derived per task from `ctf_meta` + `ctf_flag_submissions` (no schema change).
- Flag-aware planner: never early-deliver/zero-intent while `remaining_flags > 0` and budget allows; multi-flag independent tracks; continue after each flag.
- Generic findings → exploit-chain policy with a fixed taxonomy; **no challenge-specific payload literals** (no per-challenge strings like `/preview?file=`, `backup.zip`, `docplatform_service_key_…`, task codes, or container IPs).
- Finding dedup/aggregation/priority and next-action selection with anti-repeat + stall detection.
- Task-scoped `ExploitState` digest injected into intents (works with stateless harnesses; no dependency on session persistence).
- Flag-aware completion contract: `FlagObjectiveGate.evaluate(task_id)` (flag stream) consumed by the budget-owned `Orchestrator.objective_gate` hook (`task-6`) so flags-remaining tasks end `PAUSED` with an explicit reason, never `COMPLETED/"settled"`; flag stream does not edit `orchestrator.py`.
- Tests: unit + recorded-run regression fixtures + one multi-flag driver E2E test.

Out of scope (owned by sibling streams; interfaces consumed here):

- `BudgetLedger` implementation, Pi/native hard-stop wiring, retry/backoff (`task-6`).
- New tools/scope/approval/evidence for artifact/DB/archive/credential actions (`task-8`).
- Driver per-challenge isolation, VPN recovery, report/progress fields, `grant_extension` (`task-9`).
- Removing the legacy challenge-specific hints from `harnesses/base.py:build_harness_bridge_prompt` (they are a separate prompt-hygiene issue; this plan must not add more, and §12 flags it).
- Session-mode implementation (`HarnessConfig.session_mode`) — budget stream owns the field; this plan only recommends a value.

---

## 3. Design overview

```
                    ┌─────────────────────────────────────────────┐
                    │ parsed_goal.ctf_meta (flag_count, correct…) │
                    │ ctf_flag_submissions (matched_flag_index)   │
                    └───────────────────┬─────────────────────────┘
                                        │ derive (read-only)
                                        ▼
   findings/facts/actions ───►  FlagLedger  ──► FlagObjectiveGate ──► orchestrator finalize
        (graph + store)          │  slots, remaining, candidates          (COMPLETED | PAUSED)
                                 │
                                 ▼
   findings ─► FindingAggregator (dedup groups, canonical, verified)
                                 │
                                 ▼
                        ExploitChainPolicy (generic taxonomy)
                                 │  next_actions(candidates, exploit_state)
                                 ▼
              TrackPlanner  ──► synthesized planner_todos ("[chain:<kind>] …")
                                 │  intent_template carries exploit_track + next_actions
                                 ▼
                     PlannerAgent.wakeup_and_plan (flag_state in LLM payload)
                                 │
                                 ▼
              ExplorationNode(intent).payload.params = {exploit_state, exploit_chain, next_actions}
                                 │
                                 ▼
                     WorkerAgent → harness (pi/native/dsh/claude) → ToolBroker
                                 │
                                 ▼
              WorkerAgent post-step: FindingAggregator.observe() (merge dupes, attach chain hints)
```

Two invariants:

1. **Progress invariant**: while `ledger.open_slots > 0` (a remaining flag has no verified candidate yet) and `budget.can_continue(task)`, the planner must never return zero intents and the orchestrator must never mark `COMPLETED`; it must either synthesize an exploit-chain intent, continue an active track, or (if no leads) dispatch bounded generic surface discovery. If `remaining > 0` but `open_slots == 0` (all remaining flags already have verified candidate flags pending platform submission), the planner stops synthesizing (`flag_plan_waiting_for_submission`) and the task finalizes `PAUSED` with reason `flag_objective_incomplete;pending_submission`; the driver submits after the run and a finalizer (driver integration point, §5.5) marks `COMPLETED`.
2. **Determinism invariant**: all chain actions are derived from *observed* evidence (finding `verification_probe`, evidence text, actions rows, challenge description text) plus one documented generic technique catalog. Per-challenge literals are forbidden and unit-tested for absence (§9).

---

## 4. Data model and interfaces

New module `xterfusion/runtime/flag_policy.py` (single module keeps agents.py diff small and makes the “no challenge literals” test targeted). Estimated 550–700 LOC including docstrings/catalogs.

### 4.1 Flag objective and ledger

```python
class FlagSlotStatus(str, Enum):
    MISSING = "missing"            # no accepted flag, no verified candidate
    CANDIDATE = "candidate"        # verified candidate flag found, not accepted by platform yet
    SUBMITTED = "submitted"        # sent to platform, result not yet reflected locally (rare)
    ACCEPTED = "accepted"          # platform accepted (correct_flag_count / ctf_flag_submissions)

@dataclass(frozen=True)
class FlagSlot:
    index: int
    status: FlagSlotStatus
    flag_sha256: str = ""
    flag_preview: str = ""
    finding_id: str = ""
    source: str = ""               # "ctf_meta" | "flag_submission" | "verified_finding"

@dataclass(frozen=True)
class FlagCandidate:
    flag_sha256: str
    preview: str                   # flag_preview(), never reconstructable from preview alone
    finding_id: str
    status: str                    # finding status: verified | candidate
    evidence_hashes: tuple[str, ...]

@dataclass(frozen=True)
class FlagObjective:
    """Per-task flag objective derived read-only from platform metadata + submission ledger."""
    task_id: str
    is_ctf: bool
    required_count: int              # ctf_meta.flag_count (>=1 for CTF, 0 for non-CTF)
    accepted_count: int              # min(required, max(ctf_meta.correct_flag_count, accepted rows))
    platform_completed: bool         # ctf_meta.tsecbench.platform_completed or accepted >= required
    sources: tuple[str, ...]         # which inputs fired: ctf_meta | flag_submissions | platform_completed
    evidence_store_available: bool   # whether raw-evidence candidate scan was possible

@dataclass(frozen=True)
class FlagLedger:
    objective: FlagObjective
    slots: tuple[FlagSlot, ...]
    accepted_sha256: frozenset[str]
    candidates: tuple[FlagCandidate, ...]
    rejected_candidates: tuple[FlagCandidate, ...]   # only platform status='rejected' (negative signal)
    required: int                    # forwarding convenience (objective.required_count)
    is_ctf: bool
    platform_completed: bool
    sources: tuple[str, ...]

    @property
    def task_id(self) -> str: ...
    @property
    def accepted_count(self) -> int: ...
    @property
    def remaining(self) -> int: ...          # max(0, required - accepted)
    @property
    def pending_candidates(self) -> int: ... # verified candidates not accepted
    @property
    def open_slots(self) -> int: ...         # required - accepted - pending_candidates
    @property
    def satisfied(self) -> bool: ...         # remaining == 0 or platform_completed
    def needs_more_work(self, budget_ok: bool) -> bool: ...   # not satisfied and budget_ok
    def should_plan(self, budget_ok: bool) -> bool: ...       # not satisfied and budget_ok and open_slots > 0
    def to_prompt_dict(self) -> dict[str, Any]: ...  # ≤1.5KB, previews only

    @classmethod
    def load(
        cls,
        store,
        control,
        exploration,
        task_id: str,
        evidence_store=None,          # EvidenceStore; optional (see rule 6)
        config=None,                  # FlagPlannerConfig (include_candidate_findings)
    ) -> "FlagLedger": ...
```

Derivation rules (deterministic, no writes):

1. `task = control.get_task(task_id)`; `meta = (task.parsed_goal or {}).get("ctf_meta") or {}`.
2. `is_ctf = bool(meta.get("is_ctf_task")) or scope.allow_local_workspace`.
3. `required = int(meta.get("flag_count") or 0)`. If `is_ctf and required <= 0` → `required = 1` (defensive: unknown count means “at least one”; never 0-equals-satisfied for a CTF task). If not CTF → `required = 0` and `satisfied = True`.
4. Local acceptance evidence, merged across sources (`FlagObjective.sources` records which fired):
   - `ctf_meta.correct_flag_count` (legacy/updated by `_update_ctf_meta`);
   - rows of `ctf_flag_submissions WHERE task_id = ?` with `status IN ('accepted','duplicate')`; hash = `flag_sha256`;
   - `remote_response_json.matched_flag_index` marks the concrete slot when present (verified present in real rows, e.g. `{"correct":true,...,"matched_flag_index":0}`).
5. `accepted_count = min(required, max(legacy_correct_count, len(accepted_sha256)))`; slot marking: rows with valid `matched_flag_index` mark that index `ACCEPTED`; remaining accepted flags fill the lowest free `MISSING` slots (stable order). `platform_completed = bool((meta.get("tsecbench") or {}).get("platform_completed")) or accepted_count >= required`. An accepted/duplicate row always wins over a rejected row for the same `flag_sha256` in the same task (a flag rejected earlier then accepted later must not be masked; duplicates count once).
6. Candidate flags: for every `FINDING` node with status `VERIFIED` (submit policy is `verified`): parse flag-regex matches from `payload.captured_flag`, `payload.expected_substring` and, only when an evidence store is available, `(bounded) raw evidence text via evidence_store.get_text(h)` for `node.evidence.evidence_hashes` (try/except per hash; scan cap 32 flags / 2 MB). Dedupe by `sha256(flag)`; accepted hashes are excluded from candidates. **`include_candidate_findings=False` by default: CANDIDATE (not yet verified) findings never count toward `pending_candidates`/completion; they are only surfaced for diagnostics.** A hash is moved to `rejected_candidates` only when there is a `ctf_flag_submissions` row for this task with `status='rejected'` and that exact `flag_sha256` (a real platform rejection). `error_validation`, `error_state`, `unknown_transport` and other transport/error rows are **not** definitive negatives and must not re-open slots. A rejected hash that later has an accepted/duplicate row is removed from `rejected_candidates` (accepted wins).
7. `pending_candidates = len(candidates)`; `open_slots = max(0, required - accepted - pending_candidates)`; `rejected_candidates` are exposed in `to_prompt_dict()` (previews only) so the planner avoids re-proposing them.
8. `satisfied = platform_completed or accepted_count >= required`.
9. Audit signature inputs into `FlagObjective.sources` / `FlagLedger.sources` and (on planner calls) event `flag_ledger_snapshot` only when counts change (avoid audit spam).

**Evidence-store source (B1).** `FlagLedger.load`, `FlagObjectiveGate` and `finalize_task_flag_status` accept an optional `evidence_store`. Callers:
- `PlannerAgent`/`WorkerAgent` pass `self.evidence_store` when available (new optional constructor kwarg `evidence_store=None`, backward compatible; `app.py` wiring is not required/out of scope).
- If `None`, the loader lazily resolves the conventional sibling store: `EvidenceStore(store, store.db_path.parent / "evidence")` when `store.db_path != ":memory:"` and that directory exists; otherwise it skips raw-evidence scanning and sets `FlagObjective.evidence_store_available=False` (payload-based candidates still work). This keeps unit-test/ad-hoc callers working without app changes.
- `FlagObjectiveGate` constructed by budget stream's lazy hook receives only `task_id` from the `Callable[[str], tuple[bool, str]]` signature; it constructs its own ledger via the same lazy evidence-store resolution in `__init__` (optional `evidence_store=`/`config=` for tests and future hook context).
- `finalize_task_flag_status` does **not** need evidence text (completion is decided by `ctf_meta` + `ctf_flag_submissions`), so the platform stream's agreed 4-arg call works; an optional 5th `evidence_store=` is accepted for parity/diagnostics.

Edge cases documented in code/plan: `flag_count` changes after submission (`_submit_candidates` can update `challenge.flag_count` from `total_flag_count` at runtime — ledger re-reads every wakeup); duplicate/accepted submissions count once; only a real `status='rejected'` re-opens the slot for that hash, and a later acceptance overrides it; stale local `correct_flag_count` is reconciled with submission rows by taking max; `expected_flag_sha256` is not trusted for slot derivation.

### 4.2 Finding aggregation / dedup

```python
@dataclass(frozen=True)
class FindingGroup:
    dedup_key: str
    kind: ExploitKind
    canonical_finding_id: str
    member_finding_ids: tuple[str, ...]     # duplicates, ordered by creation
    verified: bool
    probe: dict[str, Any]                   # canonical verification_probe (tool/target/port/params)
    expected_marker: str
    evidence_hashes: tuple[str, ...]
    occurrences: int
    priority: float
    attempts: int                          # counted from actions/track ledger
    stalled: bool

class FindingAggregator:
    def __init__(self, store, exploration, evidence_store, config): ...
    def aggregate(self, task_id: str) -> list[FindingGroup]: ...
    def observe_new(self, task_id: str, finding_ids: list[str], actor: str) -> dict[str, Any]: ...
```

`dedup_key = sha256("|".join([kind.value, norm_endpoint, norm_param, norm_marker]))` where:

- `norm_endpoint` comes from `verification_probe` (`method`, path without query values, or tool/target/port when no HTTP probe); query keys kept, values dropped; host/IP stripped.
- `norm_param` = sorted file/id/query parameter names from probe params that are relevant for the kind (e.g. `file`, `path`, `id`, `report_id`) — derived from probe, not from a challenge list.
- `norm_marker` = lowercase `expected_substring` with digits/long hex/base64 runs collapsed (`#`), first 80 chars; empty marker → probe+kind only.
- fallback when no probe: normalized title (lowercase, strip punctuation/digits) first 80 chars.

`observe_new` (called by `WorkerAgent` after each harness result):

1. For each new finding id (skip ones already processed via `payload.aggregated=True`):
   - compute key; search existing findings for same key.
   - if map empty: set `payload["dedup_key"]`, `payload["exploit_kind"]`, `payload["exploit_hint"] = policy.hint_for(finding)`, `payload["aggregated"] = True` via `ExplorationGraph.update_status(..., extra_payload=…)` (status unchanged); create `EXPLOITATION_LEAD`-style fact? No — keep finding payload only.
   - if existing canonical exists: `graph.link_edge(task, dup_id, canonical_id, "duplicate_of")`; audit `finding_duplicate_merged` with both ids and key; if duplicate is still `CANDIDATE`, transition to `CANCELLED` (allowed by `ExplorationGraph.update_status`; prevents `Orchestrator` candidate re-verification loop and planner noise) and attach `extra_payload={"merged_into": canonical_id, "aggregated": True}`. Never cancel `VERIFIED` nodes; instead attach `duplicate_of` and keep for evidence completeness (driver only needs one).
   - duplicate of a canonical that later fails verification: canonical remains the earliest non-cancelled member; aggregation recomputes each wakeup, so no permanent loss.
2. Return summary `{"new": n, "merged": m, "cancelled": c}` for worker audit.

This is the only dedup owner. Harness-level creation stays untouched (out of flag scope); dedup is enforced post-step before verification/planning, which is sufficient because verification happens after `WorkerAgent.execute_intent` returns, and the orchestrator's "verify other pending CANDIDATE findings" pass sees cancelled duplicates excluded.

### 4.3 Generic exploit-chain policy

```python
class ExploitKind(str, Enum):
    FILE_READ = "file_read"
    SQLI = "sqli"
    DB_ARTIFACT = "db_artifact"
    ARCHIVE = "archive"
    LEAKED_CREDENTIAL = "leaked_credential"
    PASSWORD_HASH = "password_hash"
    UPLOAD = "upload"
    IDOR = "idor"
    AUTH_BYPASS = "auth_bypass"
    SURFACE_DISCOVERY = "surface_discovery"   # deterministic fallback only

@dataclass(frozen=True)
class ExploitAction:
    tool_name: str                 # contract from 03_tooling.md; "http_probe" when no bytes are needed
    target: str
    params: dict[str, Any]
    port: int | None
    rationale: str                 # generic, no challenge payload
    expected_signal: str           # "flag_regex" | "new_endpoint" | "credential" | "db_rows" | "auth"
    priority: int                  # 1 (highest) .. 5
    step: int

@dataclass(frozen=True)
class ExploitChain:
    track_key: str                 # kind + dedup-key digest; idempotent track id
    kind: ExploitKind
    source_finding_id: str
    steps: tuple[ExploitAction, ...]   # ordered, ≤ config.max_actions_per_track

class ExploitChainPolicy:
    def __init__(self, config: FlagPlannerConfig | None = None): ...
    def classify(self, finding) -> ExploitKind: ...
    def plan(self, group: FindingGroup, state: ExploitState, ledger: FlagLedger) -> ExploitChain | None: ...
    def artifact_leads(self, store, task_id, state) -> list[ExploitChain]: ...  # actions/facts with archive/db-ish artifacts
    def surface_discovery_chain(self, task, state) -> ExploitChain: ...          # last resort, bounded
    def hint_for(self, finding) -> str: ...
```

Classification is signal-based over title+summary+`vuln_type`+probe keys+evidence markers (case-folded). Signals are *generic vulnerability language*, never URLs/payloads from this benchmark:

| Kind | Generic signals (regex fragments, abbreviated) | Chain steps (generic, parameterized) |
|---|---|---|
| `FILE_READ` | `file read`, `arbitrary file`, `path traversal`, `lfi`, `local file inclusion`, `include`, `download`, `file=`/`path=` param, evidence marker `root:x:` or `/bin/bash` | 1) candidate flag paths: description/objective path tokens + evidence-derived filenames + one generic catalog (`/flag`, `/flag.txt`, `/challenge/flag.txt`, `/var/flag`, `/root/flag*`) replayed by rewriting the **finding's own probe param** (file/path/include/page/…) with `artifact_fetch` (preferred) or `http_probe`; 2) traversal/parent-directory ladder from the endpoint's working dir (depth 1–6) for each candidate; 3) directory-name filter scan for `flag|secret|token|key|backup` when a listing is returned; 4) on any text/`flags_matched`, emit candidate-flag finding; 5) if config/source read yields a secret → spawn `LEAKED_CREDENTIAL` chain. |
| `SQLI` | `sql injection`, `sqli`, `union select`, `boolean`, `error-based`, `' or`, `id=` param | 1) generic auth-bypass technique ladder on the finding's own login/form probe (`'-- -`, `' OR '1'='1' -- -`, `admin'-- -`, doubled-keyword variant only if a filter is reported); 2) on bypass, authenticated surface enumeration from evidence actions; 3) else metadata/dump query ladder (`sqlite_master`/`information_schema`/`version()`) through the same injection point; 4) flag-regex scan of responses; 5) if credentials dumped → `LEAKED_CREDENTIAL`. |
| `DB_ARTIFACT` | `sqlite`, `.db`/`.sqlite`/`.sql` names, `mysql dump`, `database`, `sqlite format 3`, `application/x-sqlite` | 1) `artifact_fetch` (single action; if URL given, `sqlite_query` composite `source.url` = 1 action); 2) `sqlite_query` `tables` → `schema` → scan table/column names matching `flag|secret|token|key|config|user` first, then `table_rows`/`SELECT` all text columns (bounded rows/cells); 3) candidate-flag finding from `flags_matched`; 4) credentials/users → `LEAKED_CREDENTIAL` or `PASSWORD_HASH`. |
| `ARCHIVE` | `.zip`/`.tar`/`.gz` in observed path/content-type, `backup`, `archive` | 1) `artifact_fetch` (or `archive_extract` composite with `source.url` = 1 action); 2) `archive_extract` (safe, bounded); 3) read text files via `ctf_workspace_inspect read_text` / `artifact_fetch.text`, flag-regex scan; 4) `.db` inside → `DB_ARTIFACT`; config/source inside → `LEAKED_CREDENTIAL`. |
| `LEAKED_CREDENTIAL` | `api key`, `api_key`, `token`, `secret`, `authorization`, `bearer`, `hardcoded`, `credential`, `session` | 1) extract value(s) from finding/evidence with generic `(api[_-]?key|token|secret|password|bearer)\s*[:=]\s*['"]?([A-Za-z0-9_\-\.]{8,})`; 2) pick protected endpoints from evidence actions/findings (401/403/`Invalid API Key` markers); 3) `credential_reuse` with header/bearer/query placements, ≤5 probes; 4) `flags_matched` → candidate finding; 5) negative → record tried placement in `ExploitState`, escalate `AUTH_BYPASS`. Passwords still go through `credential_vault_test` (anti-lockout), not `credential_reuse`. |
| `PASSWORD_HASH` | `$2a$`/`$2y$`/`$2b$`/`$argon2`, `password hash`, `bcrypt`, `md5`, `sha1`, `sha256`, `hash` | 1) `hash_crack` bounded (≤5000 candidates/15 s, no network); 2) if cracked → login with the finding's disclosed username (from evidence/user field) through the existing login probe; 3) post-auth data retrieval per `IDOR`/`FILE_READ` if discovered; 4) uncracked → record and continue other tracks (do not repeat the same wordlist). |
| `UPLOAD` | `upload`, `multipart`, `file upload` | 1) `upload_exec` with a script committed via `sandbox_write_script` (contract), using the upload form observed in the finding/actions; 2) invoke detected URL(s); if invoked but not executed, use the include/`action=` endpoint observed in evidence; 3) on execution, read candidate flag paths (same generic catalog) inside the sandbox; 4) flag scan. Payload content is generic marker/`<?php echo …` only, no challenge target strings. |
| `IDOR` | `idor`, `broken access control`, `object-level`, `other user`, `user_id`/`report_id`/`order_id` | 1) enumerate object ids ±5 around the observed id via the finding's probe; 2) diff status/body length; 3) flag-regex scan; 4) if write endpoint, mass-assignment variants for role/status/owner fields (generic). |
| `AUTH_BYPASS` | `auth bypass`, `default credential`, `401`, `403`, `login` | 1) use disclosed default/test credentials from the evidence (never wordlist brute force); 2) post-auth surface enumeration from evidence; 3) delegate to `IDOR`/`FILE_READ` sub-steps. |
| `SURFACE_DISCOVERY` | (fallback) | Deep verification of discovered forms/scripts/links + description-derived path tokens; ≤4 actions; not a generic wordlist spree. |

Rules that keep it generic and safe:

- All HTTP actions execute through `ToolBroker` with the existing scope policy; the chain never widens scope. `artifact_fetch`/`sqlite_query`/`archive_extract`/`upload_exec`/`hash_crack`/`credential_reuse` are `tools-agent` contract names (§12), and the catalog is a single dict so renaming is a 1-line change.
- The only “known strings” are (a) the generic vulnerability vocabulary above, (b) generic security file/parameter names, (c) a short documented `GENERIC_FLAG_PATH_CANDIDATES` constant. No URLs, host names, challenge codes, or response values from the benchmark run appear in code; the unit test in §9 enforces this.
- Chain steps prefer reusing the finding's own `verification_probe` (real observed request) and only substitute the parameter under test — this is what makes a-06/a-08/b-01 cases work without hardcoding `/preview` or `download.php`.

### 4.4 ExploitState (task-scoped handoff without session dependency)

```python
@dataclass
class ExploitState:
    task_id: str
    target: str
    port: int | None
    endpoints: list[dict]       # {method, path, param_names, status, evidence_hash}
    credentials: list[dict]     # {kind, name, preview<=24, sha256, evidence_hash, location}
    artifacts: list[dict]       # {url|path, type, sha256, evidence_hash, extracted}
    candidate_flags: list[dict] # {sha256, preview, finding_id, verified}
    tried_actions: list[str]    # fingerprint hashes, capped 40
    open_leads: list[str]       # capped 20, generic text only
    last_progress: str
    def to_params(self) -> dict[str, Any]: ...   # JSON ≤4 KB, injected into intent.params
    def to_prompt_text(self) -> str: ...         # ≤2 KB planner summary
```

- Built by `ExploitStateBuilder.build(store, graph, evidence, ledger, task_id)`; refreshed on every planner wakeup and every worker post-step.
- **Secrets**: digest stores only `preview` (≤24 chars) + `sha256` + `evidence_hash`; concrete values needed to build chain requests live only inside `ExploitChain.steps[*].params` (the same place that already carries cookies/keys into `ActionProposal` + evidence today). Audit events never include raw secrets; `flag_ledger_snapshot`/`exploit_track` events log hashes/previews only. Follow-up (not this task): encrypted evidence at rest.
- Injected into `intent.payload.params`: `{"exploit_state": state.to_params(), "exploit_chain": {...}, "next_actions": [...]}`. `HarnessContext.params` and the Pi bridge prompt `intent.params` see it with **no `harnesses/base.py` change**; `intent.summary` additionally carries a short human-readable chain directive (first 3 steps) because all harness prompts render `intent.summary`.

### 4.5 Track lifecycle and multi-flag independence

No new DB table. Tracks are encoded in existing `planner_todos`:

```json
{
  "title": "[chain:file_read] read flag candidate via observed file-read endpoint",
  "description": "Derived from verified finding <id>; generic chain, no challenge payloads.",
  "intent_template": {
    "action_kind": "exposure_validation",
    "target": "<in-scope host>",
    "port": 80,
    "exploit_track": {
      "track_key": "file_read:<12-hex>",
      "kind": "file_read",
      "source_finding_id": "fnd_...",
      "step": 1,
      "steps_total": 3,
      "attempts": 0,
      "flags_seen": 0
    },
    "next_actions": [ {"tool_name": "http_probe", "params": {…}, "...": "…"} ]
  }
}
```

- State mapping: `planner_todos.status` stays the existing enum (`pending|dispatched|done|failed`); track sub-state is in `intent_template.exploit_track` (`step`, `attempts`, `last_result`, `flags_seen`), updated by `TrackPlanner.reconcile()` from dispatched intent nodes + `actions` rows (no schema change).
- `TrackPlanner.reconcile(task_id, groups, ledger, budget)`:
  1. count track outcomes: `YIELDED_FLAG` (a verified candidate flag appeared in the track's intent evidence/descendants), `PROGRESSED` (new fact/endpoint/credential since dispatch), `STALLED` (≥3 steps with no new fact and no flag), `EXHAUSTED` (steps_total reached or each step attempted ≥2×).
  2. rebalance to `max_open_tracks = min(4, 2 * max(1, ledger.open_slots))`; prefer distinct `kind`s; keep highest priority groups; drop low priority when `budget.can_continue` headroom < 10 actions.
  3. after a flag is accepted (driver round), ledger.open_slots shrinks; tracks that already yielded a flag get `flags_seen>=1` and are only continued if they target remaining slots/are the cheapest path (partial progress accepted; tracks are not 1:1 with slots because the platform does not reveal slot→path until `matched_flag_index`; slot mapping is derived post-acceptance).
  4. independence: no two active tracks share `dedup_key` or the same probe fingerprint; at most 1 `SURFACE_DISCOVERY` track; a stalled track switches to a different kind before re-trying endpoints.
- “Continue after one flag”: `ledger.remaining` only decreases when the driver submits accepted flags after a run; within a run `pending_candidates` absorbs verified flags, and the planner keeps working on `open_slots`. The single-flag early-delivery shortcut is disabled whenever `required_count > 1` or `remaining > 0`.

---

## 5. Runtime integration (exact edits)

### 5.1 `PlannerAgent.wakeup_and_plan` (agents.py, ~+140/−25)

Ordered algorithm (replace/extend the current body after `task/scope` load):

1. Build `ledger = FlagLedger.load(store=self.store, control=self.control_plane, exploration=self.exploration_graph, task_id=task_id, evidence_store=self.evidence_store, config=self.flag_config)`; `budget_ok, budget_reason = self.flag_budget_can_continue(task_id)`. `self.evidence_store` is the new optional `PlannerAgent(..., evidence_store=None)` kwarg; when None the loader lazily resolves `store.db_path.parent/"evidence"` (§4.1 B1).
2. Build `groups = self.finding_aggregator.aggregate(task_id)` and `state = ExploitStateBuilder.build(store, graph, self.evidence_store, ledger, task_id)`; `tracks = TrackPlanner.reconcile(...)`.
3. **Early delivery:** replace both shortcuts with ledger-aware conditions:
   - CTF: `if is_ctf_task and ledger.satisfied and not hints: mark pending todos SKIPPED; audit planner_ctf_flag_objective_satisfied_early_delivery; return []`.
   - Keep the existing multi-stage guard (`internal_hosts_referenced`/`repo_leak_found`/pending todos) but additionally require `ledger.satisfied`; for non-CTF tasks behavior is byte-for-byte preserved (regression `test_planner_early_delivery.py` must stay green).
4. Collect `ready_todos` exactly as today (deps/facts, relaxation, dynamic deep-verification synthesis).
5. **Flag-aware synthesis** (new, before the zero-intent return):
   ```python
   if ledger.should_plan(budget_ok) and len([t for t in todos if chain_title(t)]) < config.max_open_tracks:
       chains = self.exploit_policy.select_chains(groups, state, ledger, k=config.max_chain_tracks_per_round)
       if not chains:
           chains = self.exploit_policy.artifact_leads(store, task_id, state)   # archive/db actions rows
       if not chains:
           chains = [self.exploit_policy.surface_discovery_chain(task, state)]
       for chain in chains: self._persist_chain_todo(task_id, chain)  # dedup by track_key
       self.store.record_audit(... "flag_plan_synthesized", payload={ledger counts, kinds, budget headroom})
   ```
   `should_plan` is false when `open_slots == 0` (all remaining flags already have verified candidates) or budget is exhausted, so no wasted synthesis. `_persist_chain_todo` is idempotent (`SELECT ... WHERE title LIKE '[chain:<kind>]%'` + track_key in `intent_template_json`); it appends to `ready_todos` to dispatch this same round.
6. Build the planner LLM payload (base payload unchanged + additions):
   ```python
   {
     "distilled_graph": distilled, "ready_todos": ready_todos, "human_hints": hints,
     "coverage": {...}, "transfer_briefs": briefs,
     "flag_objective": ledger.to_prompt_dict(),   # required/accepted/remaining/open_slots/
                                                  # candidates/rejected_candidates previews
     "exploit_chains": [chain.to_prompt_dict() for chain in selected],
     "exploit_state": state.to_prompt_text(),
     "tried_actions": state.tried_actions_preview(),
     "progress_policy": {
        "rule": "continue until every remaining flag has a verified candidate or budget is exhausted; "
                "never return [] while open_slots > 0; never re-propose platform-rejected flags",
        "open_slots": ledger.open_slots, "remaining_flags": ledger.remaining,
        "budget": budget_snapshot.to_dict() if available else {"reason": budget_reason}
     }
   }
   ```
   Wrap the LLM call in `try/except` for `BudgetExhaustedError` (budget contract §12): on exhaustion audit `flag_plan_llm_budget_exhausted` and return [] without synthesizing more tracks (budget gate decides PAUSED).
7. Normalize intents (existing code) plus: attach `exploit_chain`/`next_actions`/`exploit_state` to `spec["params"]` for intents linked to chain todos; set `spec["summary"]` to include the first 3 chain steps (rendered by all harness prompts); order chain intents first, then generic; cap 2 intents/round (existing). **Chain-intent exemption:** the existing `planner_hallucinated_flag_verification_suppressed` guard (`agents.py:729-747`) suppresses any intent whose title/summary matches `(?:captur|extract|verif)[^.]{0,50}flag|flag[^.]{0,50}(?:verif|captur)` when no candidate flag exists. Chain intents legitimately mention recovering/verifying flag candidates, so the guard must skip an intent when it is linked to a `[chain:*]` todo or `spec["params"].get("exploit_chain")` is set; the guard still applies to plain generic intents (test #36). Chain titles also prefer neutral verbs ("recover/read/handle flag candidate") where practical.
8. **Zero-intent guard:** replace the final `return []` path:
   ```python
   if ledger.needs_more_work(budget_ok) and ledger.open_slots == 0:
       # all remaining flags already have verified candidates pending platform submission
       for pt in pending_todos: self.mark_todo_status(pt["todo_id"], TodoStatus.SKIPPED)
       self.store.record_audit(... "flag_plan_waiting_for_submission",
           payload={"remaining": ledger.remaining, "pending": ledger.pending_candidates})
       return []                                  # orchestrator finalizes PAUSED pending_submission
   if not created_intents and ledger.should_plan(budget_ok):
       # deterministic last resort: top chain even if LLM produced nothing
       chain = self.exploit_policy.deterministic_chain(groups, state, ledger)
       if chain: created_intents = self._dispatch_single_chain_intent(task_id, chain)
       self.store.record_audit(... "flag_plan_zero_intent_fallback", payload={...})
   if not created_intents and ledger.should_plan(budget_ok):
       # no leads at all: bounded deep discovery is still better than silently stopping
       created_intents = self._dispatch_single_chain_intent(task_id, policy.surface_discovery_chain(task, state))
   ```
   Only when `ledger.satisfied`, `ledger.open_slots == 0` (pending submission), or `not budget_ok` may the planner return zero intents for a CTF task. Rejected platform flags are never re-proposed (`open_slots` re-opens, new candidates required).

Also add a small `FlagPlannerConfig` dataclass (in `flag_policy.py`, defaults): `max_chain_tracks_per_round=2, max_open_tracks=4, max_actions_per_track=6, max_candidate_flag_paths=8, max_evidence_scan_bytes=2_000_000, min_actions_reserve=10, enable_flag_gate=True, include_candidate_findings=False`.

### 5.2 `WorkerAgent.execute_intent` (agents.py, ~+35)

After the harness returns and the fallback decision is made:

```python
merge = self.finding_aggregator.observe_new(task_id, h_res.finding_ids, actor=wid)
if merge["merged"]:
    self.store.record_audit(task_id=task_id, actor=wid,
        event_type="finding_duplicate_merged_worker", payload=merge)
```
plus after intent status update, audit `exploit_track_progress` when `intent.payload.params.exploit_chain` exists (`track_key`, `step`, new fact count, flags found, duration). No change to harness selection, scope, or broker call path. Worker keeps returning only real (non-cancelled) finding ids to the orchestrator to avoid duplicate verifier calls.

### 5.3 `Orchestrator.run_task` (OWNED BY BUDGET STREAM; flag stream defines the interface)

Per final lead coordination (2026-12-04), `xterfusion/runtime/orchestrator.py` is **not in flag task-7 scope**. The budget stream (`task-6`) owns the finalize hook and PAUSED-on-exhaustion behavior; the flag stream only provides the gate class and helper below. This keeps one owner per file.

**Contract flag stream provides** (implemented in `flag_policy.py`, consumed by budget's hook; chosen contract = **option (a)** from review B2 — plan 01's hook stays `Callable[[str], tuple[bool, str]]`, no plan-01 change):

```python
class FlagObjectiveGate:
    def __init__(self, store, control, exploration, budget_manager=None,
                 evidence_store=None, config=None): ...
    def evaluate(self, task_id: str) -> tuple[bool, str]:
        """(allowed, reason) — read-only, no LLM/action consumption:
        - (True, "")                                    objective satisfied (or non-CTF legacy task)
        - (False, "budget_exhausted_<dim>")             budget can_continue() said no (reason verbatim)
        - (False, "flag_objective_incomplete;pending_submission;remaining=x/y")
        - (False, "flag_objective_incomplete;remaining=x/y")   flag-gap (candidates still missing)
        The gate deliberately does NOT emit ";rounds_exhausted" or ";no_progress": the
        Orchestrator owns round/zero-progress counters and appends those suffixes when it pauses
        (hook signature stays task_id-only). Emits `flag_objective_gate_snapshot` on count changes.
        `evidence_store=None` → lazy `EvidenceStore(store, store.db_path.parent/"evidence")` (§4.1 B1).
        """
```

**Expected budget-stream finalize hook** (agreed in `01_budget_reliability.md` §4.5/§14.1; budget stream implements, flag stream must not edit):

1. `Orchestrator.__init__` gains optional `objective_gate: Callable[[str], tuple[bool, str]] | None = None` (default None → lazy import `xterfusion.runtime.flag_policy.FlagObjectiveGate`; `try/except ImportError` → legacy behavior). The contract is unchanged from plan 01 — no `OrchestratorStopContext` extension.
2. Finalize block: if the task is still `RUNNING`, call the gate.
   - `(True, "")` → `set_task_status(COMPLETED, reason="flag_objective_satisfied" if ctf else "All actionable intents settled.")`, keep transfer brief.
   - `(False, reason)` → `set_task_status(PAUSED, reason=reason)`, skip transfer brief; append audit `task_completion_gated_flags_remaining` with `{reason, ledger}` when the reason is a flag-gap, or rely on budget's `budget_exhausted` audit when the reason is `budget_exhausted_*`.
   - The orchestrator **may append** `;rounds_exhausted` or `;no_progress` to a flag-gap reason using its own `rounds_executed` / `zero_intent_wakeups` counters (e.g. `flag_objective_incomplete;remaining=x/y;rounds_exhausted`); this suffix is orchestrator-owned and never produced by the gate. Tests assert the gate's base reason and the budget hook's suffix separately.
3. Budget-exhaustion reason precedence is budget stream's contract I5: `PAUSED` reason must stay exactly `budget_exhausted_<dimension>` (e.g. `budget_exhausted_actions`), not a flag-wrapped string.
4. Optional (request to budget stream, non-blocking): change the zero-intent break from 1 to 2 consecutive rounds and/or call a planner-side `flag_stalled_wakeup` fallback. The planner-side zero-intent guard (§5.1 step 8) already prevents zero intents while `open_slots > 0`, so this is defense-in-depth for the no-leads case.
5. `PAUSED` is safe: `run_task` resets `PAUSED→RUNNING` on entry, so the driver's continuation loop still works; `broker` blocks new actions while paused; WebUI auto-resume only triggers for stage-gate todos (`web/server.py:1604`), which CTF tasks do not have. The driver treats `status=PAUSED` + `stop_reason=budget_exhausted_*` as a normal partial result (budget plan §14.1).

**Flag stream also provides** the public driver integration helper (platform stream `task-9` calls it after submissions — **owner-agreed cross-stream action, resolved by reviewer; not optional**):

```python
def finalize_task_flag_status(
    store, control, exploration, task_id: str, evidence_store=None
) -> str:
    """After platform submissions: COMPLETED flag_objective_satisfied when the ledger is
    satisfied, else PAUSED with flag_objective_incomplete;pending_submission... .
    Returns the applied status value ("completed" | "paused"). Idempotent; audited as
    flag_objective_finalized. evidence_store is optional: the completion decision uses only
    ctf_meta + ctf_flag_submissions (raw-evidence candidate scan is not required)."""
```

**Agreed platform call contract (plan 04 B2 / task-9):** in `tsecbench_driver.py::_process_challenge`, after the final `_submit_candidates`/`_update_ctf_meta` (and before/inside the `finally` cleanup), add a guarded import/call:

```python
try:
    from xterfusion.runtime.flag_policy import finalize_task_flag_status
    if task_id:
        finalize_task_flag_status(self.app.store, self.app.control, self.app.exploration, task_id)
except ImportError:          # flag policy not installed/disabled → legacy status untouched
    pass
```

`evidence_store` is not required for the 4-arg call (completion uses `ctf_meta` + `ctf_flag_submissions`); platform may pass `self.app.evidence` as the optional 5th argument if it wants candidate-based `pending_submission` classification, but must not depend on it. Required because with the new gate no solved CTF task becomes `COMPLETED` inside `run_task` (submission happens after the run). This is the single driver-facing integration point; plan 04/task-9 acceptance includes it and the matching fake-platform test (one new-file test asserting local task `COMPLETED flag_objective_satisfied` after submission + idempotence).

### 5.4 `ContextGovernor.distill_graph_for_planner` (context.py, ~+70)

- Do not let raw finding duplication reach the planner: in `distill_graph_for_planner`, findings are grouped with `FindingAggregator` (injected or lazily imported) and distilled to one entry per group:
  ```python
  {"node_type": "finding_group", "title": group.title, "summary": group.summary[:240],
   "status": "verified" if group.verified else "candidate",
   "exploit_kind": group.kind.value, "next_actions": [...≤3 generic hints...],
   "member_count": group.occurrences, "priority": group.priority}
  ```
  Facts/goals/intents distillation unchanged (planner todo logic depends on `fact_tags`).
- Add `distill_exploit_state(task_id) -> str` (used by planner payload) and keep `compress_cold_nodes` from touching findings (it already only compresses FACT nodes).
- Cap: ≤30 finding groups, ≤8 chain hints per group to bound prompt size (the real prompt budget is enforced by the harness stream).

### 5.5 CTF driver integration (platform stream only; flag stream does not edit `tsecbench_driver.py`)

Core flag awareness needs **zero driver changes** because `ctf_meta.flag_count/correct_flag_count` and `ctf_flag_submissions` are already persisted. Per `04_platform_observability.md` §9: the driver remains the **scoring authority** (platform `is_completed`/`correct_flag_count`/`awarded_score`), the flag ledger is the **planning authority**, and the flag stream must not modify `tsecbench_driver.py`. The following are **recommendations for the platform stream** (`task-9`), except item 5 which is an **owner-agreed required cross-stream action**; the flag stream consumes only `ctf_meta`, findings, and `ctf_flag_submissions`:

1. `_update_ctf_meta` also writes `remaining_flags`, `flag_slots` (derive with `FlagLedger.load`), and `flag_candidates` previews so reports/steer text are data-driven.
2. `_continue_for_flags` steer text: remove the fixed `/api`, `/flag` path list (a residual challenge hint), use `remaining_flags`, accepted previews, and the top `open_slots` chain kinds from the latest `flag_ledger_snapshot`/`flag_plan_synthesized` audit rows.
3. Report: platform owns the driver report and the `metrics.*` namespace; flag stream owns the `flags.*` namespace per `04_platform_observability.md`. Recommended data source: `flags.remaining`, `flags.candidates` (previews), `flags.accepted_previews`, `flags.tracks` (kinds/counts), `flags.budget_stop_reason`, all derived from `ctf_meta`, `ctf_flag_submissions`, and the `flag_ledger_snapshot`/`flag_plan_synthesized` audit events (never raw flag values).
4. Continuation fuel: same-task budget continuation must not silently bypass caps. Per budget-agent contract, the platform stream calls `BudgetLedger.grant_extension(task_id, actions=…, wall_sec=…, reason="tsecbench_continuation_round", actor="tsecbench_driver")` (audited, capped) when it wants extra rounds; otherwise the flag planner correctly stops at `PAUSED budget_exhausted_*`. This plan does not assume extension exists, and `04_platform_observability.md` does not yet include it (open question Q3).
5. **Agreed platform action (Q6 resolved by reviewer, plan 04 B2): required for solved-task status.** In `_process_challenge`, after the final `_submit_candidates`/`_update_ctf_meta`, call the guarded helper exactly as specified in §5.3:
   ```python
   try:
       from xterfusion.runtime.flag_policy import finalize_task_flag_status
       if task_id:
           finalize_task_flag_status(self.app.store, self.app.control, self.app.exploration, task_id)
   except ImportError:  # flag policy absent/disabled → legacy behavior
       pass
   ```
   With the new gate, `run_task` finalizes a 1-flag challenge as `PAUSED pending_submission` because the verified candidate is submitted by the driver after the run; the finalizer flips it to `COMPLETED flag_objective_satisfied` when the platform accepted all flags, or leaves `PAUSED` with remaining counts for continuation. `task-9` acceptance and the plan-04 fake-platform test include this call; there is no "accept PAUSED locally" alternative.

### 5.6 Interactions with `native.py`/`external.py` (no edits in this task)

- Auto-flag findings are already created by `native.py`/`external.py` when tool stdout matches `flag_regex`; the new tools' stdout carries a `flags_matched` list, so the same path covers artifact/DB/archive flags. The chain policy also reads `flags_matched`/stdout text and can create a candidate finding with `verification_probe` = the chain step, so `IndependentVerifier` can re-probe.
- Chain instructions ride in `intent.params` (bridge prompt includes `intent.params`) and `intent.summary` (all prompts render it). If review wants stronger compliance, a 3-line generic rule can later be added to `build_harness_bridge_prompt` ("if intent.params.next_actions present, execute those before inventing new probes; if a finding exposes file read, read flag files and scan output") — optional, not required. **`harnesses/base.py`/`external.py` are owned by the tooling stream after the budget stream (final lead coordination); flag stream does not edit them.**

---

## 6. Completion semantics

Per-task state machine (CTF tasks):

```
RUNNING ──(ledger.satisfied)──────────────────────────────► COMPLETED  reason=flag_objective_satisfied
   │
   ├──(budget.can_continue=False)──► PAUSED reason=budget_exhausted_<dim>   (exhaust_reason verbatim, budget contract I5)
   │                                   audit task_completion_gated_flags_remaining (payload includes flag_objective_incomplete + ledger)
   │                                   audit budget_exhausted (owned by budget stream, once per task+dimension)
   ├──(open_slots==0, verified candidates pending driver submission)──► PAUSED reason=flag_objective_incomplete;pending_submission;remaining=x/y
   │                                   audit flag_plan_waiting_for_submission
   ├──(rounds exhausted, flags remain, budget ok)──► PAUSED reason=flag_objective_incomplete;remaining=x/y
   │                                   [Orchestrator appends ";rounds_exhausted" from its counter]
   └──(zero-progress rounds, flags remain, budget ok)──► PAUSED reason=flag_objective_incomplete;remaining=x/y
                                       [Orchestrator appends ";no_progress" from its counter]

After the run (driver submission step, platform stream):
  ctf_flag_submissions accepted + platform says completed
      ──► flag_policy.finalize_task_flag_status(...) ──► COMPLETED flag_objective_satisfied
  accepted but flags remain / rejected candidate re-opens slots
      ──► stays PAUSED (or next continuation round resets RUNNING) for more finding
```

| Situation | Current behavior | New behavior |
|---|---|---|
| 4 flags, 0 accepted, budget left | `COMPLETED` / “settled” | continue tracks; if rounds/loop stop → `PAUSED flag_objective_incomplete…` |
| 4 flags, 1 accepted, budget left | `COMPLETED` / “settled” | continue; `remaining=3` visible to planner |
| 4 flags, 4 accepted | `COMPLETED` | `COMPLETED flag_objective_satisfied` |
| 1 flag, 1 verified candidate pending submission | `COMPLETED` before submission | `PAUSED pending_submission` inside the run, then `COMPLETED` via `finalize_task_flag_status` after the driver's accepted submission |
| candidate flag rejected by platform | finding stays in graph and masks progress | only `ctf_flag_submissions.status='rejected'` moves it to `rejected_candidates` and re-opens the slot; `error_validation`/`error_state`/`unknown_transport` rows are ignored; a later accepted/duplicate row for the same sha removes it from rejected and counts once |
| 4 flags, budget exhausted | `COMPLETED` / “settled” (+denied actions) | `PAUSED budget_exhausted_actions` (stop_reason = exhaust_reason) |
| non-CTF task | `COMPLETED` | unchanged |
| CTF, no `flag_count` in meta | n/a (not handled) | treat as 1 (at-least-one), so completion still requires a flag or explicit budget stop |

Driver report semantics (`_continue_for_flags`) are unchanged: it keeps looping while `correct_flag_count < flag_count` and the platform says not completed; the local `PAUSED` state is reset to `RUNNING` by the next `run_task` call.

---

## 7. Session scope / exploit-state handoff

- Recommendation to budget stream (adopted in their message): `HarnessConfig.session_mode = "task"` for tasks with `ctf_meta.flag_count > 1` (multi-flag TSecBench), else keep `"intent"`. Rationale: multi-stage web chains benefit from remembered cookies/authenticated state/previous probes across intents; per-intent sessions re-auth and re-discover.
- Correctness does **not** depend on it: `ExploitState` is an explicit, serializable digest carried in `intent.params` (and summarized in `intent.summary`), so the planner/worker/chain policy work identically with stateless harnesses (native, DSH fallback, `session_mode="stateless"`). Session is an optimization only; if the budget stream rolls it out via flag, it can be enabled/rolled back independently.
- Session isolation: digest is task-scoped (no cross-task identifiers); chain params carry only that task's in-scope host/port; no secrets in `intent.summary`; `ExploitState` in params uses hashes/previews except the transient request values needed for the exact next action.
- Coordination item: budget stream owns `session_mode` selection and `HarnessContext` budget injection; this plan consumes `session_turn` only as an opaque counter (no assumption about delta-prompt format).

---

## 8. Files, interfaces, and implementation order

| File | Change | Est. |
|---|---|---|
| `xterfusion/runtime/flag_policy.py` **(new)** | `FlagSlotStatus/FlagSlot/FlagCandidate/FlagObjective/FlagLedger` (evidence-store-aware `load`), `FindingGroup/FindingAggregator`, `ExploitKind/ExploitAction/ExploitChain/ExploitChainPolicy`, `ExploitState/ExploitStateBuilder`, `TrackPlanner`, `FlagObjectiveGate` (evidence-store-aware, base-reason contract), `FlagPlannerConfig`, `finalize_task_flag_status(store, control, exploration, task_id, evidence_store=None)`, generic catalogs | +640 |
| `xterfusion/runtime/agents.py` | `PlannerAgent`: ledger/completion/early-delivery, chain synthesis, payload additions, zero-intent guard, `_persist_chain_todo`, `_dispatch_single_chain_intent`, `flag_stalled_wakeup`; constructor optional `flag_policy`/`finding_aggregator`/`evidence_store` (evidence store forwarded to ledger/gate; default None → lazy sibling store); `WorkerAgent`: aggregator observe + track audit. *(Budget stream also edits this file in `task-6`; sequential, rebase on top.)* | +160/−30 |
| `xterfusion/runtime/orchestrator.py` | **not touched by flag stream** — budget stream (`task-6`) owns the finalize hook / `objective_gate` / PAUSED-on-exhaustion; flag stream only defines `FlagObjectiveGate` + `finalize_task_flag_status` consumed by it (§5.3) | 0 for task-7 |
| `xterfusion/runtime/context.py` | finding-group distillation + `distill_exploit_state` | +70/−10 |
| `tests/test_verifier_and_runtime.py` | new `FlagLedgerTests`, `ExploitChainPolicyTests`, `FindingAggregatorTests`, `FlagAwarePlannerTests`, `FlagCompletionGateTests` (see §9); shared sequentially with budget stream's tests | +420 |
| `tests/test_tsecbench_driver.py` | `FakeTSecBenchApi` multi-flag support (`flags` list + matched index) and two E2E tests; no production driver edit (lead coordination: flag stream owns this test file; platform stream keeps its tests in a new file) | +150 |
| `xterfusion/ctf/tsecbench_driver.py` | **not touched by flag stream** (platform stream owns driver/report; `04_platform_observability.md` §9: flag ledger is planning authority, platform is scoring authority) — driver recommendations are in §5.5 only | 0 |
| `xterfusion/harnesses/base.py`, `external.py` | **not touched by flag stream** — tooling stream owns them after the budget stream (final lead coordination); chain data needs no schema change (`intent.params`/`intent.summary`) | 0 |

Implementation order (after `task-5` review and budget stream `task-6` lands first per dependency task-7):

1. `flag_policy.py` pure logic + tests (ledger, chain policy, aggregator, gate, finalizer) — no integration edits; risk-free, unblocks review.
2. `agents.py` planner integration (ledger, synthesis, early-delivery, zero-intent guard) + planner tests, rebased on budget stream's `agents.py` changes.
3. `context.py` distillation + aggregator wiring; `WorkerAgent` dedup.
4. Wire/verify budget stream's `objective_gate` hook against `FlagObjectiveGate` (owned by budget; flag stream runs the completion-gate tests and adjusts its gate return semantics only).
5. `flag_policy.finalize_task_flag_status(...)` + unit tests; platform stream (`task-9`) applies the agreed guarded 4-arg call site in `_process_challenge` after submissions (solved-task status; §5.3/§5.5).
6. `tests/test_tsecbench_driver.py` multi-flag E2E (orchestrator hook + one E2E as lead requested).
7. Full suite + focused regression runs; update this plan with implementation notes if plan-approved.

Rollout flags: `FlagPlannerConfig.enable_flag_gate` (default True), `include_candidate_findings` (default False), `max_chain_tracks_per_round`/`max_open_tracks` env/CLI-overridable via existing config plumbing if available (otherwise constructor config only). The gate can be disabled (`objective_gate` None + `enable_flag_gate=False`) to restore the old COMPLETED behavior for a rollback without reverting code.

---

## 9. Tests

Runner: `python3 -m unittest discover -s tests -v` (repo convention; current baseline 106 tests, 105 pass, 1 pre-existing proxy failure — do not “fix” that failure). New tests must be offline, deterministic, no network.

### 9.1 Unit — ledger (new class in `tests/test_verifier_and_runtime.py`)

1. `test_flag_ledger_reads_required_from_ctf_meta`: `flag_count=4, correct=0` → `required=4, accepted=0, remaining=4, open_slots=4, satisfied=False`.
2. `test_flag_ledger_treats_missing_flag_count_as_one`: CTF task without `flag_count` → required 1; non-CTF task → `is_ctf=False, satisfied=True, required=0`.
3. `test_flag_ledger_marks_slots_from_submission_matched_index`: insert `ctf_flag_submissions` rows (accepted, `matched_flag_index=2`, `flag_sha256`) → slot 2 `ACCEPTED`; `remaining=3`; duplicate status also counts.
4. `test_flag_ledger_reconciles_stale_correct_flag_count` (`ctf_meta.correct_flag_count=2`, one submission row → accepted=2).
5. `test_flag_ledger_candidate_flags_from_verified_findings_and_evidence`: seed verified finding payload `captured_flag` + one flag present only in evidence text; candidates deduped by sha256; `pending_candidates` correct; candidate findings do not count by default.
6. `test_flag_ledger_platform_completed_overrides_local_counts`: `tsecbench.platform_completed=True` → satisfied even with local count mismatch.
7. `test_flag_ledger_rejected_candidate_reopens_slot`: verified finding flag `flag{guess}` + `ctf_flag_submissions` row `status='rejected'` same sha → flag lands in `rejected_candidates`, `open_slots` becomes 1, `to_prompt_dict()` exposes it for avoidance.
8. `test_flag_ledger_ignores_non_rejected_error_rows`: rows with `error_validation`/`error_state`/`unknown_transport` for the same sha do **not** populate `rejected_candidates`, do not re-open slots, and do not mask the candidate.
9. `test_flag_ledger_accepted_wins_over_earlier_rejected_same_sha`: rejected then accepted/duplicate rows for the same sha → hash removed from `rejected_candidates`, counted exactly once in `accepted_sha256`.
10. `test_flag_ledger_evidence_store_optional_and_lazy`: with explicit `EvidenceStore` the evidence-only flag is found; with `evidence_store=None` and no sibling evidence dir, load succeeds, `evidence_store_available=False`, payload candidates still work (no crash).

### 9.2 Unit — chain policy (generic, no challenge literals)

7. `test_exploit_chain_file_read_reuses_observed_probe_and_flag_candidates`: seed finding shaped like a real LFI (title “Arbitrary file read via parameter”, `verification_probe` with method/path + file param, marker `root:x:`); assert steps: first action `http_probe`/`artifact_fetch` target = probe target, path/param substituted with a candidate flag path, `expected_signal=flag_regex`; assert candidate paths include description-derived token when the objective text contains one.
8. `test_exploit_chain_sqli_auth_bypass_then_dump`.
9. `test_exploit_chain_archive_lead_from_actions`: only an action row for a `.zip` URL (no finding) → `artifact_leads()` yields ARCHIVE chain with `artifact_fetch`/`archive_extract`.
10. `test_exploit_chain_leaked_key_replays_protected_api`: finding payload with leaked key + evidence marker `Invalid API Key` → `credential_reuse` steps with header/bearer/query placements, secret fingerprint only in digest.
11. `test_exploit_chain_db_artifact_queries_first`: finding with SQLite marker → `sqlite_query` tables→rows steps, bounded.
12. `test_exploit_chain_hash_crack_and_reuse`: `$2y$` hash finding → `hash_crack` then login step; no repeat of same wordlist on second reconcile.
13. `test_exploit_chain_upload_execute_include`: upload finding → `upload_exec` with `sandbox_write_script` prerequisite and invoke step.
14. `test_exploit_chain_selection_prefers_distinct_kinds_and_verified`: 3 groups (2 file-read dupes + 1 hash) → 2 tracks, distinct kinds, verified first.
15. `test_exploit_policy_has_no_challenge_specific_literals`: load `xterfusion/runtime/flag_policy.py` source + catalog values; assert none of the banned tokens appear (task codes `a-06`, `a-08`, `a-09`, `b-01`, `b-02`, `b-03`; URLs/paths `/preview?file=`, `download.php`, `backup.zip`, `api.php`; secret `docplatform_service_key`; IP `10.0.164`). (Generic tokens like `flag.txt` are allowed and listed explicitly as acceptable.)

### 9.3 Unit — dedup / priority / state

16. `test_finding_dedup_merges_three_file_read_variants`: seed 3 findings from the recorded a-06 shapes → 1 canonical + 2 `duplicate_of` edges, candidates cancelled with audit `finding_duplicate_merged`; verification count for duplicate is 0 afterwards.
17. `test_finding_dedup_keeps_distinct_kinds`: file-read + api-key + hash remain 3 groups.
18. `test_finding_priority_deterministic_and_skips_attempted`: priorities ordered; group with 2 prior identical action fingerprints is skipped/deprioritized.
19. `test_track_stall_marks_stalled_and_switches_kind`: 3 no-progress steps → `stalled=True`, next selection uses a different kind.
20. `test_exploit_state_digest_has_refs_not_raw_secrets`: builder redacts secret values to preview/sha256/evidence refs; `to_params()` ≤4 KB.
21. `test_planner_intent_params_carry_chain_and_state`: after synthesis+dispatch, intent node payload params contain `exploit_track`, `next_actions`, `exploit_state`; summary contains first chain step (for external harness visibility).

### 9.4 Unit — planner/completion gate

Completion-gate tests construct `FlagObjectiveGate` directly and assert `evaluate()`; once budget stream's `objective_gate` hook lands (task-6), the same fixtures run through `Orchestrator.run_task` to verify end-to-end finalize without flag stream editing `orchestrator.py`.

22. `test_planner_does_not_early_deliver_when_flags_remain`: CTF task `flag_count=4`, one verified finding with `captured_flag` → pending todo dispatched, no `planner_ctf_flag_verified_early_delivery`, audit `flag_plan_synthesized` present.
23. `test_planner_continues_after_one_flag_accepted`: accepted=1/4, budget ok → wakeup returns intents (non-empty), remaining=3 in `flag_objective`.
24. `test_planner_never_returns_zero_intents_while_flags_remain_and_budget_available`: LLM stub returns `{"intents": []}` → deterministic chain dispatch; audit `flag_plan_zero_intent_fallback`.
25. `test_planner_stops_chain_synthesis_when_budget_exhausted`: budget adapter `(False, "budget_exhausted_actions")` → no new chain todos, audit `flag_plan_budget_stop`.
26. `test_planner_waits_for_submission_when_all_candidates_found`: CTF 2 flags, 0 accepted, 2 verified candidate flags, budget ok → wakeup returns [] with audit `flag_plan_waiting_for_submission` (no wasted exploration), `needs_more_work=True`, `open_slots=0`.
27. `test_planner_reopens_search_after_rejected_candidate`: candidate flag has rejected submission row → planner does not return [] and does not re-propose the rejected flag; audit `flag_plan_synthesized`.
28. `test_completion_gate_pauses_task_with_flags_remaining`: `FlagObjectiveGate.evaluate` on CTF task 0/4 with budget ok → `(False, reason)` with reason exactly `flag_objective_incomplete;remaining=4/4` (no orchestrator suffixes); after budget hook lands, `orchestrator.run_task` yields status `PAUSED` and may append `;rounds_exhausted`/`;no_progress` itself; audit `task_completion_gated_flags_remaining`, stop_reason != “All actionable intents settled.”.
29. `test_completion_gate_pending_submission_reason`: CTF 1 flag, verified candidate pending → `(False, "flag_objective_incomplete;pending_submission;remaining=1/1")`.
30. `test_completion_gate_allows_completion_when_all_flags_accepted`: 4/4 → `(True, "")`; through the budget hook → `COMPLETED`, reason `flag_objective_satisfied`.
31. `test_completion_gate_pauses_with_budget_reason_when_budget_exhausted`: adapter false → `(False, "budget_exhausted_actions")` exactly, no flag-wrapping.
32. `test_completion_gate_unchanged_for_non_ctf_task`: `(True, "")` and legacy “All actionable intents settled.” through the budget hook.
33. `test_finalize_task_flag_status_completes_after_platform_acceptance`: `PAUSED pending_submission` task + accepted `ctf_flag_submissions` rows for all required flags → 4-arg helper returns `completed`, sets `COMPLETED flag_objective_satisfied`, audit `flag_objective_finalized`; idempotent second call; optional `evidence_store=` 5th arg accepted.
34. `test_finalize_task_flag_status_keeps_paused_when_flags_remain`: accepted 1/4 → helper sets/keeps `PAUSED flag_objective_incomplete;remaining=3/4…` without requiring raw evidence.
35. `test_worker_merges_duplicate_findings_from_harness_result`: fake harness returns 3 duplicate finding ids → 1 canonical, 2 cancelled, worker audit.
36. `test_chain_intent_not_suppressed_by_hallucinated_flag_guard`: with no candidate flag yet, dispatch a `[chain:file_read]` todo whose title/summary contains “extract/verify … flag”; assert the existing `planner_hallucinated_flag_verification_suppressed` regex does **not** drop it (chain intents are exempt: pass `spec.params.exploit_chain` / chain-prefixed title) while a plain non-chain hallucinated “verify flag” intent is still suppressed.

### 9.5 Regression fixtures (recorded evidence, sanitized)

- Inline constants `RECORDED_FINDINGS` derived from `state.sqlite` rows for a-06 (file-read + API key), a-08 (mass-assignment read + SQLite lead), a-09 (hash + IDOR), b-01 (backup.zip action, LFI marker), b-02 (SQLi candidate). Use only title/summary/`expected_substring`/probe shape; replace any real flag with `flag{redacted_fixture}` and never store accepted benchmark flags. These fixtures are **synthetic policy-plumbing tests**, not evidence of solve rate (§1.6).
- `test_recorded_run_a06_chain_reaches_flag_candidate`: run aggregator+policy against the recorded a-06 fixture; assert chain selects file-read + credential tracks, file-read steps target candidate flag paths, and `FlagLedger` reports candidate after a simulated `flags_matched` result (no real network). The test asserts **proposal quality/plumbing**, not that the live challenge is solved.

### 9.6 Multi-flag E2E — `tests/test_tsecbench_driver.py` (approved scope)

31. `test_multi_flag_challenge_continues_until_all_flags_submitted`: extend `FakeTSecBenchApi` with multi-flag challenges (`flags: list[str]` + `matched_flag_index` per accepted flag, `flag_count=2`); start a local `ConfigurableHTTPTarget` exposing two distinct flags at two routes; run driver with a deterministic local solving path (existing native harness + a small local challenge fixture, or a stubbed harness that submits one flag per continuation round as the existing tests do). Assert on data that exists today, independent of platform-stream report additions: platform fake received both flags (`2/2` accepted, submissions accepted=2), `continuation.rounds >= 1`, driver report `correct_flag_count_after == flag_count == 2`; after the first run the local task is `PAUSED` (not `COMPLETED`) because a candidate is pending submission; after the driver submissions, call the agreed platform helper `finalize_task_flag_status(self.app.store, self.app.control, self.app.exploration, task_id)` (the exact `task-9` call site, 4 args) and assert `COMPLETED flag_objective_satisfied` only when both flags were accepted; second call is idempotent. The test also asserts no `stop_reason` of “All actionable intents settled.” for unsolved runs. If platform stream adds `flags.*` report keys later, add optional assertions only when present.
32. `test_unsolved_multi_flag_task_reports_flag_objective_incomplete`: fake challenge 0/2, harness finds nothing/budget stop → local task `PAUSED` with `flag_objective_incomplete…`, report `correct_flag_count_after=0`, `flag_count=2`, and no “All actionable intents settled.” stop reason; submission stats all zero.

If review prefers minimal driver-test work (lead guidance: prefer orchestrator hook + one E2E), keep #31 and mark #32 optional.

### 9.7 Existing tests that must stay green

- `tests/test_planner_early_delivery.py` (2 tests) — non-CTF early delivery semantics preserved.
- `tests/test_verifier_and_runtime.py` existing 5 tests (verifier, context, crash recovery, timeout settlement, harness fallback).
- `tests/test_tsecbench_driver.py` existing 8 tests (single-flag solve/submit/close, hints, duplicates, rendering).
- Full suite: `python3 -m unittest discover -s tests -v`; expected 105/106 with only the documented proxy `404 != 403` failure. Report exact command/output and any deviation.

### 9.8 Acceptance criteria (for task-7)

1. Ledger available to planner; `remaining_flags/open_slots` in planner payload; no done/COMPLETED while flags remain and budget remains (enforced by `FlagObjectiveGate` + budget-owned orchestrator hook). `FlagLedger.load`/gate/finalizer accept optional `evidence_store` with lazy sibling-store fallback (§4.1 B1); `FlagObjective` defined explicitly.
2. Multi-flag: continue after each accepted flag; independent tracks with partial progress; task-scoped `ExploitState` carried across intents without requiring session persistence.
3. Generic exploit chains for all **10** kinds above (`file_read`, `sqli`, `db_artifact`, `archive`, `leaked_credential`, `password_hash`, `upload`, `idor`, `auth_bypass`, `surface_discovery`) with no challenge-specific literals (unit test §9.2 #15 enforcing).
4. Finding dedup/aggregation/priority/anti-repeat wired into worker+planner; duplicate verification count reduced to zero in the dedup test; chain intents exempt from `planner_hallucinated_flag_verification_suppressed` (test #36).
5. `FlagObjectiveGate` returns the base contract `(True, "")` / `(False, "budget_exhausted_<dim>")` / `(False, "flag_objective_incomplete;…")` matching plan 01's task_id-only hook (orchestrator appends `;rounds_exhausted`/`;no_progress`); `finalize_task_flag_status` flips solved tasks to `COMPLETED` and is invoked by the agreed platform-stream `task-9` call after submissions.
6. Rejected-flag handling uses only `ctf_flag_submissions.status='rejected'`; other error statuses are non-definitive; accepted/duplicate rows win over earlier rejected rows for the same sha and count once (tests #8/#9).
7. Tests pass as in §9.7; no production `BudgetLedger`/tooling/harness/orchestrator work duplicated or reimplemented here (flag stream does not edit `orchestrator.py`, `harnesses/base.py`, `external.py`, `tsecbench_driver.py`).

---

## 10. Rollout / rollback

- **Rollout by phase** (code paths are additive and behind `FlagPlannerConfig.enable_flag_gate`):
  1. `flag_policy.py` + unit tests only (no behavior change).
  2. Planner ledger + synthesis + zero-intent guard: behavior change only for CTF tasks with `flag_count` (or `allow_local_workspace`); monitor `flag_ledger_snapshot`, `flag_plan_synthesized`, `flag_plan_zero_intent_fallback` audit volumes and action growth per task.
  3. Completion gate (owned by budget stream's orchestrator hook, consuming our `FlagObjectiveGate`): unsolved CTF tasks stop as `PAUSED` instead of `COMPLETED` (metrics/benchmark reports will show fewer false “completed” — intended; `benchmarks/tsecbench.py` already treats non-COMPLETED as not completed). Solved tasks become `COMPLETED` only via the agreed platform-stream `finalize_task_flag_status` call after submissions (Q6 resolved).
  4. Optional driver report/steer fields + `grant_extension` consumption.
- **Rollback**: set `FlagPlannerConfig.enable_flag_gate=False` (planner returns to old early delivery; gate returns legacy `(True, "")`) and/or budget stream's `objective_gate=None` — config-only, no data migration. The `PAUSED` status is just a task status/reason, no flag-stream schema change; reverting code leaves historical rows as-is (safe).
- **Compatibility**: the flag stream adds **no DB schema change** (the budget stream's `budget_ledger` columns/migration are theirs); no changes to harness contracts, `ActionProposal`, scope/approval/evidence paths; `run_task` signature stays backward compatible (budget-owned new kwarg only); existing audit events unchanged; new events namespaced `flag_*`/`exploit_*`/`finding_duplicate_*`.
- **Shared files with other streams (final lead coordination)**: `runtime/agents.py` and `tests/test_verifier_and_runtime.py` are shared sequentially with budget stream (`task-6` → `task-7`, flag stream rebases; no concurrent edits); `runtime/orchestrator.py` is budget-owned only; `harnesses/base.py`/`external.py` are tooling-owned after budget; flag stream only creates `flag_policy.py` and edits `context.py`+`agents.py`+its two test files.
- **Observability for rollout**: per-task counters in `harness_turns`/audit: flags remaining, tracks active, chain actions, duplicate merges, budget stop reason. The platform stream adds these to report JSONL (§5.5).

---

## 11. Risks and mitigations

| Risk | Mitigation |
|---|---|
| Forcing continuation increases cost/actions on unsolvable challenges | Tracks capped (≤4 open, ≤6 actions each), 2-round zero-progress stop, `budget.can_continue` gate, reserve headroom; `PAUSED` instead of endless loop. |
| Dedup false merges distinct findings | Strict key (kind + normalized endpoint + param + marker); different kinds never merge; verified canonical retained; merged nodes linked, not deleted; test #17. |
| Chain policy becomes the new hardcoding vector | All steps derive from the finding's own probe/evidence/actions/description; single catalog; unit test #15 bans challenge literals. |
| Platform `flag_count` wrong/stale (e.g. changes after submission) | Ledger re-derives each wakeup from fresh `ctf_meta` + submission rows; `platform_completed` override; treat missing count as 1; budget stop guarantees termination. |
| Verifier rejects synthesized findings (no reproducible probe) | Chain-created findings always carry the exact `verification_probe` step that produced `flags_matched`/evidence; if verification fails, group is deprioritized and not re-proposed blindly. |
| Secret leakage in prompts/params/audit | Digest stores preview+sha+evidence ref; raw values only in transient action params (existing broker/evidence behavior); audit events never log raw values; redaction test #20. |
| Two owners on `orchestrator.py` (budget stop + flag gate) | **Resolved (lead, 2026-12-04):** budget stream (`task-6`) owns `orchestrator.py` and adds the generic `objective_gate`/`FlagObjectiveGate` hook; flag stream does not edit the file and only defines `FlagObjectiveGate` + `finalize_task_flag_status` for it. |
| `agents.py` / `tests/test_verifier_and_runtime.py` shared with budget stream | Sequential ownership: `task-6` lands first (ledger/reserve/retry/session hooks in `PlannerAgent`/`WorkerAgent`); `task-7` rebases its additive hunks on top and re-runs the budget stream's new tests; no concurrent edits. |
| PAUSED status confuses UIs/benchmarks | Only CTF tasks with unmet flags; WebUI auto-resume requires stage-gate todos (absent for CTF); benchmark `completed` metric becomes more accurate; documented in rollout. |
| Solved CTF task status | Agreed platform-stream (`task-9`) call `finalize_task_flag_status(store, control, exploration, task_id)` after submissions flips it to `COMPLETED flag_objective_satisfied`; guarded import; unit tests #33/#34 cover helper, E2E #31 covers flow. No local-PAUSED escape. |
| Rejected guessed flags re-proposed forever | Only `ctf_flag_submissions.status='rejected'` moves candidates to `rejected_candidates` and re-opens `open_slots`; other error statuses ignored; accepted/duplicate wins over earlier rejected for the same sha and counts once (tests #8/#9/#27). |
| Chain-policy effectiveness overstated | §1.6 states honestly that generic chains improve but do not guarantee recorded-run solves; regression fixtures are synthetic and validate plumbing, not solve rate; no benchmark flag values stored. |
| Chain intents suppressed by the hallucinated-flag guard | Exempt `[chain:*]` / `params.exploit_chain` intents from `planner_hallucinated_flag_verification_suppressed`; plain intents stay guarded; test #36. |
| Evidence store unavailable to planner/gate | Optional `evidence_store` + lazy `EvidenceStore(store, store.db_path.parent/"evidence")` fallback; payload-based candidates still work; `evidence_store_available` recorded; test #10. |
| Cross-stream interface drift (`BudgetLedger`, tool names) | Adapter + single catalog dict; §12 contracts; flag stream integration tests use fakes/adapters, not hard imports. |
| Session mode change reorders prompt behavior | Our correctness uses explicit `ExploitState`; session is optional and independently flaggable by budget stream. |

---

## 12. Assumptions, conflicts, and coordination (open items)

### 12.1 Budget stream (`01_budget_reliability.md`, budget-agent) — aligned with finalized plan

Contract as written in `01_budget_reliability.md` §5/§14.1 and confirmed by budget-agent:

- `BudgetLedger.ensure_task(task_id, limits=None)` (idempotent, called lazily from agents/harness/orchestrator) and `BudgetLedger.snapshot(task_id) -> BudgetSnapshot`; `BudgetSnapshot.to_dict()` fields: `task_id, actions_used/actions_limit/remaining_actions, wall_used_sec/wall_limit_sec/remaining_wall_sec, tokens_in/out/tokens_limit/remaining_tokens, cost_used_usd/cost_limit_usd/remaining_cost_usd, cost_known, unknown_cost_events, llm_calls_used/llm_calls_limit/remaining_llm_calls, started_at, exhausted, exhausted_at, exhausted_dimension ∈ {"", actions, wall_time, tokens, cost, llm_calls}, exhaust_reason ∈ {"", budget_exhausted_<dimension>}`; injected into `HarnessContext.remaining_budget` and bridge prompt `budget` section.
- `BudgetLedger.can_continue(task_id) -> (bool, reason)` read-only; `(True, "")` while fuel remains; `(False, "budget_exhausted_<dimension>")` otherwise. Legacy `check_budget_available` delegates to it; this plan uses a thin adapter so it also works before task-6 lands.
- LLM-call admission is reserved by budget stream (`reserve_llm_call()` returning `ActionReservation`; `BudgetExhaustedError` carries `dimension`/`snapshot`); this plan catches `BudgetExhaustedError` around the planner LLM call and audits `flag_plan_llm_budget_exhausted` (does **not** treat `can_continue` as sufficient for LLM-call admission).
- Exhaustion: `PAUSED` with `stop_reason = exhaust_reason` (existing `TaskStatus` enum; no new state) + single `budget_exhausted` audit per `(task, dimension)`; objective/flag gate is the cross-stream hook §14.1.
- `session_mode="task"` recommended when `ctf_meta.flag_count > 1`; `SessionPolicy.recommend` lives in budget stream's `WorkerAgent` integration. This plan may pass `intent.params["session_scope"]` to force per-intent stateless tracks without code changes (budget plan §8 interface).
- `BudgetLedger.grant_extension(task_id, *, actions=None, wall_sec=None, tokens=None, cost_usd=None, reason="", actor="") -> BudgetSnapshot` clamped by `max_extension_*`, emits `budget_extended`; the only sanctioned continuation fuel. Flag planner treats continuation as same-task same-budget and stops correctly without it.

**Orchestrator ownership (Q1, resolved by lead 2026-12-04):** `xterfusion/runtime/orchestrator.py` is **budget stream's file (`task-6`)**. Budget stream adds the generic `objective_gate: Callable[[str], tuple[bool, str]] | None` hook, lazy-imports `xterfusion.runtime.flag_policy.FlagObjectiveGate` when unset, and implements finalize `COMPLETED` vs `PAUSED` (with `exhaust_reason` on budget exhaustion) per `01_budget_reliability.md` §4.5/§14.1. **Flag stream (`task-7`) no longer includes `orchestrator.py`**; it only defines `FlagObjectiveGate.evaluate(task_id)` and `finalize_task_flag_status(...)` in `flag_policy.py` for that hook, and its completion-gate tests exercise the gate directly / the budget hook once `task-6` lands. No two-owner conflict remains.

**Gate-reason contract with plan 01 (B2, resolved = option (a)):** plan 01's hook signature stays `Callable[[str], tuple[bool, str]]` (task_id only) and needs **no plan-01 change**. The gate returns only: `(True, "")`, `(False, "budget_exhausted_<dim>")`, `(False, "flag_objective_incomplete;pending_submission;remaining=x/y")`, `(False, "flag_objective_incomplete;remaining=x/y")`. The orchestrator appends `;rounds_exhausted` / `;no_progress` from its own counters when it pauses a flag-gap task; flag stream never emits those suffixes. Lazy gate construction: budget hook imports `FlagObjectiveGate` and constructs it with the objects it already has (`FlagObjectiveGate(store, control, exploration, budget_manager)`); `evidence_store=None` triggers the lazy `EvidenceStore(store, store.db_path.parent/"evidence")` resolution from §4.1 B1. Plan 01 §4.5/§14.1 is therefore unchanged.

**Dependency:** if continuation rounds exhaust the same-task budget, flag tasks will end `PAUSED budget_exhausted_*` unless the platform stream calls `grant_extension` per round (audited, capped). This is correct behavior (no bypass) but reduces multi-flag score; `04_platform_observability.md` does not currently mention `grant_extension` — open question Q3.

### 12.2 Tooling stream (`03_tooling.md`, tools-agent) — contract locked

Assumed exact tools (single `ToolBroker` action each; JSON `stdout`; `flags_matched` computed with scope flag regex) — verified against the finalized `03_tooling.md` §4 on 2026-12-04:

- `artifact_fetch` (`url|path`, method/query/headers/cookies/`use_cookies`/`follow_redirects`/`max_bytes`/`save_name`/`auto_triage`/`source_evidence_hashes`) → raw bytes to `work/artifacts/<sha16>_<name>`, `sha256`, `is_text/text` (full decoded body, capped)/`text_preview`/`text_truncated`, `auto_triage.{archive,sqlite,strings}`, `read_with`, `flags_matched`.
- `archive_extract` (`source: {url|sha256|rel_path}`, `dest_subdir`, `max_files≤500`, `max_bytes≤256MiB`) → `files[{rel_path,size_bytes,magic,sha256,is_text,text_excerpt}]`, `count`, `truncated`, `flags_matched`, `manifest_evidence_hash`; composite `source.url` = 1 action.
- `sqlite_query` (`source` union, `operation: schema|tables|query|table_rows`, `sql` single SELECT/WITH/EXPLAIN, `sql_params`, `table`, `max_rows≤500`, `max_cell_chars≤8192`, `timeout_sec≤10`) → `tables/columns/rows/row_count/truncated/flags_matched`; composite `source.url` = 1 action.
- `hash_crack` (`hashes|source_evidence_hashes|text`, `algorithms: md5|sha1|sha256|sha512|ntlm|bcrypt`, `candidates≤200`, `candidate_source_evidence_hashes`, `wordlist_rel_path≤1MiB/5000 lines`, `max_candidates≤5000`, `max_seconds≤15`, offline) → `matches[{hash,algorithm,candidate,candidate_sha256}]`, `unsupported`, `flags_matched`; bcrypt may be `unsupported` if module absent (chain falls back to reuse/other tracks, never silent fail).
- `credential_reuse` (`credential{kind:header|cookie|basic|bearer|query|json, name, value, username, password}`, `source_evidence_hashes` mandatory, `probes` 1..5, `baseline_probe`, `max_attempts≤5`) → `credential_fingerprint`, `probes`, `baseline`, `delta_vs_baseline`, `flags_matched`; secret value never echoed. Passwords remain on `credential_vault_test`.
- `upload_exec` (`payload{kind:script|artifact|evidence|inline, script_rel_path|sha256|rel_path|content|content_b64, filename}`, `upload{path,method,field,filename,content_type,form,headers,cookies}`, `invoke` 0..3, `success_substrings`) → `payload_sha256`, `upload.detected_urls`, `invocations`, `flags_matched`; prefer `kind:"script"` committed via `sandbox_write_script` (VCS SHA verified); `kind:"inline"` is bounded (8 MiB) and evidence-registered, used only when no script path is available.
- `http_probe` stays the generic endpoint/param substitution tool (JSON/HTML/API); use `artifact_fetch` when bytes/extraction are needed.

Assumption: tool outputs' `flags_matched` + artifact `sha256`/`evidence_hash` are what chain policy uses to create candidate findings (evidence hashes = artifact sha, not lossy broker JSON). If names/params change before implementation, update the single catalog in `flag_policy.py`; no other file depends on them. No conflict found.

### 12.3 Platform stream (`04_platform_observability.md`, platform-agent)

- Per-challenge isolation/VPN bugs are not flag-stream blockers: the flag planner works per task; driver abort at a-11 remains platform stream's fix.
- Division of authority (agreed in `04_platform_observability.md` §9 and §12): platform remains **scoring authority** (`is_completed`, `correct_flag_count`, `awarded_score`, report `metrics.*`); the flag ledger is the **planning authority**; the flag stream does not modify `tsecbench_driver.py`. Driver recommendations in §5.5 are for `task-9`, report additions live under the flag-owned `flags.*` namespace but are written by the platform-owned driver.
- **Required dependency (Q6 resolved by reviewer; owner-agreed platform action, plan 04 B2):** in `_process_challenge`, after the final `_submit_candidates`/`_update_ctf_meta`, the platform stream adds the guarded call
  ```python
  try:
      from xterfusion.runtime.flag_policy import finalize_task_flag_status
      if task_id:
          finalize_task_flag_status(self.app.store, self.app.control, self.app.exploration, task_id)
  except ImportError:
      pass
  ```
  (`evidence_store` optional 5th arg; not needed for completion). Otherwise solved CTF tasks remain `PAUSED pending_submission` locally. **There is no “accept PAUSED locally” alternative:** `04_platform_observability.md` and `task-9` acceptance include this call plus a fake-platform test asserting local `COMPLETED flag_objective_satisfied` after submission (idempotent on repeat). Scoring authority stays with the platform.
- Continuation stays in the driver (`_continue_for_flags` same task) and delegates hypothesis selection to the planner (already true: it steers and re-runs `run_task`; the planner now reads `ctf_meta` and synthesizes chains).
- Cross-continuation fuel depends on `BudgetLedger.grant_extension` being invoked by the driver (platform stream) or continuation stays budget-dead → flag tasks end `PAUSED budget_exhausted_*`. `04_platform_observability.md` does not currently include `grant_extension`; open question Q3.
- `tests/test_tsecbench_driver.py` is **owned by the flag stream** for the multi-flag E2E regression (lead coordination 2026-12-04; platform stream writes only `tests/test_tsecbench_platform_resilience.py` and treats the existing driver tests as read-only). The platform stream will not import `FakeTSecBenchApi`, so flag-stream changes to that fake are safe.

### 12.4 Conflicts / open questions

- **Q1 (RESOLVED, lead 2026-12-04):** `xterfusion/runtime/orchestrator.py` is owned by the budget stream (`task-6`), which adds the generic `objective_gate`/`FlagObjectiveGate` hook; task-7 no longer includes it. Flag stream provides `FlagObjectiveGate` + `finalize_task_flag_status` only (§5.3, §12.1).
- **Q2 (non-blocking):** bridge-prompt `next_actions` compliance rules now belong to the **tooling stream** (it owns `harnesses/base.py`/`external.py` after budget); plan assumes `intent.params`+`intent.summary` is sufficient and adds no flag edits there.
- **Q3 (non-blocking, platform-owned):** whether driver `_continue_for_flags` calls `grant_extension` per round (plan 04 B3 adds the bounded, audited extension; needed to not lose multi-flag score under a hard task budget).
- **Q4 (non-blocking):** `flag_count` normalization for local (non-TSecBench) CTF tasks where `ctf_meta.flag_count` is absent — plan treats as 1; confirm with CTF/platform owners.
- **Q5 (RESOLVED, accepted as post-step):** dedup at source (`native.py`/`external.py` creation) is out of flag scope (tooling stream owns those files after budget); post-step `FindingAggregator.observe_new` is the accepted implementation, and cancelled duplicate candidates prevent verifier re-loops.
- **Q6 (RESOLVED by reviewer, 2026-12-04):** platform stream/`task-9` **will** add the guarded `finalize_task_flag_status(self.app.store, self.app.control, self.app.exploration, task_id)` call in `tsecbench_driver.py` after submissions/`_update_ctf_meta` (§5.3, §5.5 item 5, §12.3). Exact helper signature: `finalize_task_flag_status(store, control, exploration, task_id, evidence_store=None) -> str`; guarded import; idempotent; plan 04 acceptance + fake-platform test include it. No “accept PAUSED locally” alternative.
- **Q7 (RESOLVED, reviewer):** only `ctf_flag_submissions.status='rejected'` is a definitive negative for that exact `flag_sha256`; `error_validation`/`error_state`/`unknown_transport` are ignored; accepted/duplicate rows win over earlier rejected rows and count once (§4.1 rules 5–6, tests #8/#9).

---

## 13. Acceptance checklist (plan phase)

- [x] Evidence verified from raw report/log + state DB, not inferred from the task description.
- [x] Per-task flag ledger/slots/`remaining_flags` interface with derivation rules and no schema change.
- [x] **B1:** `FlagObjective` defined; `FlagLedger.load(..., evidence_store=None)`, `FlagObjectiveGate(..., evidence_store=None)` and `finalize_task_flag_status(..., evidence_store=None)` complete with lazy sibling-`EvidenceStore` fallback; CANDIDATE-finding scanning explicitly excluded (`include_candidate_findings=False`).
- [x] **B2:** gate contract aligned with plan 01 = option (a) — plan 01 hook unchanged (`Callable[[str], tuple[bool,str]]`); gate returns `(True,"")` / `(False,"budget_exhausted_<dim>")` / `(False,"flag_objective_incomplete;…")`; orchestrator owns `;rounds_exhausted`/`;no_progress` suffixes; tests #28/#29/#31 aligned.
- [x] **B3:** Q6 recorded as owner-agreed platform `task-9` action with exact guarded 4-arg `finalize_task_flag_status(app.store, app.control, app.exploration, task_id)` call and plan-04 acceptance/fake-platform test; no PAUSED-local escape.
- [x] No-done/completion-while-flags-remain gate specified at code level (budget-owned orchestrator hook + gate reason + audit).
- [x] Multi-flag independent tracks, partial progress, continue-after-flag; BudgetLedger interface and adapter specified.
- [x] Generic findings → exploit-chain policy for file read / SQLi / DB-archive / leaked key / upload / hash / IDOR / auth (+ surface-discovery fallback), with no challenge-specific payload hardcoding and an enforcing test; effectiveness honesty note §1.6.
- [x] Finding dedup/aggregation/priority/next-action selection with anti-repeat + stall handling; chain intents exempt from hallucinated-flag suppression; rejected-only negative policy.
- [x] Task-scoped exploit-state handoff with explicit rationale and coordination with budget/session plan.
- [x] Exact files/interfaces, unit + regression fixtures + multi-flag E2E tests, risks, rollout/rollback, cross-plan assumptions/conflicts.
- [x] No production/test code modified in this task (plan only).
