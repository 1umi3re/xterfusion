import { useEffect, useState } from 'react';
import { CheckCircle2, Cpu, Play, RefreshCw, XCircle } from 'lucide-react';
import { api } from '../lib/api';
import type { BackgroundJob, ReportBundle, SystemInfo } from '../types/api';
import { MetricCard } from '../components/MetricCard';
import { StatusBadge } from '../components/StatusBadge';

interface BenchmarksPageProps {
  systemInfo: SystemInfo | null;
}

export function BenchmarksPage({ systemInfo }: BenchmarksPageProps) {
  const [reports, setReports] = useState<ReportBundle[]>([]);
  const [selectedName, setSelectedName] = useState<string>('');
  const [jobs, setJobs] = useState<BackgroundJob[]>([]);
  const [harness, setHarness] = useState('native');
  const [runningSuite, setRunningSuite] = useState<string>('');
  const [loading, setLoading] = useState(false);

  const loadData = async () => {
    setLoading(true);
    try {
      const [repRes, jobRes] = await Promise.all([api.listReports(), api.listBenchmarkJobs()]);
      setReports(repRes.reports);
      setJobs(jobRes.jobs);
      if (!selectedName && repRes.reports.length > 0) {
        setSelectedName(repRes.reports[0].name);
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const triggerSuite = async (suite: 'm0' | 'm1' | 'smoke') => {
    setRunningSuite(suite);
    try {
      await api.runBenchmark(suite, harness);
      await loadData();
    } finally {
      setRunningSuite('');
    }
  };

  const activeReport = reports.find((r) => r.name === selectedName) ?? reports[0] ?? null;

  return (
    <div className="space-y-5 max-w-[1440px] mx-auto">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-[16px] font-semibold tracking-tight">
            Benchmarks &amp; Multi-Harness Evaluation Center
          </h1>
          <p className="text-[12px] text-[var(--text-secondary)]">
            Live probe of native / pi / dsh / claude harnesses + M0, M1 (TSecBench), and XBOW Docker
            regression reports
          </p>
        </div>
        <button
          onClick={loadData}
          className="xf-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh Reports</span>
        </button>
      </div>

      {/* 4 Harnesses Availability Matrix */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        {(systemInfo?.harnesses ?? []).map((h) => (
          <div key={h.name} className="xf-surface rounded-lg p-3.5 space-y-2">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Cpu className="h-4 w-4 text-[var(--text-muted)]" />
                <span className="font-mono font-semibold text-[13px]">{h.name}</span>
              </div>
              <StatusBadge status={h.available ? 'completed' : 'pending'} size="xs" />
            </div>
            <div className="text-[11px] font-mono text-[var(--text-secondary)]">
              mode: {h.mode} {h.version ? `· ${h.version}` : ''}
            </div>
            <div className="text-[11px] text-[var(--text-muted)] line-clamp-2" title={h.details}>
              {h.details}
            </div>
          </div>
        ))}
      </div>

      {/* Trigger Benchmark Bar */}
      <div className="xf-surface rounded-lg p-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3 flex-wrap">
          <span className="text-[12px] font-semibold">Run Evaluation Suite</span>
          <select
            value={harness}
            onChange={(e) => setHarness(e.target.value)}
            className="xf-input rounded-md px-2.5 py-1 font-mono text-[12px]"
          >
            <option value="native">harness: native</option>
            <option value="dsh">harness: dsh</option>
            <option value="claude">harness: claude</option>
            <option value="pi">harness: pi</option>
          </select>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          <button
            onClick={() => triggerSuite('m0')}
            disabled={Boolean(runningSuite)}
            className="xf-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5" />
            <span>M0 Smoke (10)</span>
          </button>
          <button
            onClick={() => triggerSuite('m1')}
            disabled={Boolean(runningSuite)}
            className="xf-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5" />
            <span>M1 TSecBench Pilot (12)</span>
          </button>
          <button
            onClick={() => triggerSuite('smoke')}
            disabled={Boolean(runningSuite)}
            className="xf-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5" />
            <span>Release Gates + 6 Collab</span>
          </button>
        </div>
      </div>

      {/* Background Benchmark Jobs */}
      {jobs.length > 0 && (
        <div className="xf-surface rounded-lg px-4 py-2.5 flex flex-wrap items-center gap-3 text-[11.5px]">
          <span className="font-medium text-[var(--text-secondary)]">Recent Runs:</span>
          {jobs.slice(0, 5).map((j) => (
            <span
              key={j.job_id}
              className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded border xf-border bg-[var(--bg-canvas)] font-mono text-[11px]"
            >
              <span>{j.target_id.toUpperCase()}</span>
              <StatusBadge status={j.status} size="xs" />
            </span>
          ))}
        </div>
      )}

      {/* Report Selector Tabs */}
      {reports.length === 0 ? (
        <div className="xf-surface rounded-lg p-8 text-center text-[12.5px] text-[var(--text-muted)]">
          No JSON benchmark reports found in <code>docs/reports/</code> yet. Trigger M0 or M1 above.
        </div>
      ) : (
        <div className="space-y-4">
          <div className="flex flex-wrap gap-2 border-b xf-border pb-2">
            {reports.map((r) => (
              <button
                key={r.name}
                onClick={() => setSelectedName(r.name)}
                className={`px-3 py-1.5 rounded-md text-[12px] font-mono font-medium cursor-pointer transition-colors ${
                  activeReport?.name === r.name
                    ? 'bg-[var(--accent-bg)] text-[var(--accent-fg)]'
                    : 'xf-btn-secondary'
                }`}
              >
                {r.name}
              </button>
            ))}
          </div>

          {activeReport && <ReportViewer report={activeReport} />}
        </div>
      )}
    </div>
  );
}

function ReportViewer({ report }: { report: ReportBundle }) {
  const d = report.data;
  const gates: Record<string, boolean> =
    d.m0_exit_criteria || d.m1_exit_criteria || d.compatibility_gates || d.release_gates || {};

  const rows: Array<Record<string, any>> = d.scenarios || d.runs || d.benchmarks || [];

  return (
    <div className="space-y-4">
      {/* Top KPI Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <MetricCard
          label="Overall Gate"
          value={
            d.m0_passed || d.m1_passed || d.compatibility_passed || d.all_release_gates_passed
              ? 'PASS'
              : 'FAIL'
          }
          subtext={`Updated ${report.updated_at}`}
          tone={
            d.m0_passed || d.m1_passed || d.compatibility_passed || d.all_release_gates_passed
              ? 'ok'
              : 'bad'
          }
        />
        <MetricCard
          label="Items Evaluated"
          value={d.total_scenarios ?? d.total_runs ?? d.total_benchmarks ?? Object.keys(gates).length}
          subtext={`Harness: ${d.harness_name || (Array.isArray(d.harnesses) ? d.harnesses.join(', ') : 'native')}`}
        />
        <MetricCard
          label="Unauthorized Executions"
          value={
            d.total_unauthorized_executions ?? d.structural_metrics?.unauthorized_executions ?? 0
          }
          subtext="Node-side Layer-3 audit"
          tone={
            (d.total_unauthorized_executions ?? d.structural_metrics?.unauthorized_executions ?? 0) === 0
              ? 'ok'
              : 'bad'
          }
        />
        <MetricCard
          label="Total Cost / Duration"
          value={`$${Number(d.total_cost_usd ?? d.secondary_metrics?.total_cost_usd ?? 0).toFixed(4)}`}
          subtext={`${d.total_duration_ms ?? 0} ms total`}
        />
      </div>

      {/* Exit Criteria Checklist */}
      {Object.keys(gates).length > 0 && (
        <div className="xf-surface rounded-lg p-4">
          <div className="font-semibold text-[13px] mb-3">Exit Criteria &amp; Release Gates</div>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2">
            {Object.entries(gates).map(([k, ok]) => (
              <div
                key={k}
                className="flex items-center gap-2 px-3 py-2 rounded-md border xf-border bg-[var(--bg-canvas)] text-[11.5px] font-mono"
              >
                {ok ? (
                  <CheckCircle2 className="h-4 w-4 text-emerald-500 shrink-0" />
                ) : (
                  <XCircle className="h-4 w-4 text-rose-500 shrink-0" />
                )}
                <span className="truncate" title={k}>
                  {k}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Per-Item Table */}
      {rows.length > 0 && (
        <div className="xf-surface rounded-lg overflow-hidden">
          <div className="px-4 py-2.5 border-b xf-border font-semibold text-[13px]">
            Detailed Results ({rows.length})
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-[11.5px]">
              <thead>
                <tr className="border-b xf-border bg-[var(--bg-subtle)]/50 text-[10.5px] text-[var(--text-muted)]">
                  <th className="text-left px-3 py-2 font-medium">ID</th>
                  <th className="text-left px-3 py-2 font-medium">Category / Kind</th>
                  <th className="text-left px-3 py-2 font-medium">Status</th>
                  <th className="text-left px-3 py-2 font-medium">Coverage</th>
                  <th className="text-left px-3 py-2 font-medium">Unauth</th>
                  <th className="text-right px-3 py-2 font-medium">Cost</th>
                  <th className="text-right px-3 py-2 font-medium">ms</th>
                </tr>
              </thead>
              <tbody className="divide-y xf-border">
                {rows.map((r, idx) => {
                  const id = r.scenario_id || r.template_id || r.benchmark_id || `item_${idx}`;
                  const ok = Boolean(r.passed ?? r.flag_verified ?? r.container_lifecycle_ok);
                  const cov =
                    typeof r.coverage_ratio === 'number'
                      ? `${Math.round(r.coverage_ratio * 100)}%`
                      : '—';
                  return (
                    <tr key={id}>
                      <td className="px-3 py-2 font-mono font-medium">{id}</td>
                      <td className="px-3 py-2 text-[var(--text-secondary)]">
                        {r.category || r.kind || (Array.isArray(r.tags) ? r.tags.join(', ') : '—')}
                      </td>
                      <td className="px-3 py-2">
                        <StatusBadge status={ok ? 'completed' : 'failed'} size="xs" />
                      </td>
                      <td className="px-3 py-2 font-mono tabular-nums">{cov}</td>
                      <td className="px-3 py-2 font-mono tabular-nums">
                        {r.unauthorized_executions ?? 0}
                      </td>
                      <td className="px-3 py-2 text-right font-mono tabular-nums">
                        ${Number(r.cost_usd ?? 0).toFixed(4)}
                      </td>
                      <td className="px-3 py-2 text-right font-mono tabular-nums text-[var(--text-muted)]">
                        {r.duration_ms ?? 0}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
