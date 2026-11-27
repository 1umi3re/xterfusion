import { useEffect, useMemo, useState } from 'react';
import { Building2, ChevronDown, ChevronRight, Plus, RefreshCw, Trash2 } from 'lucide-react';
import { api } from '../lib/api';
import type { AssetNode, EnterpriseItem, GlobalOverview, TaskSummary } from '../types/api';

interface AssetsPageProps {
  tasks: TaskSummary[];
  onOpenTask: (taskId: string, initialTab?: string) => void;
}

export function AssetsPage({ tasks, onOpenTask }: AssetsPageProps) {
  const [enterprises, setEnterprises] = useState<EnterpriseItem[]>([]);
  const [overview, setOverview] = useState<GlobalOverview | null>(null);
  const [taskAssetsMap, setTaskAssetsMap] = useState<Record<string, AssetNode[]>>({});
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [newEntName, setNewEntName] = useState('');
  const [newEntTargets, setNewEntTargets] = useState('');
  const [showCreate, setShowCreate] = useState(false);
  const [appendTargetText, setAppendTargetText] = useState<Record<string, string>>({});
  const [loading, setLoading] = useState(false);

  const load = async () => {
    setLoading(true);
    try {
      const [entRes, ovRes] = await Promise.all([api.listEnterprises(), api.globalOverview()]);
      setEnterprises(entRes.enterprises);
      setOverview(ovRes);
      if (!expandedId && entRes.enterprises.length > 0) {
        setExpandedId(entRes.enterprises[0].enterprise_id);
      }
      // Load sample task asset graphs
      const map: Record<string, AssetNode[]> = {};
      for (const t of tasks.slice(0, 12)) {
        try {
          const obs = await api.observeTask(t.task_id);
          map[t.task_id] = obs.asset_graph.assets;
        } catch {
          // ignore
        }
      }
      setTaskAssetsMap(map);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [tasks.length]);

  const allAssets = useMemo(() => {
    const list: Array<AssetNode & { task_id: string; task_name: string }> = [];
    for (const t of tasks) {
      const assets = taskAssetsMap[t.task_id] ?? [];
      for (const a of assets) {
        list.push({ ...a, task_id: t.task_id, task_name: t.name });
      }
    }
    return list;
  }, [tasks, taskAssetsMap]);

  const byType = overview?.assets_summary.by_type ?? {};

  const handleCreateEnterprise = async () => {
    if (!newEntName.trim()) return;
    await api.createEnterprise({
      name: newEntName.trim(),
      targets: newEntTargets
        .split(/[,\n]/)
        .map((s) => s.trim())
        .filter(Boolean),
    });
    setNewEntName('');
    setNewEntTargets('');
    setShowCreate(false);
    load();
  };

  const handleAppendTarget = async (enterpriseId: string) => {
    const val = (appendTargetText[enterpriseId] || '').trim();
    if (!val) return;
    await api.updateEnterprise(enterpriseId, { append_target: val });
    setAppendTargetText((prev) => ({ ...prev, [enterpriseId]: '' }));
    load();
  };

  const handleDeleteEnterprise = async (enterpriseId: string) => {
    await api.deleteEnterprise(enterpriseId);
    load();
  };

  return (
    <div className="space-y-4">
      {/* Header & Top Pill Bar (matching assets.png) */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <h1 className="text-[16px] font-semibold tracking-tight mr-2">资产管理</h1>
          {[
            { label: '企业', count: enterprises.length },
            { label: '根域名', count: byType.domain ?? 0 },
            { label: 'IP', count: (byType.ip ?? 0) + (byType.internal_host ?? 0) },
            { label: '子域名', count: byType.subdomain ?? 0 },
            { label: '服务', count: (byType.port ?? 0) + (byType.service ?? 0) },
            { label: '接口', count: byType.endpoint ?? 0 },
          ].map((pill) => (
            <span
              key={pill.label}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border xf-border bg-[var(--bg-surface)] text-[12px]"
            >
              <span className="text-[var(--text-secondary)]">{pill.label}</span>
              <strong className="font-mono">{pill.count}</strong>
            </span>
          ))}
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={() => setShowCreate((v) => !v)}
            className="xf-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>新增企业</span>
          </button>
          <button
            onClick={load}
            className="xf-btn-secondary p-1.5 rounded-md cursor-pointer"
            title="刷新资产"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {/* Create Enterprise Inline Modal */}
      {showCreate && (
        <div className="xf-surface rounded-xl p-4 space-y-3 border-2 border-[var(--accent-blue)]">
          <div className="text-[13px] font-semibold">新增企业资产空间</div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <input
              value={newEntName}
              onChange={(e) => setNewEntName(e.target.value)}
              placeholder="企业名称（例如：XBOW 靶场集群 / 某集团生产域）"
              className="xf-input rounded-md px-3 py-1.5 text-[12px]"
            />
            <input
              value={newEntTargets}
              onChange={(e) => setNewEntTargets(e.target.value)}
              placeholder="授权目标域名或 IP（逗号分隔，如 127.0.0.1, corp.local）"
              className="xf-input rounded-md px-3 py-1.5 text-[12px] font-mono"
            />
          </div>
          <div className="flex justify-end gap-2">
            <button
              onClick={() => setShowCreate(false)}
              className="xf-btn-secondary px-3 py-1 rounded text-[12px] cursor-pointer"
            >
              取消
            </button>
            <button
              onClick={handleCreateEnterprise}
              className="xf-btn-primary px-3 py-1 rounded text-[12px] cursor-pointer"
            >
              保存企业
            </button>
          </div>
        </div>
      )}

      {/* Enterprise Accordion List (matching assets.png) */}
      <div className="space-y-3">
        {enterprises.map((ent) => {
          const expanded = expandedId === ent.enterprise_id;
          return (
            <div key={ent.enterprise_id} className="xf-surface rounded-xl overflow-hidden">
              <div
                onClick={() => setExpandedId(expanded ? null : ent.enterprise_id)}
                className="p-4 flex flex-wrap items-center justify-between gap-3 cursor-pointer hover:bg-[var(--bg-subtle)]/40"
              >
                <div className="flex items-center gap-3">
                  {expanded ? (
                    <ChevronDown className="h-4 w-4 text-[var(--text-muted)]" />
                  ) : (
                    <ChevronRight className="h-4 w-4 text-[var(--text-muted)]" />
                  )}
                  <Building2 className="h-4 w-4 text-indigo-500" />
                  <div>
                    <div className="text-[13.5px] font-semibold flex items-center gap-2">
                      <span>{ent.name}</span>
                      <span className="px-2 py-0.5 rounded-full text-[10.5px] font-mono bg-[var(--bg-subtle)] text-[var(--text-secondary)]">
                        {allAssets.length} 资产节点
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5 mt-1">
                      <span className="text-[11px] text-[var(--text-muted)]">目标范围:</span>
                      {ent.targets.map((t) => (
                        <span
                          key={t}
                          className="px-1.5 py-0.2 rounded text-[10.5px] font-mono bg-[var(--bg-canvas)] border xf-border"
                        >
                          {t}
                        </span>
                      ))}
                    </div>
                  </div>
                </div>

                <div
                  className="flex items-center gap-2"
                  onClick={(e) => e.stopPropagation()}
                >
                  <input
                    value={appendTargetText[ent.enterprise_id] || ''}
                    onChange={(e) =>
                      setAppendTargetText((prev) => ({
                        ...prev,
                        [ent.enterprise_id]: e.target.value,
                      }))
                    }
                    placeholder="追加域名/IP..."
                    className="xf-input rounded px-2.5 py-1 text-[11.5px] font-mono w-40"
                  />
                  <button
                    onClick={() => handleAppendTarget(ent.enterprise_id)}
                    className="xf-btn-secondary px-2.5 py-1 rounded text-[11.5px] cursor-pointer"
                  >
                    + 添加目标
                  </button>
                  <button
                    onClick={() => handleDeleteEnterprise(ent.enterprise_id)}
                    className="xf-btn-secondary p-1.5 rounded text-rose-500 cursor-pointer"
                    title="删除企业"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>

              {expanded && (
                <div className="border-t xf-border">
                  <div className="max-h-[420px] overflow-y-auto">
                    <table className="w-full text-left border-collapse text-[12px]">
                      <thead className="bg-[var(--bg-canvas)] border-b xf-border text-[11px] text-[var(--text-secondary)]">
                        <tr>
                          <th className="py-2 px-4">类型</th>
                          <th className="py-2 px-4">资产标识 (Canonical / URL)</th>
                          <th className="py-2 px-4">发现来源</th>
                          <th className="py-2 px-4">属性 / HTTP 状态</th>
                          <th className="py-2 px-4">关联任务</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y xf-border">
                        {allAssets.map((a, idx) => (
                          <tr
                            key={`${a.task_id}_${a.asset_id}_${idx}`}
                            className="hover:bg-[var(--bg-subtle)]/40"
                          >
                            <td className="py-2 px-4 whitespace-nowrap">
                              <span className="px-2 py-0.5 rounded text-[10.5px] font-mono uppercase bg-[var(--bg-subtle)] border xf-border">
                                {a.asset_type}
                              </span>
                            </td>
                            <td className="py-2 px-4 font-mono text-[11.5px] break-all">
                              {a.display_value}
                            </td>
                            <td className="py-2 px-4 font-mono text-[11px] text-[var(--text-secondary)]">
                              {a.origins.join(', ')}
                            </td>
                            <td className="py-2 px-4 font-mono text-[11px] text-[var(--text-secondary)]">
                              {a.attributes?.status_code
                                ? `HTTP ${a.attributes.status_code}`
                                : a.attributes?.port
                                  ? `Port ${a.attributes.port}`
                                  : 'in_scope'}
                            </td>
                            <td className="py-2 px-4 whitespace-nowrap">
                              <button
                                onClick={() => onOpenTask(a.task_id, 'assets')}
                                className="text-[var(--accent-blue)] hover:underline text-[11.5px] cursor-pointer"
                              >
                                {a.task_name}
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
