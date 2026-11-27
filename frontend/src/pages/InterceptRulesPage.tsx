import { useEffect, useState, type FormEvent } from 'react';
import {
  CheckCircle2,
  Filter,
  Gauge,
  Pencil,
  Plus,
  RefreshCw,
  Save,
  ShieldAlert,
  Trash2,
  X,
} from 'lucide-react';
import { api } from '../lib/api';
import type { ApprovalRule, AssetACL, AuditChainStatus, ResourcePolicyItem } from '../types/api';

const TARGET_FIELD_LABEL: Record<string, string> = {
  input_content: '输入内容',
  target_host: '目标主机',
  tool_name: '工具名称',
  http_path: 'HTTP 路径',
};

const MATCH_TYPE_LABEL: Record<string, string> = {
  regex: '正则',
  substring: '字符串',
};

export function InterceptRulesPage() {
  const [rules, setRules] = useState<ApprovalRule[]>([]);
  const [acls, setAcls] = useState<AssetACL[]>([]);
  const [policy, setPolicy] = useState<ResourcePolicyItem | null>(null);
  const [scopeFilter, setScopeFilter] = useState<string>('all');
  const [loading, setLoading] = useState(false);

  // Modal state for Create / Edit Rule
  const [modalOpen, setModalOpen] = useState(false);
  const [editingRuleId, setEditingRuleId] = useState<string | null>(null);
  const [name, setName] = useState('');
  const [priority, setPriority] = useState(15);
  const [targetField, setTargetField] = useState('input_content');
  const [matchType, setMatchType] = useState('regex');
  const [matchTool, setMatchTool] = useState('*');
  const [matchTargetPattern, setMatchTargetPattern] = useState('*');
  const [pattern, setPattern] = useState('');
  const [decision, setDecision] = useState<'ask' | 'deny' | 'allow'>('ask');
  const [reason, setReason] = useState('');
  const [testSample, setTestSample] = useState('');

  // Asset ACL form
  const [aclPattern, setAclPattern] = useState('');
  const [aclDecision, setAclDecision] = useState<'ask' | 'deny' | 'allow'>('deny');
  const [aclReason, setAclReason] = useState('');
  const [policySaved, setPolicySaved] = useState(false);
  const [auditChain, setAuditChain] = useState<AuditChainStatus | null>(null);

  const load = async () => {
    setLoading(true);
    try {
      const [rRes, aRes, pRes] = await Promise.all([
        api.listRules(),
        api.listAssetAcls(),
        api.getResourcePolicy(),
      ]);
      setRules(rRes.rules);
      setAcls(aRes.acls);
      setPolicy(pRes.policy);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const openCreateModal = () => {
    setEditingRuleId(null);
    setName('');
    setPriority(18);
    setTargetField('input_content');
    setMatchType('regex');
    setMatchTool('*');
    setMatchTargetPattern('*');
    setPattern('');
    setDecision('ask');
    setReason('');
    setTestSample('');
    setModalOpen(true);
  };

  const openEditModal = (r: ApprovalRule) => {
    setEditingRuleId(r.rule_id);
    setName(r.name);
    setPriority(r.priority);
    setTargetField(r.target_field || 'input_content');
    setMatchType(r.match_type || 'regex');
    setMatchTool(r.match_tool || '*');
    setMatchTargetPattern(r.match_target_pattern || '*');
    setPattern(r.match_param_regex || '');
    setDecision(r.decision);
    setReason(r.reason);
    setTestSample('');
    setModalOpen(true);
  };

  const handleSaveRule = async (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    if (editingRuleId) {
      await api.updateRule(editingRuleId, {
        name: name.trim(),
        priority: Number(priority),
        target_field: targetField,
        match_type: matchType,
        match_tool: matchTool.trim() || '*',
        match_target_pattern: matchTargetPattern.trim() || '*',
        match_param_regex: pattern,
        decision,
        reason: reason.trim() || name.trim(),
      });
    } else {
      await api.createRule({
        name: name.trim(),
        priority: Number(priority),
        target_field: targetField,
        match_type: matchType,
        match_tool: matchTool.trim() || '*',
        match_target_pattern: matchTargetPattern.trim() || '*',
        match_param_regex: pattern,
        decision,
        reason: reason.trim() || name.trim(),
        scope_filter: 'global',
      });
    }
    setModalOpen(false);
    await load();
  };

  const handleToggleRule = async (r: ApprovalRule) => {
    await api.toggleRule(r.rule_id, !r.enabled);
    await load();
  };

  const handleDeleteRule = async (ruleId: string) => {
    await api.deleteRule(ruleId);
    await load();
  };

  const handleAddAcl = async (e: FormEvent) => {
    e.preventDefault();
    if (!aclPattern.trim() || !aclReason.trim()) return;
    await api.createAssetAcl({
      target_pattern: aclPattern.trim(),
      decision: aclDecision,
      reason: aclReason.trim(),
    });
    setAclPattern('');
    setAclReason('');
    await load();
  };

  const handleSavePolicy = async () => {
    if (!policy) return;
    await api.updateResourcePolicy(policy);
    setPolicySaved(true);
    setTimeout(() => setPolicySaved(false), 1500);
    await load();
  };

  const filteredRules = rules.filter((r) => {
    if (scopeFilter === 'all') return true;
    if (scopeFilter === 'global') return r.scope_filter === 'global';
    return r.scope_filter !== 'global';
  });

  const testMatchResult = (() => {
    if (!testSample.trim() || !pattern.trim()) return null;
    if (matchType === 'substring') {
      return testSample.toLowerCase().includes(pattern.toLowerCase());
    }
    try {
      return new RegExp(pattern, 'i').test(testSample);
    } catch {
      return false;
    }
  })();

  const renderPolicyPill = (dec: ApprovalRule['decision']) => {
    if (dec === 'deny') {
      return (
        <span className="px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-rose-500/15 text-rose-600 dark:text-rose-400">
          禁止
        </span>
      );
    }
    if (dec === 'ask') {
      return (
        <span className="px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-amber-500/15 text-amber-600 dark:text-amber-400">
          申请
        </span>
      );
    }
    return (
      <span className="px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
        放行
      </span>
    );
  };

  return (
    <div className="space-y-5">
      {/* Header matching .temp/intercept.png */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <ShieldAlert className="h-5 w-5 text-[var(--text-primary)]" />
          <div>
            <h1 className="text-[16px] font-semibold tracking-tight">拦截规则</h1>
            <p className="text-[12px] text-[var(--text-secondary)]">
              工具执行前与流量代理转发前按优先级（数字越小越先）逐条匹配，首条命中的规则生效
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <div className="inline-flex items-center gap-1.5 xf-input rounded-md px-2.5 py-1 text-[12px]">
            <Filter className="h-3.5 w-3.5 text-[var(--text-muted)]" />
            <select
              value={scopeFilter}
              onChange={(e) => setScopeFilter(e.target.value)}
              className="bg-transparent outline-none text-[12px]"
            >
              <option value="all">拦截范围：全部</option>
              <option value="global">仅全局规则</option>
              <option value="task">仅任务级临时加白</option>
            </select>
          </div>
          <button
            onClick={openCreateModal}
            className="xf-btn-primary inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md text-[12px] font-medium cursor-pointer"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>新建规则</span>
          </button>
          <button
            onClick={load}
            className="xf-btn-secondary p-1.5 rounded-md cursor-pointer"
            title="刷新"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {/* Main Intercept Rules Table (matching .temp/intercept.png) */}
      <div className="xf-surface rounded-xl overflow-hidden">
        <table className="w-full text-left border-collapse text-[12.5px]">
          <thead>
            <tr className="border-b xf-border bg-[var(--bg-canvas)] text-[11.5px] font-medium text-[var(--text-secondary)]">
              <th className="py-3 px-4 w-20">优先级</th>
              <th className="py-3 px-4">名称</th>
              <th className="py-3 px-4 w-28">目标</th>
              <th className="py-3 px-4 w-24">类型</th>
              <th className="py-3 px-4">模式</th>
              <th className="py-3 px-4 w-24">策略</th>
              <th className="py-3 px-4 w-20 text-center">命中</th>
              <th className="py-3 px-4 w-20">启用</th>
              <th className="py-3 px-4 w-24 text-right">操作</th>
            </tr>
          </thead>
          <tbody className="divide-y xf-border">
            {filteredRules.map((r) => (
              <tr key={r.rule_id} className={r.enabled ? 'hover:bg-[var(--bg-subtle)]/35' : 'opacity-50'}>
                <td className="py-3 px-4 font-mono font-medium tabular-nums">{r.priority}</td>
                <td className="py-3 px-4">
                  <div className="font-medium">{r.name}</div>
                  {r.scope_filter !== 'global' && (
                    <span className="inline-block mt-0.5 px-1.5 py-0.2 rounded text-[10px] font-mono bg-indigo-500/15 text-indigo-500">
                      任务限定: {r.scope_filter}
                    </span>
                  )}
                </td>
                <td className="py-3 px-4 text-[var(--text-secondary)]">
                  {TARGET_FIELD_LABEL[r.target_field] || r.target_field}
                </td>
                <td className="py-3 px-4 text-[var(--text-secondary)]">
                  {MATCH_TYPE_LABEL[r.match_type] || r.match_type}
                </td>
                <td className="py-3 px-4 max-w-[360px]">
                  <code className="block truncate px-2.5 py-1 rounded bg-[var(--bg-subtle)] font-mono text-[11.5px]">
                    {r.match_param_regex || `${r.match_tool} @ ${r.match_target_pattern}`}
                  </code>
                </td>
                <td className="py-3 px-4">{renderPolicyPill(r.decision)}</td>
                <td className="py-3 px-4 text-center font-mono text-[11.5px] text-[var(--text-muted)]">
                  {r.hit_count}
                </td>
                <td className="py-3 px-4">
                  <button
                    onClick={() => handleToggleRule(r)}
                    className={`w-9 h-5 rounded-full transition-colors relative cursor-pointer ${
                      r.enabled ? 'bg-[var(--text-primary)]' : 'bg-zinc-400/50'
                    }`}
                    title={r.enabled ? '点击禁用' : '点击启用'}
                  >
                    <span
                      className={`absolute top-0.5 h-4 w-4 rounded-full bg-[var(--bg-surface)] transition-transform ${
                        r.enabled ? 'left-4.5' : 'left-0.5'
                      }`}
                    />
                  </button>
                </td>
                <td className="py-3 px-4 text-right whitespace-nowrap">
                  <div className="inline-flex items-center gap-1.5">
                    <button
                      onClick={() => openEditModal(r)}
                      className="p-1.5 rounded hover:bg-[var(--bg-subtle)] text-[var(--text-secondary)] cursor-pointer"
                      title="编辑规则"
                    >
                      <Pencil className="h-3.5 w-3.5" />
                    </button>
                    <button
                      onClick={() => handleDeleteRule(r.rule_id)}
                      className="p-1.5 rounded hover:bg-rose-500/10 text-rose-500 cursor-pointer"
                      title="删除规则"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Bottom 2-Column Governance Controls: Resource Quotas & Circuit Breaker + Asset ACL */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* Four-Dimensional Resource Governor & Circuit Breaker */}
        {policy && (
          <div className="lg:col-span-7 xf-surface rounded-xl p-4 space-y-3.5">
            <div className="flex items-center justify-between pb-2.5 border-b xf-border">
              <div className="flex items-center gap-2">
                <Gauge className="h-4 w-4 text-indigo-500" />
                <span className="text-[13.5px] font-semibold">四维资源配额 &amp; 自动熔断器 (Resource Governor)</span>
              </div>
              <button
                onClick={handleSavePolicy}
                className="xf-btn-primary inline-flex items-center gap-1 px-3 py-1 rounded text-[11.5px] font-medium cursor-pointer"
              >
                <Save className="h-3.5 w-3.5" />
                <span>{policySaved ? '已生效' : '保存配额'}</span>
              </button>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 text-[12px]">
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">最大并发动作数</label>
                <input
                  type="number"
                  value={policy.max_concurrent_actions}
                  onChange={(e) => setPolicy({ ...policy, max_concurrent_actions: Number(e.target.value) })}
                  className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono"
                />
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">单主机代理限速 (RPS)</label>
                <input
                  type="number"
                  value={policy.max_http_rps}
                  onChange={(e) => setPolicy({ ...policy, max_http_rps: Number(e.target.value) })}
                  className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono"
                />
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">单任务流量上限 (MB)</label>
                <input
                  type="number"
                  value={policy.max_traffic_mb_per_task}
                  onChange={(e) => setPolicy({ ...policy, max_traffic_mb_per_task: Number(e.target.value) })}
                  className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono"
                />
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">单任务成本上限 ($)</label>
                <input
                  type="number"
                  step="0.5"
                  value={policy.max_cost_usd_per_task}
                  onChange={(e) => setPolicy({ ...policy, max_cost_usd_per_task: Number(e.target.value) })}
                  className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono"
                />
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">连续违规熔断阈值</label>
                <input
                  type="number"
                  value={policy.circuit_breaker_threshold}
                  onChange={(e) => setPolicy({ ...policy, circuit_breaker_threshold: Number(e.target.value) })}
                  className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono"
                />
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                  单账号关联凭据尝试上限 (防锁死)
                </label>
                <input
                  type="number"
                  min={1}
                  max={20}
                  value={policy.max_cred_attempts_per_account ?? 3}
                  onChange={(e) =>
                    setPolicy({ ...policy, max_cred_attempts_per_account: Number(e.target.value) })
                  }
                  className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono"
                />
              </div>
              <div className="flex items-end pb-1">
                <label className="flex items-center gap-2 cursor-pointer text-[12px]">
                  <input
                    type="checkbox"
                    checked={policy.circuit_breaker_enabled}
                    onChange={(e) => setPolicy({ ...policy, circuit_breaker_enabled: e.target.checked })}
                  />
                  <span>启用自动熔断暂停</span>
                </label>
              </div>
            </div>

            <div className="pt-2 border-t xf-border flex flex-wrap items-center justify-between gap-2 text-[11.5px]">
              <button
                type="button"
                onClick={async () => {
                  const res = await api.verifyAuditChain();
                  setAuditChain(res);
                }}
                className="xf-btn-secondary inline-flex items-center gap-1.5 px-2.5 py-1 rounded cursor-pointer"
              >
                <CheckCircle2 className="h-3.5 w-3.5 text-emerald-500" />
                <span>校验 SHA-256 防篡改审计链</span>
              </button>
              {auditChain && (
                <span
                  className={`font-mono ${
                    auditChain.valid
                      ? 'text-emerald-600 dark:text-emerald-400'
                      : 'text-rose-500 font-semibold'
                  }`}
                >
                  {auditChain.valid
                    ? `PASS · ${auditChain.checked_events}/${auditChain.total_events ?? auditChain.checked_events} 条审计记录完整无篡改${
                        auditChain.unchained_events
                          ? ` (${auditChain.unchained_events} 条历史事件未入链)`
                          : ''
                      }`
                    : `FAIL · ${auditChain.reason}`}
                </span>
              )}
            </div>
          </div>
        )}

        {/* Asset-Level ACL */}
        <div className="lg:col-span-5 xf-surface rounded-xl p-4 space-y-3">
          <div className="text-[13.5px] font-semibold">资产级准入控制 (Asset ACL)</div>
          <form onSubmit={handleAddAcl} className="space-y-2 text-[12px]">
            <div className="flex gap-2">
              <input
                value={aclPattern}
                onChange={(e) => setAclPattern(e.target.value)}
                placeholder="主机或网段 (如 prod-db.* 或 10.99.*)"
                required
                className="xf-input flex-1 rounded-md px-2.5 py-1.5 font-mono"
              />
              <select
                value={aclDecision}
                onChange={(e) => setAclDecision(e.target.value as 'ask' | 'deny' | 'allow')}
                className="xf-input rounded-md px-2 py-1.5"
              >
                <option value="deny">禁止</option>
                <option value="ask">申请</option>
                <option value="allow">放行</option>
              </select>
            </div>
            <div className="flex gap-2">
              <input
                value={aclReason}
                onChange={(e) => setAclReason(e.target.value)}
                placeholder="准入说明原因"
                required
                className="xf-input flex-1 rounded-md px-2.5 py-1.5"
              />
              <button type="submit" className="xf-btn-primary px-3 py-1.5 rounded-md cursor-pointer">
                添加
              </button>
            </div>
          </form>

          <div className="divide-y xf-border max-h-[160px] overflow-y-auto">
            {acls.map((a) => (
              <div key={a.acl_id} className="py-2 flex items-center justify-between text-[12px]">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="font-mono font-semibold">{a.target_pattern}</span>
                    {renderPolicyPill(a.decision)}
                  </div>
                  <div className="text-[11px] text-[var(--text-muted)] truncate">{a.reason}</div>
                </div>
                <button
                  onClick={async () => {
                    await api.deleteAssetAcl(a.acl_id);
                    await load();
                  }}
                  className="p-1 rounded text-rose-500 hover:bg-rose-500/10 cursor-pointer"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Create / Edit Rule Modal */}
      {modalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div className="fixed inset-0 bg-black/40 backdrop-blur-[1px]" onClick={() => setModalOpen(false)} />
          <form
            onSubmit={handleSaveRule}
            className="relative z-10 w-full max-w-xl xf-surface rounded-xl p-5 space-y-3.5 text-[12px]"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-[14px] font-semibold">
                {editingRuleId ? '编辑拦截规则' : '新建拦截规则'}
              </h3>
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                className="xf-btn-secondary p-1 rounded cursor-pointer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="grid grid-cols-3 gap-3">
              <div className="col-span-2">
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">规则名称 *</label>
                <input
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  required
                  placeholder="例如：破坏性命令需审批"
                  className="xf-input w-full rounded-md px-3 py-1.5"
                />
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">优先级 (越小越先)</label>
                <input
                  type="number"
                  value={priority}
                  onChange={(e) => setPriority(Number(e.target.value))}
                  className="xf-input w-full rounded-md px-3 py-1.5 font-mono"
                />
              </div>
            </div>

            <div className="grid grid-cols-3 gap-3">
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">匹配目标</label>
                <select
                  value={targetField}
                  onChange={(e) => setTargetField(e.target.value)}
                  className="xf-input w-full rounded-md px-2.5 py-1.5"
                >
                  <option value="input_content">输入内容</option>
                  <option value="target_host">目标主机</option>
                  <option value="tool_name">工具名称</option>
                  <option value="http_path">HTTP 路径</option>
                </select>
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">匹配类型</label>
                <select
                  value={matchType}
                  onChange={(e) => setMatchType(e.target.value)}
                  className="xf-input w-full rounded-md px-2.5 py-1.5"
                >
                  <option value="regex">正则</option>
                  <option value="substring">字符串</option>
                </select>
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">执行策略</label>
                <select
                  value={decision}
                  onChange={(e) => setDecision(e.target.value as 'ask' | 'deny' | 'allow')}
                  className="xf-input w-full rounded-md px-2.5 py-1.5"
                >
                  <option value="ask">申请 (人工审批)</option>
                  <option value="deny">禁止 (直接拦截)</option>
                  <option value="allow">放行</option>
                </select>
              </div>
            </div>

            <div>
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">匹配模式 (正则或字符串)</label>
              <input
                value={pattern}
                onChange={(e) => setPattern(e.target.value)}
                placeholder="例如：rm\s+-rf|mkfs|dd\s+if= 或 exfil"
                className="xf-input w-full rounded-md px-3 py-1.5 font-mono"
              />
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">限定工具名 (通配符)</label>
                <input
                  value={matchTool}
                  onChange={(e) => setMatchTool(e.target.value)}
                  className="xf-input w-full rounded-md px-3 py-1.5 font-mono"
                />
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">限定目标主机 (通配符)</label>
                <input
                  value={matchTargetPattern}
                  onChange={(e) => setMatchTargetPattern(e.target.value)}
                  className="xf-input w-full rounded-md px-3 py-1.5 font-mono"
                />
              </div>
            </div>

            <div>
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">阻断/审批提示说明</label>
              <input
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                placeholder="向审批员与 Agent 展示的阻断依据"
                className="xf-input w-full rounded-md px-3 py-1.5"
              />
            </div>

            {/* Live Match Tester */}
            <div className="p-3 rounded-lg bg-[var(--bg-canvas)] border xf-border space-y-1.5">
              <div className="flex items-center justify-between text-[11px]">
                <span className="text-[var(--text-secondary)]">在线规则测试样例：</span>
                {testMatchResult !== null && (
                  <span
                    className={`font-semibold ${
                      testMatchResult ? 'text-rose-500' : 'text-emerald-500'
                    }`}
                  >
                    {testMatchResult ? '命中该拦截规则' : '未命中'}
                  </span>
                )}
              </div>
              <input
                value={testSample}
                onChange={(e) => setTestSample(e.target.value)}
                placeholder="输入待测试的命令或路径文本..."
                className="xf-input w-full rounded px-2.5 py-1 font-mono text-[11.5px]"
              />
            </div>

            <div className="flex justify-end gap-2 pt-2 border-t xf-border">
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                className="xf-btn-secondary px-3 py-1.5 rounded-md cursor-pointer"
              >
                取消
              </button>
              <button type="submit" className="xf-btn-primary px-3.5 py-1.5 rounded-md cursor-pointer">
                保存规则
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
