import { useEffect, useState } from 'react';
import {
  CalendarClock,
  ListChecks,
  Play,
  Plus,
  RefreshCw,
  ShieldAlert,
  Trash2,
  Workflow,
  X,
} from 'lucide-react';
import { api } from '../lib/api';
import type {
  TaskCategoryItem,
  TaskTemplateItem,
  TriggerItem,
  TriggerRunItem,
} from '../types/api';
import { StatusBadge } from '../components/StatusBadge';

type WorkflowTab = 'templates' | 'triggers' | 'runs';

const errText = (err: unknown) => (err instanceof Error ? err.message : String(err));

const shortTime = (value?: string) =>
  value ? value.replace('T', ' ').replace('Z', '').slice(0, 19) : '—';

const TRIGGER_KINDS = ['cron', 'interval', 'webhook', 'event'] as const;

const TRIGGER_HINTS: Record<string, string> = {
  cron: '*/15 * * * *（分 时 日 月 周，UTC）',
  interval: '30s / 5m / 1h / 1d',
  webhook: '唯一 token，例如 ops-alert-2026',
  event: '事件类型、* 或通配符，例如 task.*',
};

function parseOptionalJsonObject(
  text: string,
  label: string,
): Record<string, unknown> | undefined {
  const trimmed = text.trim();
  if (!trimmed) return undefined;
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch (err) {
    throw new Error(`${label} 不是合法 JSON：${errText(err)}`);
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`${label} 必须是 JSON 对象（{...}）`);
  }
  return parsed as Record<string, unknown>;
}

function parseCommaList(text: string): string[] {
  return text
    .split(/[,，\n]/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function TabButton({
  active,
  onClick,
  icon: Icon,
  label,
}: {
  active: boolean;
  onClick: () => void;
  icon: typeof Workflow;
  label: string;
}) {
  return (
    <button
      onClick={onClick}
      className={`px-3.5 py-2 text-[12.5px] font-medium border-b-2 cursor-pointer inline-flex items-center gap-1.5 ${
        active
          ? 'border-[var(--accent-blue)] text-[var(--text-primary)] font-semibold'
          : 'border-transparent text-[var(--text-secondary)]'
      }`}
    >
      <Icon className="h-3.5 w-3.5" />
      <span>{label}</span>
    </button>
  );
}

export function WorkflowPage() {
  const [subTab, setSubTab] = useState<WorkflowTab>('templates');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const [templates, setTemplates] = useState<TaskTemplateItem[]>([]);
  const [categories, setCategories] = useState<TaskCategoryItem[]>([]);
  const [triggers, setTriggers] = useState<TriggerItem[]>([]);
  const [schedulerRunning, setSchedulerRunning] = useState(false);
  const [runs, setRuns] = useState<TriggerRunItem[]>([]);
  const [busyTriggerId, setBusyTriggerId] = useState('');

  // Template create form
  const [showTemplateForm, setShowTemplateForm] = useState(false);
  const [templateName, setTemplateName] = useState('');
  const [templateGoal, setTemplateGoal] = useState('');
  const [templateScopeText, setTemplateScopeText] = useState('{}');
  const [templateRoleId, setTemplateRoleId] = useState('');
  const [templateSkillsText, setTemplateSkillsText] = useState('');
  const [templateCategory, setTemplateCategory] = useState('');

  // Trigger create form
  const [showTriggerForm, setShowTriggerForm] = useState(false);
  const [triggerName, setTriggerName] = useState('');
  const [triggerKind, setTriggerKind] = useState<(typeof TRIGGER_KINDS)[number]>('cron');
  const [triggerExpr, setTriggerExpr] = useState('*/15 * * * *');
  const [triggerTemplateId, setTriggerTemplateId] = useState('');

  const flash = (message: string) => {
    setNotice(message);
    setError('');
  };
  const fail = (err: unknown) => {
    setError(errText(err));
    setNotice('');
  };

  const loadTemplates = async () => {
    const res = await api.listTaskTemplates();
    setTemplates(res.templates);
    setCategories(res.categories);
  };

  const loadTriggers = async () => {
    const res = await api.listTriggers();
    setTriggers(res.triggers);
    setSchedulerRunning(res.scheduler_running);
  };

  const loadRuns = async () => {
    const res = await api.listTriggerRuns('', 50);
    setRuns(res.runs);
  };

  const loadAll = async () => {
    setLoading(true);
    try {
      await Promise.all([loadTemplates(), loadTriggers()]);
      if (subTab === 'runs') await loadRuns();
    } catch (err) {
      fail(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAll();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    setError('');
    setNotice('');
    if (subTab === 'runs') loadRuns().catch((err) => fail(err));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [subTab]);

  const refresh = async () => {
    setError('');
    setNotice('');
    await loadAll();
  };

  // ------------------------------------------------------------- templates
  const handleCreateTemplate = async () => {
    setError('');
    setNotice('');
    if (!templateName.trim()) {
      fail(new Error('模板名称不能为空'));
      return;
    }
    let scope: Record<string, unknown> | undefined;
    try {
      scope = parseOptionalJsonObject(templateScopeText, 'scope');
    } catch (err) {
      fail(err);
      return;
    }
    setLoading(true);
    try {
      const created = await api.createTaskTemplate({
        name: templateName.trim(),
        goal: templateGoal.trim(),
        scope,
        role_id: templateRoleId.trim(),
        skills: parseCommaList(templateSkillsText),
        category: templateCategory,
      });
      flash(`任务模板「${created.name}」已创建（nkey: ${created.nkey}）`);
      setTemplateName('');
      setTemplateGoal('');
      setTemplateScopeText('{}');
      setTemplateRoleId('');
      setTemplateSkillsText('');
      setTemplateCategory('');
      setShowTemplateForm(false);
      await loadTemplates();
    } catch (err) {
      fail(err);
    } finally {
      setLoading(false);
    }
  };

  const handleDeleteTemplate = async (template: TaskTemplateItem) => {
    if (!window.confirm(`确认删除任务模板「${template.name}」？`)) return;
    setError('');
    setNotice('');
    try {
      await api.deleteTaskTemplate(template.template_id);
      flash(`已删除任务模板「${template.name}」`);
      await loadTemplates();
      await loadTriggers();
    } catch (err) {
      fail(err);
    }
  };

  // ------------------------------------------------------------- triggers
  const handleCreateTrigger = async () => {
    setError('');
    setNotice('');
    if (!triggerName.trim()) {
      fail(new Error('触发器名称不能为空'));
      return;
    }
    if (!triggerExpr.trim()) {
      fail(new Error('触发器表达式 expr 不能为空'));
      return;
    }
    setLoading(true);
    try {
      const created = await api.createTrigger({
        name: triggerName.trim(),
        kind: triggerKind,
        expr: triggerExpr.trim(),
        template_id: triggerTemplateId,
      });
      flash(
        `触发器「${created.name}」已创建，下次运行：${created.next_run_at ? shortTime(created.next_run_at) : '按事件/Webhook 触发'}`,
      );
      setTriggerName('');
      setTriggerExpr(triggerKind === 'cron' ? '*/15 * * * *' : '');
      setTriggerTemplateId('');
      setShowTriggerForm(false);
      await loadTriggers();
    } catch (err) {
      fail(err);
    } finally {
      setLoading(false);
    }
  };

  const handleRunTrigger = async (trigger: TriggerItem) => {
    setBusyTriggerId(trigger.trigger_id);
    setError('');
    setNotice('');
    try {
      const res = await api.runTrigger(trigger.trigger_id);
      if (res.status === 'succeeded' || res.status === 'success' || res.status === 'completed') {
        flash(`触发器「${trigger.name}」已运行：${res.run_id}（${res.status}）`);
      } else {
        setError(`触发器「${trigger.name}」运行状态 ${res.status}：${res.detail || '无详情'}`);
      }
      await Promise.all([loadTriggers(), loadRuns()]);
    } catch (err) {
      fail(err);
    } finally {
      setBusyTriggerId('');
    }
  };

  const handleDeleteTrigger = async (trigger: TriggerItem) => {
    if (!window.confirm(`确认删除触发器「${trigger.name}」？运行历史会保留。`)) return;
    setError('');
    setNotice('');
    try {
      await api.deleteTrigger(trigger.trigger_id);
      flash(`已删除触发器「${trigger.name}」`);
      await loadTriggers();
    } catch (err) {
      fail(err);
    }
  };

  const kindHint = TRIGGER_HINTS[triggerKind] || '';

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <Workflow className="h-5 w-5 text-indigo-500" />
          <div>
            <h1 className="text-[16px] font-semibold tracking-tight">模板与触发（Templates / Triggers / Runs）</h1>
            <p className="text-[12px] text-[var(--text-secondary)]">
              预置任务模板（目标 / 范围 / 角色 / 技能）、Cron / Interval / Webhook / Event 触发器与运行历史
            </p>
          </div>
        </div>
        <button onClick={refresh} className="xf-btn-secondary p-1.5 rounded-md cursor-pointer" title="刷新">
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
        </button>
      </div>

      <div className="flex items-center gap-1 border-b xf-border flex-wrap">
        <TabButton
          active={subTab === 'templates'}
          onClick={() => setSubTab('templates')}
          icon={Workflow}
          label={`任务模板 (${templates.length})`}
        />
        <TabButton
          active={subTab === 'triggers'}
          onClick={() => setSubTab('triggers')}
          icon={CalendarClock}
          label={`触发器 (${triggers.length})`}
        />
        <TabButton
          active={subTab === 'runs'}
          onClick={() => setSubTab('runs')}
          icon={ListChecks}
          label={`运行历史 (${runs.length})`}
        />
      </div>

      {(error || notice) && (
        <div
          className={`p-2.5 rounded-md border text-[12px] flex items-start gap-2 ${
            error
              ? 'border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-400'
              : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
          }`}
        >
          {error ? <ShieldAlert className="h-4 w-4 shrink-0" /> : <Workflow className="h-4 w-4 shrink-0" />}
          <span className="break-all">{error || notice}</span>
        </div>
      )}

      {/* ---------------- Templates ---------------- */}
      {subTab === 'templates' && (
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-[13.5px] font-semibold">任务模板（{templates.length}）</h2>
            <button
              onClick={() => setShowTemplateForm((open) => !open)}
              className="xf-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer"
            >
              <Plus className="h-3.5 w-3.5" />
              <span>{showTemplateForm ? '收起表单' : '新建任务模板'}</span>
            </button>
          </div>

          {showTemplateForm && (
            <div className="xf-surface rounded-xl p-4 space-y-3 text-[12px]">
              <div className="flex items-center justify-between">
                <div className="font-semibold text-[13px]">新建任务模板</div>
                <button
                  onClick={() => setShowTemplateForm(false)}
                  className="xf-btn-secondary p-1 rounded cursor-pointer"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div>
                  <label className="block text-[11px] text-[var(--text-secondary)] mb-1">模板名称 *</label>
                  <input
                    value={templateName}
                    onChange={(e) => setTemplateName(e.target.value)}
                    placeholder="如：企业边界快速评估"
                    className="xf-input w-full rounded-md px-2.5 py-1.5"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-[var(--text-secondary)] mb-1">分类 category</label>
                  <select
                    value={templateCategory}
                    onChange={(e) => setTemplateCategory(e.target.value)}
                    className="xf-input w-full rounded-md px-2.5 py-1.5"
                  >
                    <option value="">（默认分类）</option>
                    {categories.map((category) => (
                      <option key={category.category_id} value={category.nkey}>
                        {category.name} ({category.nkey})
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-[11px] text-[var(--text-secondary)] mb-1">角色 role_id（可选）</label>
                  <input
                    value={templateRoleId}
                    onChange={(e) => setTemplateRoleId(e.target.value)}
                    placeholder="留空 = 默认角色"
                    className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono"
                  />
                </div>
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">目标任务 goal</label>
                <input
                  value={templateGoal}
                  onChange={(e) => setTemplateGoal(e.target.value)}
                  placeholder="模板展开后的 raw_goal"
                  className="xf-input w-full rounded-md px-2.5 py-1.5"
                />
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                  scope（JSON 对象，默认空即可；由任务创建时覆盖）
                </label>
                <textarea
                  value={templateScopeText}
                  onChange={(e) => setTemplateScopeText(e.target.value)}
                  rows={3}
                  className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono text-[11px]"
                />
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">技能 skills（逗号分隔）</label>
                <input
                  value={templateSkillsText}
                  onChange={(e) => setTemplateSkillsText(e.target.value)}
                  placeholder="web-recon, api-security"
                  className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono"
                />
              </div>
              <div className="flex justify-end gap-2">
                <button
                  onClick={() => setShowTemplateForm(false)}
                  className="xf-btn-secondary px-3 py-1.5 rounded-md cursor-pointer"
                >
                  取消
                </button>
                <button
                  onClick={handleCreateTemplate}
                  disabled={loading}
                  className="xf-btn-primary px-3.5 py-1.5 rounded-md font-medium cursor-pointer disabled:opacity-50"
                >
                  创建模板
                </button>
              </div>
            </div>
          )}

          <div className="xf-surface rounded-xl overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-[11.5px]">
                <thead>
                  <tr className="border-b xf-border bg-[var(--bg-subtle)]/50 text-[10.5px] text-[var(--text-muted)]">
                    <th className="text-left px-3 py-2 font-medium">名称 / nkey</th>
                    <th className="text-left px-3 py-2 font-medium">角色</th>
                    <th className="text-left px-3 py-2 font-medium">分类</th>
                    <th className="text-left px-3 py-2 font-medium">目标 goal</th>
                    <th className="text-left px-3 py-2 font-medium">启用</th>
                    <th className="text-right px-3 py-2 font-medium">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y xf-border">
                  {templates.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-3 py-8 text-center text-[12px] text-[var(--text-muted)]">
                        {loading ? '加载中…' : '暂无任务模板'}
                      </td>
                    </tr>
                  ) : (
                    templates.map((template) => (
                      <tr key={template.template_id} className="hover:bg-[var(--bg-subtle)]/40">
                        <td className="px-3 py-1.5">
                          <div className="font-semibold">{template.name}</div>
                          <div className="font-mono text-[10.5px] text-[var(--text-muted)]">{template.nkey}</div>
                        </td>
                        <td className="px-3 py-1.5 font-mono text-[11px] text-[var(--text-secondary)]">
                          {template.role_id || '—'}
                        </td>
                        <td className="px-3 py-1.5 font-mono text-[11px] text-[var(--text-secondary)]">
                          {template.category || '—'}
                        </td>
                        <td className="px-3 py-1.5 text-[var(--text-secondary)] max-w-[320px]">
                          <span className="line-clamp-2" title={template.goal}>
                            {template.goal || '—'}
                          </span>
                        </td>
                        <td className="px-3 py-1.5">
                          <span
                            className={`px-2 py-0.5 rounded-full text-[10.5px] font-semibold ${
                              template.enabled
                                ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                                : 'bg-zinc-500/15 text-zinc-500'
                            }`}
                          >
                            {template.enabled ? '已启用' : '已停用'}
                          </span>
                        </td>
                        <td className="px-3 py-1.5 text-right">
                          <button
                            onClick={() => handleDeleteTemplate(template)}
                            className="p-1 rounded hover:bg-rose-500/10 text-rose-500 cursor-pointer"
                            title="删除模板"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* ---------------- Triggers ---------------- */}
      {subTab === 'triggers' && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-[11.5px] text-[var(--text-secondary)]">
              <span className="font-semibold text-[13px]">触发器（{triggers.length}）</span>
              <span
                className={`px-2 py-0.5 rounded-full text-[10.5px] font-semibold ${
                  schedulerRunning
                    ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                    : 'bg-amber-500/15 text-amber-600 dark:text-amber-400'
                }`}
              >
                调度器{schedulerRunning ? '运行中' : '未启动'}
              </span>
            </div>
            <button
              onClick={() => setShowTriggerForm((open) => !open)}
              className="xf-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer"
            >
              <Plus className="h-3.5 w-3.5" />
              <span>{showTriggerForm ? '收起表单' : '新建触发器'}</span>
            </button>
          </div>

          {showTriggerForm && (
            <div className="xf-surface rounded-xl p-4 space-y-3 text-[12px]">
              <div className="flex items-center justify-between">
                <div className="font-semibold text-[13px]">新建触发器</div>
                <button
                  onClick={() => setShowTriggerForm(false)}
                  className="xf-btn-secondary p-1 rounded cursor-pointer"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] text-[var(--text-secondary)] mb-1">名称 *</label>
                  <input
                    value={triggerName}
                    onChange={(e) => setTriggerName(e.target.value)}
                    placeholder="如：每日 02:00 资产巡检"
                    className="xf-input w-full rounded-md px-2.5 py-1.5"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-[var(--text-secondary)] mb-1">类型 kind *</label>
                  <select
                    value={triggerKind}
                    onChange={(e) => {
                      const next = e.target.value as (typeof TRIGGER_KINDS)[number];
                      setTriggerKind(next);
                      setTriggerExpr(next === 'cron' ? '*/15 * * * *' : '');
                    }}
                    className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono"
                  >
                    {TRIGGER_KINDS.map((kind) => (
                      <option key={kind} value={kind}>
                        {kind}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                    表达式 expr *（{kindHint}）
                  </label>
                  <input
                    value={triggerExpr}
                    onChange={(e) => setTriggerExpr(e.target.value)}
                    placeholder={kindHint}
                    className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-[var(--text-secondary)] mb-1">关联任务模板 template_id（可选）</label>
                  <select
                    value={triggerTemplateId}
                    onChange={(e) => setTriggerTemplateId(e.target.value)}
                    className="xf-input w-full rounded-md px-2.5 py-1.5"
                  >
                    <option value="">— 不绑定模板 —</option>
                    {templates.map((template) => (
                      <option key={template.template_id} value={template.template_id}>
                        {template.name} ({template.nkey})
                      </option>
                    ))}
                  </select>
                </div>
              </div>
              <div className="flex justify-end gap-2">
                <button
                  onClick={() => setShowTriggerForm(false)}
                  className="xf-btn-secondary px-3 py-1.5 rounded-md cursor-pointer"
                >
                  取消
                </button>
                <button
                  onClick={handleCreateTrigger}
                  disabled={loading}
                  className="xf-btn-primary px-3.5 py-1.5 rounded-md font-medium cursor-pointer disabled:opacity-50"
                >
                  创建触发器
                </button>
              </div>
            </div>
          )}

          <div className="xf-surface rounded-xl overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-[11.5px]">
                <thead>
                  <tr className="border-b xf-border bg-[var(--bg-subtle)]/50 text-[10.5px] text-[var(--text-muted)]">
                    <th className="text-left px-3 py-2 font-medium">名称</th>
                    <th className="text-left px-3 py-2 font-medium">类型</th>
                    <th className="text-left px-3 py-2 font-medium">表达式</th>
                    <th className="text-left px-3 py-2 font-medium">绑定模板</th>
                    <th className="text-left px-3 py-2 font-medium">启用</th>
                    <th className="text-left px-3 py-2 font-medium">下次运行</th>
                    <th className="text-right px-3 py-2 font-medium">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y xf-border">
                  {triggers.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="px-3 py-8 text-center text-[12px] text-[var(--text-muted)]">
                        {loading ? '加载中…' : '暂无触发器'}
                      </td>
                    </tr>
                  ) : (
                    triggers.map((trigger) => {
                      const boundTemplate = templates.find(
                        (template) => template.template_id === trigger.template_id,
                      );
                      return (
                        <tr key={trigger.trigger_id} className="hover:bg-[var(--bg-subtle)]/40">
                          <td className="px-3 py-1.5">
                            <div className="font-semibold">{trigger.name}</div>
                            <div className="font-mono text-[10.5px] text-[var(--text-muted)]">{trigger.trigger_id}</div>
                          </td>
                          <td className="px-3 py-1.5 font-mono">{trigger.kind}</td>
                          <td className="px-3 py-1.5 font-mono text-[11px] text-[var(--text-secondary)] max-w-[260px]">
                            <span className="line-clamp-2" title={trigger.expr}>
                              {trigger.expr || '—'}
                            </span>
                          </td>
                          <td className="px-3 py-1.5 text-[11px] text-[var(--text-secondary)]">
                            {boundTemplate ? boundTemplate.name : trigger.template_id || '—'}
                          </td>
                          <td className="px-3 py-1.5">
                            <span
                              className={`px-2 py-0.5 rounded-full text-[10.5px] font-semibold ${
                                trigger.enabled
                                  ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                                  : 'bg-zinc-500/15 text-zinc-500'
                              }`}
                            >
                              {trigger.enabled ? '已启用' : '已停用'}
                            </span>
                          </td>
                          <td className="px-3 py-1.5 text-[10.5px] text-[var(--text-muted)]">
                            {trigger.next_run_at ? shortTime(trigger.next_run_at) : '事件 / Webhook'}
                          </td>
                          <td className="px-3 py-1.5">
                            <div className="flex items-center justify-end gap-1.5">
                              <button
                                onClick={() => handleRunTrigger(trigger)}
                                disabled={busyTriggerId === trigger.trigger_id}
                                className="xf-btn-secondary inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] cursor-pointer disabled:opacity-50"
                              >
                                <Play className="h-3 w-3" />
                                <span>运行</span>
                              </button>
                              <button
                                onClick={() => handleDeleteTrigger(trigger)}
                                className="p-1 rounded hover:bg-rose-500/10 text-rose-500 cursor-pointer"
                                title="删除触发器"
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>
          <p className="text-[11px] text-[var(--text-muted)]">
            手动「运行」仅对启用状态触发器有效；循环服务由后端调度器负责（未启动时只能手动运行）。
          </p>
        </div>
      )}

      {/* ---------------- Runs ---------------- */}
      {subTab === 'runs' && (
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-[13.5px] font-semibold">触发器运行历史（最近 {runs.length} 条）</h2>
            <button
              onClick={() => loadRuns().catch((err) => fail(err))}
              className="xf-btn-secondary px-2.5 py-1 rounded-md text-[11.5px] cursor-pointer"
            >
              刷新
            </button>
          </div>
          <div className="xf-surface rounded-xl overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-[11.5px]">
                <thead>
                  <tr className="border-b xf-border bg-[var(--bg-subtle)]/50 text-[10.5px] text-[var(--text-muted)]">
                    <th className="text-left px-3 py-2 font-medium">run_id</th>
                    <th className="text-left px-3 py-2 font-medium">trigger_id</th>
                    <th className="text-left px-3 py-2 font-medium">状态</th>
                    <th className="text-left px-3 py-2 font-medium">详情</th>
                    <th className="text-left px-3 py-2 font-medium">开始</th>
                    <th className="text-left px-3 py-2 font-medium">结束</th>
                  </tr>
                </thead>
                <tbody className="divide-y xf-border">
                  {runs.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-3 py-8 text-center text-[12px] text-[var(--text-muted)]">
                        {loading ? '加载中…' : '暂无触发器运行记录'}
                      </td>
                    </tr>
                  ) : (
                    runs.map((run) => (
                      <tr key={run.run_id} className="hover:bg-[var(--bg-subtle)]/40">
                        <td className="px-3 py-1.5 font-mono text-[10.5px] text-[var(--text-muted)]">{run.run_id}</td>
                        <td className="px-3 py-1.5 font-mono text-[11px]">{run.trigger_id}</td>
                        <td className="px-3 py-1.5">
                          <StatusBadge status={run.status} size="xs" />
                        </td>
                        <td className="px-3 py-1.5 text-[var(--text-secondary)] max-w-[420px]">
                          <span className="line-clamp-2" title={run.detail}>
                            {run.detail || '—'}
                          </span>
                        </td>
                        <td className="px-3 py-1.5 text-[10.5px] text-[var(--text-muted)]">{shortTime(run.started_at)}</td>
                        <td className="px-3 py-1.5 text-[10.5px] text-[var(--text-muted)]">{shortTime(run.finished_at)}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
