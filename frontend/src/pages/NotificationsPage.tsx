import { useEffect, useState } from 'react';
import {
  Bell,
  ListChecks,
  Plus,
  RefreshCw,
  Send,
  ShieldAlert,
  Trash2,
  X,
} from 'lucide-react';
import { api } from '../lib/api';
import type {
  NotifyChannelItem,
  NotifyDeliveryItem,
  NotifyEventItem,
  NotifyMeta,
} from '../types/api';
import { StatusBadge } from '../components/StatusBadge';

type NotifyTab = 'channels' | 'events' | 'deliveries';

const errText = (err: unknown) => (err instanceof Error ? err.message : String(err));

const shortTime = (value?: string) =>
  value ? value.replace('T', ' ').replace('Z', '').slice(0, 19) : '—';

function severityClass(value: string) {
  const severity = (value || '').toLowerCase();
  if (severity === 'critical' || severity === 'high') return 'text-rose-600 dark:text-rose-400';
  if (severity === 'medium') return 'text-amber-600 dark:text-amber-400';
  return 'text-emerald-600 dark:text-emerald-400';
}

function parseCommaList(text: string): string[] {
  return text
    .split(/[,，\n]/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function parseJsonObject(text: string, label: string): Record<string, unknown> {
  const trimmed = text.trim();
  if (!trimmed) return {};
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

function TabButton({
  active,
  onClick,
  icon: Icon,
  label,
}: {
  active: boolean;
  onClick: () => void;
  icon: typeof Bell;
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

export function NotificationsPage() {
  const [subTab, setSubTab] = useState<NotifyTab>('channels');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const [meta, setMeta] = useState<NotifyMeta | null>(null);
  const [channels, setChannels] = useState<NotifyChannelItem[]>([]);
  const [events, setEvents] = useState<NotifyEventItem[]>([]);
  const [deliveries, setDeliveries] = useState<NotifyDeliveryItem[]>([]);
  const [busyChannelId, setBusyChannelId] = useState('');

  const [showChannelForm, setShowChannelForm] = useState(false);
  const [channelKind, setChannelKind] = useState('webhook');
  const [channelName, setChannelName] = useState('');
  const [channelConfigText, setChannelConfigText] = useState('{}');
  const [channelMinSeverity, setChannelMinSeverity] = useState('info');
  const [channelEventFilter, setChannelEventFilter] = useState('');

  const flash = (message: string) => {
    setNotice(message);
    setError('');
  };
  const fail = (err: unknown) => {
    setError(errText(err));
    setNotice('');
  };

  const loadMeta = async () => {
    try {
      const res = await api.getNotifyMeta();
      setMeta(res);
      if (res.kinds.length > 0 && !res.kinds.includes(channelKind)) {
        setChannelKind(res.kinds[0]);
      }
    } catch (err) {
      fail(err);
    }
  };

  const loadChannels = async () => {
    setLoading(true);
    try {
      const res = await api.listNotifyChannels();
      setChannels(res.channels);
    } catch (err) {
      setChannels([]);
      fail(err);
    } finally {
      setLoading(false);
    }
  };

  const loadEvents = async () => {
    setLoading(true);
    try {
      const res = await api.listNotifyEvents(50);
      setEvents(res.events);
    } catch (err) {
      setEvents([]);
      fail(err);
    } finally {
      setLoading(false);
    }
  };

  const loadDeliveries = async () => {
    setLoading(true);
    try {
      const res = await api.listNotifyDeliveries(50);
      setDeliveries(res.deliveries);
    } catch (err) {
      setDeliveries([]);
      fail(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    setError('');
    setNotice('');
    if (subTab === 'channels') {
      loadMeta();
      loadChannels();
    } else if (subTab === 'events') {
      loadEvents();
    } else {
      loadDeliveries();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [subTab]);

  const refresh = async () => {
    setError('');
    setNotice('');
    if (subTab === 'channels') {
      await loadMeta();
      await loadChannels();
    } else if (subTab === 'events') await loadEvents();
    else await loadDeliveries();
  };

  const handleAddChannel = async () => {
    setError('');
    setNotice('');
    if (!channelName.trim()) {
      fail(new Error('通知渠道名称不能为空'));
      return;
    }
    let config: Record<string, unknown>;
    try {
      config = parseJsonObject(channelConfigText, 'config');
    } catch (err) {
      fail(err);
      return;
    }
    setLoading(true);
    try {
      await api.addNotifyChannel({
        kind: channelKind,
        name: channelName.trim(),
        config,
        min_severity: channelMinSeverity,
        event_filter: parseCommaList(channelEventFilter),
      });
      flash(`通知渠道「${channelName.trim()}」已创建`);
      setChannelName('');
      setChannelConfigText('{}');
      setChannelEventFilter('');
      setShowChannelForm(false);
      await loadChannels();
    } catch (err) {
      fail(err);
    } finally {
      setLoading(false);
    }
  };

  const handleToggleChannel = async (channel: NotifyChannelItem) => {
    setBusyChannelId(channel.channel_id);
    setError('');
    setNotice('');
    try {
      await api.updateNotifyChannel(channel.channel_id, { enabled: !channel.enabled });
      flash(`通知渠道「${channel.name}」已${channel.enabled ? '停用' : '启用'}`);
      await loadChannels();
    } catch (err) {
      fail(err);
    } finally {
      setBusyChannelId('');
    }
  };

  const handleChangeSeverity = async (channel: NotifyChannelItem, severity: string) => {
    setBusyChannelId(channel.channel_id);
    setError('');
    setNotice('');
    try {
      await api.updateNotifyChannel(channel.channel_id, { min_severity: severity });
      flash(`通知渠道「${channel.name}」最低等级已设为 ${severity}`);
      await loadChannels();
    } catch (err) {
      fail(err);
    } finally {
      setBusyChannelId('');
    }
  };

  const handleTestChannel = async (channel: NotifyChannelItem) => {
    setBusyChannelId(channel.channel_id);
    setError('');
    setNotice('');
    try {
      const res = await api.testNotifyChannel(channel.channel_id);
      if (res.ok) {
        flash(`测试消息已发送：${channel.name}（kept ${res.kept}）`);
      } else {
        setError(`测试发送失败：${res.error || '未知错误'}`);
      }
    } catch (err) {
      fail(err);
    } finally {
      setBusyChannelId('');
    }
  };

  const handleDeleteChannel = async (channel: NotifyChannelItem) => {
    if (!window.confirm(`确认删除通知渠道「${channel.name}」？历史事件与投递记录会保留。`)) return;
    setBusyChannelId(channel.channel_id);
    setError('');
    setNotice('');
    try {
      await api.deleteNotifyChannel(channel.channel_id);
      flash(`已删除通知渠道「${channel.name}」`);
      await loadChannels();
    } catch (err) {
      fail(err);
    } finally {
      setBusyChannelId('');
    }
  };

  const kinds = meta?.kinds ?? [];
  const severities = meta?.severities ?? ['info', 'low', 'medium', 'high', 'critical'];
  const eventTypes = meta?.event_types ?? [];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <Bell className="h-5 w-5 text-indigo-500" />
          <div>
            <h1 className="text-[16px] font-semibold tracking-tight">通知中心（Channels / Events / Deliveries）</h1>
            <p className="text-[12px] text-[var(--text-secondary)]">
              钉钉 / 飞书 / 企业微信 / Telegram / 邮件 / Webhook 多渠道分发，按严重级别与事件类型过滤
            </p>
          </div>
        </div>
        <button onClick={refresh} className="xf-btn-secondary p-1.5 rounded-md cursor-pointer" title="刷新">
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
        </button>
      </div>

      <div className="flex items-center gap-1 border-b xf-border flex-wrap">
        <TabButton
          active={subTab === 'channels'}
          onClick={() => setSubTab('channels')}
          icon={Bell}
          label={`通知渠道 (${channels.length})`}
        />
        <TabButton
          active={subTab === 'events'}
          onClick={() => setSubTab('events')}
          icon={ListChecks}
          label={`通知事件 (${events.length})`}
        />
        <TabButton
          active={subTab === 'deliveries'}
          onClick={() => setSubTab('deliveries')}
          icon={Send}
          label={`投递记录 (${deliveries.length})`}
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
          {error ? <ShieldAlert className="h-4 w-4 shrink-0" /> : <Bell className="h-4 w-4 shrink-0" />}
          <span className="break-all">{error || notice}</span>
        </div>
      )}

      {/* ---------------- Channels ---------------- */}
      {subTab === 'channels' && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-[var(--text-muted)]">
              <span>可用渠道类型：</span>
              {kinds.length === 0 ? (
                <span>加载中…</span>
              ) : (
                kinds.map((kind) => (
                  <span key={kind} className="px-1.5 py-0.5 rounded font-mono bg-[var(--bg-canvas)] border xf-border">
                    {kind}
                  </span>
                ))
              )}
            </div>
            <button
              onClick={() => setShowChannelForm((open) => !open)}
              className="xf-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer"
            >
              <Plus className="h-3.5 w-3.5" />
              <span>{showChannelForm ? '收起表单' : '新增通知渠道'}</span>
            </button>
          </div>

          {showChannelForm && (
            <div className="xf-surface rounded-xl p-4 space-y-3 text-[12px]">
              <div className="flex items-center justify-between">
                <div className="font-semibold text-[13px]">新增通知渠道</div>
                <button
                  onClick={() => setShowChannelForm(false)}
                  className="xf-btn-secondary p-1 rounded cursor-pointer"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div>
                  <label className="block text-[11px] text-[var(--text-secondary)] mb-1">渠道类型 *</label>
                  <select
                    value={channelKind}
                    onChange={(e) => setChannelKind(e.target.value)}
                    className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono"
                  >
                    {kinds.map((kind) => (
                      <option key={kind} value={kind}>
                        {kind}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-[11px] text-[var(--text-secondary)] mb-1">名称 *</label>
                  <input
                    value={channelName}
                    onChange={(e) => setChannelName(e.target.value)}
                    placeholder="如：安全值班群"
                    className="xf-input w-full rounded-md px-2.5 py-1.5"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-[var(--text-secondary)] mb-1">最低严重级别</label>
                  <select
                    value={channelMinSeverity}
                    onChange={(e) => setChannelMinSeverity(e.target.value)}
                    className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono"
                  >
                    {severities.map((severity) => (
                      <option key={severity} value={severity}>
                        {severity}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                  config（JSON 对象，按渠道类型填写 webhook / token / 地址等；保存后只显示掩码）
                </label>
                <textarea
                  value={channelConfigText}
                  onChange={(e) => setChannelConfigText(e.target.value)}
                  rows={4}
                  placeholder='webhook: {"url":"https://..."} · telegram: {"bot_token":"...","chat_id":"..."}'
                  className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono text-[11px]"
                />
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                  事件过滤 event_filter（逗号分隔，留空 = 全部）
                </label>
                <input
                  value={channelEventFilter}
                  onChange={(e) => setChannelEventFilter(e.target.value)}
                  placeholder={eventTypes.slice(0, 3).join(', ')}
                  className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono"
                />
              </div>
              <div className="flex justify-end gap-2">
                <button
                  onClick={() => setShowChannelForm(false)}
                  className="xf-btn-secondary px-3 py-1.5 rounded-md cursor-pointer"
                >
                  取消
                </button>
                <button
                  onClick={handleAddChannel}
                  disabled={loading}
                  className="xf-btn-primary px-3.5 py-1.5 rounded-md font-medium cursor-pointer disabled:opacity-50"
                >
                  创建渠道
                </button>
              </div>
            </div>
          )}

          <div className="xf-surface rounded-xl overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-[11.5px]">
                <thead>
                  <tr className="border-b xf-border bg-[var(--bg-subtle)]/50 text-[10.5px] text-[var(--text-muted)]">
                    <th className="text-left px-3 py-2 font-medium">渠道</th>
                    <th className="text-left px-3 py-2 font-medium">config（掩码）</th>
                    <th className="text-left px-3 py-2 font-medium">最低等级</th>
                    <th className="text-left px-3 py-2 font-medium">事件过滤</th>
                    <th className="text-left px-3 py-2 font-medium">启用</th>
                    <th className="text-left px-3 py-2 font-medium">最近发送</th>
                    <th className="text-right px-3 py-2 font-medium">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y xf-border">
                  {channels.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="px-3 py-8 text-center text-[12px] text-[var(--text-muted)]">
                        {loading ? '加载中…' : '暂无通知渠道'}
                      </td>
                    </tr>
                  ) : (
                    channels.map((channel) => (
                      <tr key={channel.channel_id} className="hover:bg-[var(--bg-subtle)]/40">
                        <td className="px-3 py-1.5">
                          <div className="font-semibold">{channel.name}</div>
                          <div className="font-mono text-[10.5px] text-[var(--text-muted)]">
                            {channel.kind} · {channel.channel_id}
                          </div>
                        </td>
                        <td className="px-3 py-1.5 font-mono text-[10.5px] text-[var(--text-secondary)] max-w-[300px]">
                          <span className="line-clamp-2" title={JSON.stringify(channel.config)}>
                            {JSON.stringify(channel.config)}
                          </span>
                        </td>
                        <td className="px-3 py-1.5">
                          <select
                            value={channel.min_severity}
                            onChange={(e) => handleChangeSeverity(channel, e.target.value)}
                            disabled={busyChannelId === channel.channel_id}
                            className="xf-input rounded px-2 py-0.5 text-[11px] font-mono"
                          >
                            {severities.map((severity) => (
                              <option key={severity} value={severity}>
                                {severity}
                              </option>
                            ))}
                          </select>
                        </td>
                        <td className="px-3 py-1.5 font-mono text-[10.5px] text-[var(--text-secondary)] max-w-[180px]">
                          <span className="line-clamp-2">
                            {(channel.event_filter || []).join(', ') || '全部'}
                          </span>
                        </td>
                        <td className="px-3 py-1.5">
                          <button
                            onClick={() => handleToggleChannel(channel)}
                            disabled={busyChannelId === channel.channel_id}
                            className={`px-2.5 py-0.5 rounded-full text-[11px] font-medium cursor-pointer disabled:opacity-50 ${
                              channel.enabled
                                ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                                : 'bg-zinc-500/20 text-zinc-500'
                            }`}
                          >
                            {channel.enabled ? '已启用' : '已停用'}
                          </button>
                        </td>
                        <td className="px-3 py-1.5 text-[10.5px] text-[var(--text-muted)]">{shortTime(channel.last_sent_at)}</td>
                        <td className="px-3 py-1.5">
                          <div className="flex items-center justify-end gap-1.5">
                            <button
                              onClick={() => handleTestChannel(channel)}
                              disabled={busyChannelId === channel.channel_id}
                              className="xf-btn-secondary px-2 py-0.5 rounded text-[11px] cursor-pointer disabled:opacity-50"
                            >
                              测试
                            </button>
                            <button
                              onClick={() => handleDeleteChannel(channel)}
                              disabled={busyChannelId === channel.channel_id}
                              className="p-1 rounded hover:bg-rose-500/10 text-rose-500 cursor-pointer disabled:opacity-50"
                              title="删除渠道"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
          {eventTypes.length > 0 && (
            <p className="text-[11px] text-[var(--text-muted)]">
              可订阅事件：{eventTypes.join(' · ')}
            </p>
          )}
        </div>
      )}

      {/* ---------------- Events ---------------- */}
      {subTab === 'events' && (
        <div className="xf-surface rounded-xl overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-[11.5px]">
              <thead>
                <tr className="border-b xf-border bg-[var(--bg-subtle)]/50 text-[10.5px] text-[var(--text-muted)]">
                  <th className="text-left px-3 py-2 font-medium">event_id</th>
                  <th className="text-left px-3 py-2 font-medium">event_type</th>
                  <th className="text-left px-3 py-2 font-medium">等级</th>
                  <th className="text-left px-3 py-2 font-medium">标题 / 摘要</th>
                  <th className="text-left px-3 py-2 font-medium">task_id</th>
                  <th className="text-left px-3 py-2 font-medium">时间</th>
                </tr>
              </thead>
              <tbody className="divide-y xf-border">
                {events.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-3 py-8 text-center text-[12px] text-[var(--text-muted)]">
                      {loading ? '加载中…' : '暂无通知事件'}
                    </td>
                  </tr>
                ) : (
                  events.map((event) => (
                    <tr key={event.event_id} className="hover:bg-[var(--bg-subtle)]/40">
                      <td className="px-3 py-1.5 font-mono text-[10.5px] text-[var(--text-muted)]">{event.event_id}</td>
                      <td className="px-3 py-1.5 font-mono">{event.event_type}</td>
                      <td className={`px-3 py-1.5 font-mono font-semibold ${severityClass(event.severity)}`}>
                        {event.severity}
                      </td>
                      <td className="px-3 py-1.5 max-w-[420px]">
                        <div className="font-medium">{event.title}</div>
                        <div className="text-[11px] text-[var(--text-secondary)] line-clamp-2" title={event.summary}>
                          {event.summary || '—'}
                        </div>
                      </td>
                      <td className="px-3 py-1.5 font-mono text-[10.5px] text-[var(--text-muted)]">{event.task_id || '—'}</td>
                      <td className="px-3 py-1.5 text-[10.5px] text-[var(--text-muted)]">{shortTime(event.created_at)}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* ---------------- Deliveries ---------------- */}
      {subTab === 'deliveries' && (
        <div className="xf-surface rounded-xl overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-[11.5px]">
              <thead>
                <tr className="border-b xf-border bg-[var(--bg-subtle)]/50 text-[10.5px] text-[var(--text-muted)]">
                  <th className="text-left px-3 py-2 font-medium">delivery_id</th>
                  <th className="text-left px-3 py-2 font-medium">渠道</th>
                  <th className="text-left px-3 py-2 font-medium">事件</th>
                  <th className="text-left px-3 py-2 font-medium">状态</th>
                  <th className="text-left px-3 py-2 font-medium">尝试</th>
                  <th className="text-left px-3 py-2 font-medium">错误</th>
                  <th className="text-left px-3 py-2 font-medium">时间</th>
                </tr>
              </thead>
              <tbody className="divide-y xf-border">
                {deliveries.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="px-3 py-8 text-center text-[12px] text-[var(--text-muted)]">
                      {loading ? '加载中…' : '暂无投递记录'}
                    </td>
                  </tr>
                ) : (
                  deliveries.map((delivery) => (
                    <tr key={delivery.delivery_id} className="hover:bg-[var(--bg-subtle)]/40">
                      <td className="px-3 py-1.5 font-mono text-[10.5px] text-[var(--text-muted)]">
                        {delivery.delivery_id}
                      </td>
                      <td className="px-3 py-1.5">
                        <div className="font-medium">{delivery.channel_name || delivery.channel_id}</div>
                        <div className="font-mono text-[10.5px] text-[var(--text-muted)]">{delivery.channel_kind}</div>
                      </td>
                      <td className="px-3 py-1.5">
                        <div className="font-mono text-[11px]">{delivery.event_type}</div>
                        <div className="text-[10.5px] text-[var(--text-muted)] line-clamp-1" title={delivery.event_title}>
                          {delivery.event_title}
                        </div>
                      </td>
                      <td className="px-3 py-1.5">
                        <StatusBadge status={delivery.status} size="xs" />
                      </td>
                      <td className="px-3 py-1.5 font-mono tabular-nums">{delivery.attempts}</td>
                      <td className="px-3 py-1.5 text-rose-500 text-[10.5px] max-w-[280px]">
                        <span className="line-clamp-2" title={delivery.last_error}>
                          {delivery.last_error || '—'}
                        </span>
                      </td>
                      <td className="px-3 py-1.5 text-[10.5px] text-[var(--text-muted)]">{shortTime(delivery.created_at)}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
