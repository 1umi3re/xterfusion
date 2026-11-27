import { useEffect, useState, type FormEvent } from 'react';
import {
  Activity,
  Copy,
  PauseCircle,
  PlayCircle,
  Plus,
  RefreshCw,
  Server,
  ShieldCheck,
  X,
} from 'lucide-react';
import { api } from '../lib/api';
import type { ManagedNodeItem } from '../types/api';

export function NodesPage() {
  const [nodes, setNodes] = useState<ManagedNodeItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [createOpen, setCreateOpen] = useState(false);
  const [nodeId, setNodeId] = useState('dmz-jump-01');
  const [name, setName] = useState('DMZ 受控跳板节点 #1');
  const [zone, setZone] = useState('intranet_app');
  const [endpointUrl, setEndpointUrl] = useState('http://127.0.0.1:8799');
  const [secret, setSecret] = useState('xterfusion-node-secret');
  const [cidrs, setCidrs] = useState('127.0.0.1/32, 10.50.0.0/24');
  const [copiedCmd, setCopiedCmd] = useState(false);

  const load = async () => {
    setLoading(true);
    try {
      const res = await api.listNodes();
      setNodes(res.nodes);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleRegister = async (e: FormEvent) => {
    e.preventDefault();
    await api.registerNode({
      node_id: nodeId.trim(),
      name: name.trim(),
      network_zone: zone,
      endpoint_url: endpointUrl.trim(),
      shared_secret: secret.trim(),
      allowed_cidrs: cidrs
        .split(/[,\s]+/)
        .map((s) => s.trim())
        .filter(Boolean),
    });
    setCreateOpen(false);
    await load();
  };

  const deployCmd = `python3 -m xterfusion node-agent --node-id ${nodeId} --zone ${zone} --port 8799 --allowed-cidrs "${cidrs.replace(/\s+/g, '')}" --proxy-url http://127.0.0.1:8788`;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <Server className="h-5 w-5 text-indigo-500" />
          <div>
            <h1 className="text-[16px] font-semibold tracking-tight">内网受控跳板节点 (ManagedNodeAgent)</h1>
            <p className="text-[12px] text-[var(--text-secondary)]">
              部署于 DMZ / 内网 VLAN 的轻量化受控执行节点，自带独立 Layer-3 CIDR 锁、HMAC-SHA256 双向签名与远程紧急冻结
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => setCreateOpen(true)}
            className="xf-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>注册跳板节点</span>
          </button>
          <button onClick={load} className="xf-btn-secondary p-1.5 rounded-md cursor-pointer">
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {/* Quick Deploy Snippet */}
      <div className="xf-surface rounded-xl p-3.5 flex flex-wrap items-center justify-between gap-3 text-[12px]">
        <div className="min-w-0 flex-1">
          <div className="text-[11px] font-semibold text-[var(--text-muted)] uppercase mb-1">
            内网跳板机一键部署命令（零外部依赖 · 自动绑定本地 CIDR 锁与 :8788 明文代理）
          </div>
          <code className="block truncate font-mono text-[11.5px] bg-[var(--bg-subtle)] px-2.5 py-1.5 rounded">
            {deployCmd}
          </code>
        </div>
        <button
          onClick={() => {
            navigator.clipboard?.writeText(deployCmd);
            setCopiedCmd(true);
            setTimeout(() => setCopiedCmd(false), 1500);
          }}
          className="xf-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] cursor-pointer shrink-0"
        >
          <Copy className="h-3.5 w-3.5" />
          <span>{copiedCmd ? '已复制' : '复制部署命令'}</span>
        </button>
      </div>

      {/* Nodes Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {nodes.length === 0 ? (
          <div className="col-span-full xf-surface rounded-xl p-10 text-center text-[12.5px] text-[var(--text-muted)]">
            暂未注册内网受控跳板节点。可点击「注册跳板节点」将 DMZ 或内网应用区节点纳入统一调度与熔断控制。
          </div>
        ) : (
          nodes.map((n) => (
            <div key={n.node_id} className="xf-surface rounded-xl p-4 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <div>
                  <div className="font-semibold text-[13.5px]">{n.name}</div>
                  <div className="font-mono text-[11px] text-[var(--text-muted)]">
                    {n.node_id} · zone:{n.network_zone}
                  </div>
                </div>
                <span
                  className={`px-2 py-0.5 rounded-full text-[10.5px] font-semibold ${
                    n.frozen
                      ? 'bg-rose-500/15 text-rose-500'
                      : n.status === 'online'
                        ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                        : 'bg-zinc-500/15 text-zinc-500'
                  }`}
                >
                  {n.frozen ? '已冻结' : n.status}
                </span>
              </div>

              <div className="font-mono text-[11.5px] text-[var(--text-secondary)] break-all">
                {n.endpoint_url}
              </div>

              <div className="flex flex-wrap gap-1">
                {n.allowed_cidrs.map((c) => (
                  <span
                    key={c}
                    className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10.5px] font-mono bg-[var(--bg-canvas)] border xf-border"
                  >
                    <ShieldCheck className="h-3 w-3 text-emerald-500" />
                    {c}
                  </span>
                ))}
              </div>

              <div className="pt-2 border-t xf-border flex items-center justify-between gap-2">
                <button
                  onClick={async () => {
                    await api.heartbeatNode(n.node_id);
                    await load();
                  }}
                  className="xf-btn-secondary inline-flex items-center gap-1 px-2.5 py-1 rounded text-[11.5px] cursor-pointer"
                >
                  <Activity className="h-3.5 w-3.5" />
                  <span>心跳探活</span>
                </button>
                <button
                  onClick={async () => {
                    await api.freezeNode(n.node_id, !n.frozen);
                    await load();
                  }}
                  className={`inline-flex items-center gap-1 px-2.5 py-1 rounded text-[11.5px] font-medium cursor-pointer ${
                    n.frozen
                      ? 'xf-btn-primary'
                      : 'xf-btn-secondary text-rose-500'
                  }`}
                >
                  {n.frozen ? <PlayCircle className="h-3.5 w-3.5" /> : <PauseCircle className="h-3.5 w-3.5" />}
                  <span>{n.frozen ? '解除冻结' : '冻结节点'}</span>
                </button>
              </div>
            </div>
          ))
        )}
      </div>

      {/* Register Modal */}
      {createOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div className="fixed inset-0 bg-black/40 backdrop-blur-[1px]" onClick={() => setCreateOpen(false)} />
          <form
            onSubmit={handleRegister}
            className="relative z-10 w-full max-w-lg xf-surface rounded-xl p-5 space-y-3 text-[12px]"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-[14px] font-semibold">注册内网受控跳板节点</h3>
              <button type="button" onClick={() => setCreateOpen(false)} className="xf-btn-secondary p-1 rounded cursor-pointer">
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">节点 ID *</label>
                <input value={nodeId} onChange={(e) => setNodeId(e.target.value)} required className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono" />
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">所属网络域</label>
                <select value={zone} onChange={(e) => setZone(e.target.value)} className="xf-input w-full rounded-md px-2.5 py-1.5">
                  <option value="dmz">dmz</option>
                  <option value="intranet_app">intranet_app</option>
                  <option value="intranet_core">intranet_core</option>
                </select>
              </div>
            </div>
            <div>
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">显示名称</label>
              <input value={name} onChange={(e) => setName(e.target.value)} required className="xf-input w-full rounded-md px-2.5 py-1.5" />
            </div>
            <div>
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">节点控制端点 URL *</label>
              <input value={endpointUrl} onChange={(e) => setEndpointUrl(e.target.value)} required className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono" />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">HMAC 共享密钥</label>
                <input value={secret} onChange={(e) => setSecret(e.target.value)} className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono" />
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">本地允许 CIDR 锁</label>
                <input value={cidrs} onChange={(e) => setCidrs(e.target.value)} className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono" />
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-2 border-t xf-border">
              <button type="button" onClick={() => setCreateOpen(false)} className="xf-btn-secondary px-3 py-1.5 rounded-md cursor-pointer">
                取消
              </button>
              <button type="submit" className="xf-btn-primary px-3.5 py-1.5 rounded-md cursor-pointer">
                注册节点
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
