import { useState, type ChangeEvent, type FormEvent } from 'react';
import { Flag, FolderInput, Upload, X } from 'lucide-react';
import { api } from '../lib/api';
import type { CtfCategoryType } from '../types/api';

interface CreateCtfModalProps {
  open: boolean;
  onClose: () => void;
  defaultHarness: string;
  onCreated: (taskId: string) => void;
}

const CATEGORIES: Array<{ id: CtfCategoryType; label: string }> = [
  { id: 'auto', label: '自动识别 (Turn-0 Auto-Triage)' },
  { id: 'web', label: 'Web 安全 (HTTP / API)' },
  { id: 'pwn', label: 'Pwn 二进制与远程交互 (ELF + TCP)' },
  { id: 'reverse', label: 'Reverse 逆向工程 (ELF / 字节码)' },
  { id: 'crypto', label: 'Crypto 密码学 (RSA / 编码 / 数学)' },
  { id: 'forensics', label: 'Forensics 数字取证 (PCAP / PNG)' },
  { id: 'misc', label: 'Misc 杂项与嵌套归档 (ZIP / 多层编码)' },
];

const DEFAULT_FLAG_REGEX =
  '(?i)(?:flag|ctf|xter|htb|picoctf|actf|dasctf|sctf|hgame|cisn|l3hctf)\\{[A-Za-z0-9_\\-:.!@#$%^&*+=?/]+\\}';

function arrayBufferToBase64(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return window.btoa(binary);
}

export function CreateCtfModal({
  open,
  onClose,
  defaultHarness,
  onCreated,
}: CreateCtfModalProps) {
  const [mode, setMode] = useState<'upload' | 'import'>('upload');
  const [name, setName] = useState('');
  const [category, setCategory] = useState<CtfCategoryType>('auto');
  const [connectionInfo, setConnectionInfo] = useState('');
  const [description, setDescription] = useState('');
  const [flagRegex, setFlagRegex] = useState(DEFAULT_FLAG_REGEX);
  const [harness, setHarness] = useState(defaultHarness || 'native');
  const [autoRun, setAutoRun] = useState(true);
  const [files, setFiles] = useState<Array<{ filename: string; size: number; content_b64: string }>>(
    [],
  );

  const [importDir, setImportDir] = useState('lab/ctf_6category_range/crypto_rsa');
  const [startContainer, setStartContainer] = useState(false);

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');

  if (!open) return null;

  const handleFileChange = async (e: ChangeEvent<HTMLInputElement>) => {
    const selected = Array.from(e.target.files || []);
    const converted: Array<{ filename: string; size: number; content_b64: string }> = [];
    for (const f of selected) {
      const buf = await f.arrayBuffer();
      converted.push({
        filename: f.name,
        size: f.size,
        content_b64: arrayBufferToBase64(buf),
      });
    }
    setFiles((prev) => [...prev, ...converted]);
    if (!name && converted.length > 0) {
      setName(`CTF · ${converted[0].filename}`);
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      if (mode === 'import') {
        const res = await api.importCtfChallenge({
          directory: importDir.trim(),
          category: category === 'auto' ? undefined : category,
          connection_info: connectionInfo.trim() || undefined,
          start_container: startContainer,
          harness,
          auto_run: autoRun,
          max_rounds: 6,
        });
        onCreated(res.task_id);
        onClose();
        return;
      }

      const res = await api.createCtfTask({
        name: name.trim() || 'CTF Challenge',
        description:
          description.trim() ||
          `自动分诊并求解 CTF 题目 ${name.trim() || ''}，输出 Git 版本化脚本与独立验证 Flag。`,
        category,
        connection_info: connectionInfo.trim(),
        flag_regex: flagRegex.trim() || DEFAULT_FLAG_REGEX,
        attachments: files.map((f) => ({ filename: f.filename, content_b64: f.content_b64 })),
        harness,
        auto_run: autoRun,
        max_rounds: 6,
      });
      onCreated(res.task_id);
      onClose();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : '创建 CTF 任务失败');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/60 backdrop-blur-xs flex items-center justify-center p-4">
      <div className="xf-surface rounded-xl w-full max-w-xl border xf-border shadow-2xl overflow-hidden">
        <div className="px-5 py-3.5 border-b xf-border flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Flag className="h-4 w-4 text-emerald-500" />
            <h2 className="text-[14px] font-semibold">新建全品类 CTF 解题任务</h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1 rounded hover:bg-[var(--bg-subtle)] cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-5 space-y-4 max-h-[82vh] overflow-y-auto">
          <div className="inline-flex rounded-md border xf-border p-0.5 bg-[var(--bg-canvas)] text-[12px]">
            <button
              type="button"
              onClick={() => setMode('upload')}
              className={`inline-flex items-center gap-1.5 px-3 py-1 rounded cursor-pointer ${
                mode === 'upload'
                  ? 'bg-[var(--bg-surface)] font-semibold shadow-xs'
                  : 'text-[var(--text-secondary)]'
              }`}
            >
              <Upload className="h-3.5 w-3.5" />
              <span>上传附件 / 连接靶机</span>
            </button>
            <button
              type="button"
              onClick={() => setMode('import')}
              className={`inline-flex items-center gap-1.5 px-3 py-1 rounded cursor-pointer ${
                mode === 'import'
                  ? 'bg-[var(--bg-surface)] font-semibold shadow-xs'
                  : 'text-[var(--text-secondary)]'
              }`}
            >
              <FolderInput className="h-3.5 w-3.5" />
              <span>导入标准目录 (challenge.yml / Cybench)</span>
            </button>
          </div>

          {error && (
            <div className="p-2.5 rounded-md border border-rose-500/40 bg-rose-500/10 text-rose-500 text-[12px]">
              {error}
            </div>
          )}

          {mode === 'upload' ? (
            <>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                    题目名称
                  </label>
                  <input
                    required
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="例如：baby_rsa / ez_reverse / traffic_pcap"
                    className="xf-input w-full rounded-md px-3 py-1.5 text-[12.5px]"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                    题型分类 (6 大全品类)
                  </label>
                  <select
                    value={category}
                    onChange={(e) => setCategory(e.target.value as CtfCategoryType)}
                    className="xf-input w-full rounded-md px-2.5 py-1.5 text-[12.5px]"
                  >
                    {CATEGORIES.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.label}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                  远程连接串（可选：支持 `nc host port`、`tcp://host:port`、`http://host:port`，纯离线附件题留空）
                </label>
                <input
                  value={connectionInfo}
                  onChange={(e) => setConnectionInfo(e.target.value)}
                  placeholder="例如：nc 127.0.0.1 19002 或 http://127.0.0.1:19001"
                  className="xf-input w-full rounded-md px-3 py-1.5 text-[12.5px] font-mono"
                />
              </div>

              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                  题目附件上传（支持多选 ELF / PCAP / PNG / PEM / ZIP / Python 源码）
                </label>
                <label className="flex flex-col items-center justify-center border border-dashed xf-border rounded-lg p-3.5 bg-[var(--bg-canvas)] hover:bg-[var(--bg-subtle)]/50 cursor-pointer transition-colors">
                  <Upload className="h-4 w-4 text-[var(--text-secondary)] mb-1" />
                  <span className="text-[12px] text-[var(--text-secondary)]">
                    点击选择 1 个或多个题目附件（自动 SHA-256 固证并写入只读工作区）
                  </span>
                  <input type="file" multiple onChange={handleFileChange} className="hidden" />
                </label>
                {files.length > 0 && (
                  <div className="flex flex-wrap gap-1.5 mt-2">
                    {files.map((f, idx) => (
                      <span
                        key={`${f.filename}-${idx}`}
                        className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-[var(--bg-canvas)] border xf-border text-[11px] font-mono"
                      >
                        <span>
                          {f.filename} ({(f.size / 1024).toFixed(1)} KB)
                        </span>
                        <button
                          type="button"
                          onClick={() => setFiles((prev) => prev.filter((_, i) => i !== idx))}
                          className="text-rose-500 cursor-pointer"
                        >
                          ×
                        </button>
                      </span>
                    ))}
                  </div>
                )}
              </div>

              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                  题面描述 / 提示（可选）
                </label>
                <textarea
                  rows={2}
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  placeholder="粘贴题目描述、提示或算法背景..."
                  className="xf-input w-full rounded-md px-3 py-1.5 text-[12px]"
                />
              </div>

              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                  Flag 正则格式 (`ScopePolicy.flag_regex`)
                </label>
                <input
                  value={flagRegex}
                  onChange={(e) => setFlagRegex(e.target.value)}
                  className="xf-input w-full rounded-md px-3 py-1.5 text-[11.5px] font-mono"
                />
              </div>
            </>
          ) : (
            <>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                  标准题目目录路径（含 `challenge.yml` / `challenge.json` / 附件）
                </label>
                <input
                  required
                  value={importDir}
                  onChange={(e) => setImportDir(e.target.value)}
                  placeholder="lab/ctf_6category_range/crypto_rsa"
                  className="xf-input w-full rounded-md px-3 py-1.5 text-[12.5px] font-mono"
                />
              </div>

              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                  覆盖连接串（可选，留空则读取 challenge.yml）
                </label>
                <input
                  value={connectionInfo}
                  onChange={(e) => setConnectionInfo(e.target.value)}
                  placeholder="留空自动使用目录元数据"
                  className="xf-input w-full rounded-md px-3 py-1.5 text-[12.5px] font-mono"
                />
              </div>

              <label className="inline-flex items-center gap-2 text-[12px] cursor-pointer">
                <input
                  type="checkbox"
                  checked={startContainer}
                  onChange={(e) => setStartContainer(e.target.checked)}
                />
                <span>如目录包含 `docker-compose.yml`，自动动态拉起靶机容器并注入一次性随机 Flag</span>
              </label>
            </>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1 border-t xf-border">
            <div>
              <label className="block text-[11px] text-[var(--text-secondary)] mb-1">
                执行 Harness
              </label>
              <select
                value={harness}
                onChange={(e) => setHarness(e.target.value)}
                className="xf-input w-full rounded-md px-2.5 py-1.5 text-[12px] font-mono"
              >
                <option value="native">native (内置 ReAct & 确定性解题引擎)</option>
                <option value="pi">pi (Pi Coding Agent CLI)</option>
                <option value="claude">claude (Claude Code / Anthropic)</option>
                <option value="dsh">dsh (DeepSeek Harness)</option>
              </select>
            </div>
            <div className="flex items-end pb-1.5">
              <label className="inline-flex items-center gap-2 text-[12px] cursor-pointer">
                <input
                  type="checkbox"
                  checked={autoRun}
                  onChange={(e) => setAutoRun(e.target.checked)}
                />
                <span>创建后立即启动自动分诊与独立验证夺旗</span>
              </label>
            </div>
          </div>

          <div className="flex items-center justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="xf-btn-secondary px-3.5 py-1.5 rounded-md text-[12px] cursor-pointer"
            >
              取消
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="xf-btn-primary px-4 py-1.5 rounded-md text-[12px] font-semibold cursor-pointer"
            >
              {submitting ? '正在创建并分诊…' : '创建并开始解题'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
