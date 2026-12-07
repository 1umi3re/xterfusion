import { useEffect, useState } from 'react';
import {
  BookOpen,
  Database,
  Plus,
  RefreshCw,
  Save,
  Search,
  ShieldAlert,
  Sparkles,
  Trash2,
  UserCog,
  X,
} from 'lucide-react';
import { api } from '../lib/api';
import type {
  KnowledgeDocumentItem,
  KnowledgeSearchHit,
  KnowledgeStats,
  RoleItem,
  SkillDetail,
  SkillItem,
} from '../types/api';

type KnowledgeTab = 'skills' | 'roles' | 'kb';

const errText = (err: unknown) => (err instanceof Error ? err.message : String(err));

const shortTime = (value?: string) =>
  value ? value.replace('T', ' ').replace('Z', '').slice(0, 19) : '—';

const formatBytes = (value: number) => {
  if (!Number.isFinite(value) || value <= 0) return '0 B';
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${(value / (1024 * 1024)).toFixed(1)} MB`;
};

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
  icon: typeof BookOpen;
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

export function KnowledgePage() {
  const [subTab, setSubTab] = useState<KnowledgeTab>('skills');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  // Skills
  const [skills, setSkills] = useState<SkillItem[]>([]);
  const [skillErrors, setSkillErrors] = useState<string[]>([]);
  const [skillSearch, setSkillSearch] = useState('');
  const [skillTagFilter, setSkillTagFilter] = useState('');
  const [selectedSkillId, setSelectedSkillId] = useState('');
  const [skillDetail, setSkillDetail] = useState<SkillDetail | null>(null);

  // Roles
  const [roles, setRoles] = useState<RoleItem[]>([]);
  const [ceilings, setCeilings] = useState<string[]>(['low', 'medium', 'high', 'critical']);
  const [editingRoleId, setEditingRoleId] = useState('');
  const [editDescription, setEditDescription] = useState('');
  const [editPrompt, setEditPrompt] = useState('');
  const [showRoleForm, setShowRoleForm] = useState(false);
  const [roleName, setRoleName] = useState('');
  const [roleDescription, setRoleDescription] = useState('');
  const [rolePrompt, setRolePrompt] = useState('');
  const [roleRiskCeiling, setRoleRiskCeiling] = useState('high');
  const [roleToolsText, setRoleToolsText] = useState('');
  const [roleSkillsText, setRoleSkillsText] = useState('');

  // Knowledge base
  const [kbStats, setKbStats] = useState<KnowledgeStats | null>(null);
  const [docs, setDocs] = useState<KnowledgeDocumentItem[]>([]);
  const [ingestTitle, setIngestTitle] = useState('');
  const [ingestText, setIngestText] = useState('');
  const [ingestCategory, setIngestCategory] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [searchResults, setSearchResults] = useState<KnowledgeSearchHit[]>([]);
  const [searchBusy, setSearchBusy] = useState(false);

  const flash = (message: string) => {
    setNotice(message);
    setError('');
  };
  const fail = (err: unknown) => {
    setError(errText(err));
    setNotice('');
  };

  const loadSkills = async () => {
    setLoading(true);
    try {
      const res = await api.listSkills();
      setSkills(res.skills);
      setSkillErrors(res.errors);
      if (res.skills.length > 0 && !res.skills.some((skill) => skill.id === selectedSkillId)) {
        setSelectedSkillId(res.skills[0].id);
      } else if (res.skills.length === 0) {
        setSelectedSkillId('');
        setSkillDetail(null);
      }
    } catch (err) {
      setSkills([]);
      fail(err);
    } finally {
      setLoading(false);
    }
  };

  const loadSkillDetail = async (skillId: string) => {
    setSelectedSkillId(skillId);
    setSkillDetail(null);
    setError('');
    try {
      const detail = await api.getSkill(skillId);
      setSkillDetail(detail);
    } catch (err) {
      fail(err);
    }
  };

  const loadRoles = async () => {
    setLoading(true);
    try {
      const res = await api.listRoles();
      setRoles(res.roles);
      if (res.ceilings?.length) setCeilings(res.ceilings);
    } catch (err) {
      setRoles([]);
      fail(err);
    } finally {
      setLoading(false);
    }
  };

  const loadKb = async () => {
    setLoading(true);
    try {
      const [statsRes, docsRes] = await Promise.all([
        api.getKnowledgeStats(),
        api.listKnowledgeDocuments(),
      ]);
      setKbStats(statsRes);
      setDocs(docsRes.documents);
    } catch (err) {
      setKbStats(null);
      setDocs([]);
      fail(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    setError('');
    setNotice('');
    if (subTab === 'skills') loadSkills();
    else if (subTab === 'roles') loadRoles();
    else loadKb();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [subTab]);

  useEffect(() => {
    if (!selectedSkillId || subTab !== 'skills') return;
    loadSkillDetail(selectedSkillId);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedSkillId, subTab]);

  const refresh = async () => {
    setError('');
    setNotice('');
    if (subTab === 'skills') await loadSkills();
    else if (subTab === 'roles') await loadRoles();
    else await loadKb();
  };

  // ------------------------------------------------------------- skills
  const handleReloadSkills = async () => {
    setLoading(true);
    setError('');
    setNotice('');
    try {
      const res = await api.reloadSkills();
      flash(`已重新扫描技能包：${res.reloaded} 个${res.errors.length ? `，${res.errors.length} 条告警` : ''}`);
      if (res.errors.length) setSkillErrors(res.errors);
      await loadSkills();
    } catch (err) {
      fail(err);
    } finally {
      setLoading(false);
    }
  };

  const skillTags = Array.from(new Set(skills.flatMap((skill) => skill.tags))).sort();
  const visibleSkills = skills.filter((skill) => {
    if (skillTagFilter && !skill.tags.includes(skillTagFilter)) return false;
    const query = skillSearch.trim().toLowerCase();
    if (!query) return true;
    return (
      skill.id.toLowerCase().includes(query) ||
      skill.description.toLowerCase().includes(query) ||
      skill.tags.some((tag) => tag.toLowerCase().includes(query))
    );
  });

  // ------------------------------------------------------------- roles
  const startEditRole = (role: RoleItem) => {
    setEditingRoleId(role.role_id);
    setEditDescription(role.description);
    setEditPrompt(role.prompt);
    setError('');
    setNotice('');
  };

  const handleCreateRole = async () => {
    setError('');
    setNotice('');
    if (!roleName.trim() || !rolePrompt.trim()) {
      fail(new Error('角色名称与 prompt 均为必填'));
      return;
    }
    setLoading(true);
    try {
      await api.createRole({
        name: roleName.trim(),
        description: roleDescription.trim(),
        prompt: rolePrompt.trim(),
        risk_ceiling: roleRiskCeiling,
        tools: parseCommaList(roleToolsText),
        skills_tags: parseCommaList(roleSkillsText),
      });
      flash(`角色「${roleName.trim()}」已创建`);
      setRoleName('');
      setRoleDescription('');
      setRolePrompt('');
      setRoleToolsText('');
      setRoleSkillsText('');
      setShowRoleForm(false);
      await loadRoles();
    } catch (err) {
      fail(err);
    } finally {
      setLoading(false);
    }
  };

  const handleUpdateRole = async () => {
    if (!editingRoleId) return;
    setLoading(true);
    setError('');
    setNotice('');
    try {
      await api.updateRole(editingRoleId, {
        description: editDescription,
        prompt: editPrompt,
      });
      flash('角色描述与 prompt 已更新（下一次任务使用新角色定义）');
      setEditingRoleId('');
      await loadRoles();
    } catch (err) {
      fail(err);
    } finally {
      setLoading(false);
    }
  };

  const handleDeleteRole = async (role: RoleItem) => {
    if (!window.confirm(`确认删除自定义角色「${role.name}」？`)) return;
    setError('');
    setNotice('');
    try {
      await api.deleteRole(role.role_id);
      flash(`已删除角色「${role.name}」`);
      if (editingRoleId === role.role_id) setEditingRoleId('');
      await loadRoles();
    } catch (err) {
      fail(err);
    }
  };

  // ------------------------------------------------------------- KB
  const handleIngest = async () => {
    setError('');
    setNotice('');
    if (!ingestText.trim()) {
      fail(new Error('知识正文不能为空'));
      return;
    }
    setLoading(true);
    try {
      const res = await api.ingestKnowledge({
        title: ingestTitle.trim() || 'Untitled',
        text: ingestText,
        category: ingestCategory.trim(),
      });
      flash(
        `已入库《${res.title}》：${res.doc_id} · ${res.chunks} 个分块${res.updated ? '（更新）' : ''}`,
      );
      setIngestTitle('');
      setIngestText('');
      setIngestCategory('');
      await loadKb();
    } catch (err) {
      fail(err);
    } finally {
      setLoading(false);
    }
  };

  const handleDeleteDoc = async (doc: KnowledgeDocumentItem) => {
    if (!window.confirm(`确认删除知识文档《${doc.title}》？`)) return;
    setError('');
    setNotice('');
    try {
      await api.deleteKnowledgeDocument(doc.doc_id);
      flash(`已删除文档 ${doc.doc_id}`);
      await loadKb();
    } catch (err) {
      fail(err);
    }
  };

  const handleSearch = async () => {
    const query = searchQuery.trim();
    if (!query) {
      fail(new Error('请输入检索关键词'));
      return;
    }
    setSearchBusy(true);
    setError('');
    setNotice('');
    try {
      const res = await api.searchKnowledge(query);
      setSearchResults(res.results);
      flash(`检索「${query}」命中 ${res.total} 个片段`);
    } catch (err) {
      setSearchResults([]);
      fail(err);
    } finally {
      setSearchBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <BookOpen className="h-5 w-5 text-indigo-500" />
          <div>
            <h1 className="text-[16px] font-semibold tracking-tight">知识与角色（Skills / Roles / Knowledge Base）</h1>
            <p className="text-[12px] text-[var(--text-secondary)]">
              Agent 技能包渐进式披露、角色模板与风控上限、知识库文档入库与混合检索（FTS + 向量）
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          {subTab === 'skills' && (
            <button
              onClick={handleReloadSkills}
              disabled={loading}
              className="xf-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>重新扫描技能包</span>
            </button>
          )}
          <button onClick={refresh} className="xf-btn-secondary p-1.5 rounded-md cursor-pointer" title="刷新">
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      <div className="flex items-center gap-1 border-b xf-border flex-wrap">
        <TabButton
          active={subTab === 'skills'}
          onClick={() => setSubTab('skills')}
          icon={Sparkles}
          label={`技能包 Skills (${skills.length})`}
        />
        <TabButton
          active={subTab === 'roles'}
          onClick={() => setSubTab('roles')}
          icon={UserCog}
          label={`角色模板 Roles (${roles.length})`}
        />
        <TabButton
          active={subTab === 'kb'}
          onClick={() => setSubTab('kb')}
          icon={Database}
          label={`知识库 KB (${kbStats?.documents ?? 0})`}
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
          {error ? <ShieldAlert className="h-4 w-4 shrink-0" /> : <BookOpen className="h-4 w-4 shrink-0" />}
          <span className="break-all">{error || notice}</span>
        </div>
      )}

      {/* ---------------- Skills ---------------- */}
      {subTab === 'skills' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
          <div className="lg:col-span-5 space-y-2.5">
            <div className="flex items-center gap-2">
              <input
                value={skillSearch}
                onChange={(e) => setSkillSearch(e.target.value)}
                placeholder="搜索技能 id / 描述 / 标签"
                className="xf-input rounded-md px-3 py-1.5 text-[12px] flex-1"
              />
              <select
                value={skillTagFilter}
                onChange={(e) => setSkillTagFilter(e.target.value)}
                className="xf-input rounded-md px-2 py-1.5 text-[11.5px] max-w-[160px]"
              >
                <option value="">全部标签</option>
                {skillTags.map((tag) => (
                  <option key={tag} value={tag}>
                    {tag}
                  </option>
                ))}
              </select>
            </div>

            {skillErrors.length > 0 && (
              <div className="p-2 rounded-md border border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-400 text-[11px]">
                技能包加载告警：{skillErrors.join('；')}
              </div>
            )}

            <div className="xf-surface rounded-xl overflow-hidden">
              <div className="divide-y xf-border max-h-[600px] overflow-y-auto">
                {visibleSkills.length === 0 ? (
                  <div className="p-8 text-center text-[12px] text-[var(--text-muted)]">
                    {loading ? '加载中…' : '暂无技能包（skills 目录可能为空）'}
                  </div>
                ) : (
                  visibleSkills.map((skill) => (
                    <button
                      key={skill.id}
                      onClick={() => setSelectedSkillId(skill.id)}
                      className={`w-full text-left p-3.5 space-y-1.5 cursor-pointer transition-colors ${
                        selectedSkillId === skill.id
                          ? 'bg-[var(--accent-blue-soft)]'
                          : 'hover:bg-[var(--bg-subtle)]/40'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-[12px] font-semibold truncate">{skill.id}</span>
                        {skill.version && (
                          <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-[var(--bg-canvas)] border xf-border text-[var(--text-muted)]">
                            v{skill.version}
                          </span>
                        )}
                      </div>
                      <div className="text-[11.5px] text-[var(--text-secondary)] line-clamp-2">{skill.description}</div>
                      <div className="flex flex-wrap gap-1">
                        {skill.tags.slice(0, 5).map((tag) => (
                          <span
                            key={tag}
                            className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-[var(--bg-canvas)] border xf-border text-[var(--text-muted)]"
                          >
                            {tag}
                          </span>
                        ))}
                        <span className="text-[10px] text-[var(--text-muted)] self-center">
                          {skill.sections.length} sections
                        </span>
                      </div>
                    </button>
                  ))
                )}
              </div>
            </div>
          </div>

          <div className="lg:col-span-7 xf-surface rounded-xl p-4 space-y-3">
            {skillDetail ? (
              <>
                <div className="pb-2.5 border-b xf-border">
                  <div className="font-mono text-[13.5px] font-semibold">{skillDetail.id}</div>
                  <div className="text-[11.5px] text-[var(--text-secondary)] mt-0.5">{skillDetail.description}</div>
                  <div className="flex flex-wrap gap-1 mt-1.5">
                    {(skillDetail.tags || []).map((tag) => (
                      <span
                        key={tag}
                        className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-[var(--bg-canvas)] border xf-border"
                      >
                        {tag}
                      </span>
                    ))}
                  </div>
                  {skillDetail.sections.length > 0 && (
                    <div className="text-[10.5px] text-[var(--text-muted)] mt-1">
                      章节：{skillDetail.sections.join(' / ')}
                    </div>
                  )}
                </div>
                {skillDetail.truncated && (
                  <div className="text-[11px] text-amber-600 dark:text-amber-400">内容已按 max_chars 截断显示。</div>
                )}
                <pre className="p-3 rounded-lg border xf-border bg-[var(--bg-subtle)] font-mono text-[11px] overflow-auto whitespace-pre-wrap max-h-[480px]">
                  {skillDetail.content || skillDetail.body || '（空内容）'}
                </pre>
                {skillDetail.scripts && skillDetail.scripts.length > 0 && (
                  <div>
                    <div className="text-[11.5px] font-semibold mb-1">辅助脚本（仅列出，不执行）</div>
                    <div className="space-y-1">
                      {skillDetail.scripts.map((file) => (
                        <div key={file.path} className="flex items-center justify-between text-[11px] font-mono">
                          <span>{file.path}</span>
                          <span className="text-[var(--text-muted)]">{formatBytes(file.size)}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </>
            ) : (
              <div className="p-12 text-center text-[12px] text-[var(--text-muted)]">
                选择左侧技能包查看完整 playbook 内容
              </div>
            )}
          </div>
        </div>
      )}

      {/* ---------------- Roles ---------------- */}
      {subTab === 'roles' && (
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-[13.5px] font-semibold">角色模板（{roles.length}）</h2>
            <button
              onClick={() => setShowRoleForm((open) => !open)}
              className="xf-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-[12px] font-medium cursor-pointer"
            >
              <Plus className="h-3.5 w-3.5" />
              <span>{showRoleForm ? '收起表单' : '新建自定义角色'}</span>
            </button>
          </div>

          {showRoleForm && (
            <div className="xf-surface rounded-xl p-4 space-y-3 text-[12px]">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] text-[var(--text-secondary)] mb-1">角色名称 *</label>
                  <input
                    value={roleName}
                    onChange={(e) => setRoleName(e.target.value)}
                    placeholder="如：GraphQL 专项审计员"
                    className="xf-input w-full rounded-md px-2.5 py-1.5"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-[var(--text-secondary)] mb-1">风险上限 risk_ceiling</label>
                  <select
                    value={roleRiskCeiling}
                    onChange={(e) => setRoleRiskCeiling(e.target.value)}
                    className="xf-input w-full rounded-md px-2.5 py-1.5"
                  >
                    {ceilings.map((ceiling) => (
                      <option key={ceiling} value={ceiling}>
                        {ceiling}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">职责描述</label>
                <input
                  value={roleDescription}
                  onChange={(e) => setRoleDescription(e.target.value)}
                  placeholder="负责什么类型的验证工作"
                  className="xf-input w-full rounded-md px-2.5 py-1.5"
                />
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">Prompt *</label>
                <textarea
                  value={rolePrompt}
                  onChange={(e) => setRolePrompt(e.target.value)}
                  rows={4}
                  placeholder="角色 system prompt，必须强调 Scope 约束与证据要求"
                  className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono text-[11.5px]"
                />
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] text-[var(--text-secondary)] mb-1">工具白名单（逗号分隔，空 = 全部）</label>
                  <input
                    value={roleToolsText}
                    onChange={(e) => setRoleToolsText(e.target.value)}
                    placeholder="http_probe, port_check"
                    className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-[var(--text-secondary)] mb-1">技能标签（逗号分隔）</label>
                  <input
                    value={roleSkillsText}
                    onChange={(e) => setRoleSkillsText(e.target.value)}
                    placeholder="web, recon"
                    className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono"
                  />
                </div>
              </div>
              <div className="flex justify-end gap-2 pt-2 border-t xf-border">
                <button
                  onClick={() => setShowRoleForm(false)}
                  className="xf-btn-secondary px-3 py-1.5 rounded-md cursor-pointer"
                >
                  取消
                </button>
                <button
                  onClick={handleCreateRole}
                  disabled={loading}
                  className="xf-btn-primary px-3.5 py-1.5 rounded-md font-medium cursor-pointer disabled:opacity-50"
                >
                  创建角色
                </button>
              </div>
            </div>
          )}

          {editingRoleId && (
            <div className="xf-surface rounded-xl p-4 space-y-3 text-[12px]">
              <div className="flex items-center justify-between">
                <div className="font-semibold text-[13px]">
                  编辑角色 <span className="font-mono">{roles.find((role) => role.role_id === editingRoleId)?.name || editingRoleId}</span>
                </div>
                <button
                  onClick={() => setEditingRoleId('')}
                  className="xf-btn-secondary p-1 rounded cursor-pointer"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">职责描述</label>
                <input
                  value={editDescription}
                  onChange={(e) => setEditDescription(e.target.value)}
                  className="xf-input w-full rounded-md px-2.5 py-1.5"
                />
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">Prompt</label>
                <textarea
                  value={editPrompt}
                  onChange={(e) => setEditPrompt(e.target.value)}
                  rows={7}
                  className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono text-[11.5px]"
                />
              </div>
              <div className="flex justify-end gap-2">
                <button
                  onClick={() => setEditingRoleId('')}
                  className="xf-btn-secondary px-3 py-1.5 rounded-md cursor-pointer"
                >
                  取消
                </button>
                <button
                  onClick={handleUpdateRole}
                  disabled={loading}
                  className="xf-btn-primary inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md cursor-pointer disabled:opacity-50"
                >
                  <Save className="h-3.5 w-3.5" />
                  <span>保存描述与 Prompt</span>
                </button>
              </div>
            </div>
          )}

          <div className="xf-surface rounded-xl overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-[11.5px]">
                <thead>
                  <tr className="border-b xf-border bg-[var(--bg-subtle)]/50 text-[10.5px] text-[var(--text-muted)]">
                    <th className="text-left px-3 py-2 font-medium">角色</th>
                    <th className="text-left px-3 py-2 font-medium">描述</th>
                    <th className="text-left px-3 py-2 font-medium">风险上限</th>
                    <th className="text-left px-3 py-2 font-medium">模型档位</th>
                    <th className="text-left px-3 py-2 font-medium">工具 / 技能标签</th>
                    <th className="text-left px-3 py-2 font-medium">类型</th>
                    <th className="text-right px-3 py-2 font-medium">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y xf-border">
                  {roles.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="px-3 py-8 text-center text-[12px] text-[var(--text-muted)]">
                        {loading ? '加载中…' : '暂无角色模板'}
                      </td>
                    </tr>
                  ) : (
                    roles.map((role) => (
                      <tr key={role.role_id} className="hover:bg-[var(--bg-subtle)]/40">
                        <td className="px-3 py-1.5">
                          <div className="font-semibold">{role.name}</div>
                          <div className="font-mono text-[10.5px] text-[var(--text-muted)]">{role.role_id}</div>
                        </td>
                        <td className="px-3 py-1.5 text-[var(--text-secondary)] max-w-[280px]">
                          <span className="line-clamp-2" title={role.description}>
                            {role.description || '—'}
                          </span>
                        </td>
                        <td className="px-3 py-1.5 font-mono">{role.risk_ceiling}</td>
                        <td className="px-3 py-1.5 font-mono text-[var(--text-secondary)]">{role.model_tier}</td>
                        <td className="px-3 py-1.5 font-mono text-[10.5px] text-[var(--text-secondary)] max-w-[220px]">
                          <div className="truncate" title={(role.tools || []).join(', ')}>
                            工具：{(role.tools || []).join(', ') || '（继承全部）'}
                          </div>
                          <div className="truncate" title={(role.skills_tags || []).join(', ')}>
                            技能：{(role.skills_tags || []).join(', ') || '—'}
                          </div>
                        </td>
                        <td className="px-3 py-1.5">
                          <span
                            className={`px-2 py-0.5 rounded-full text-[10.5px] font-semibold ${
                              role.builtin
                                ? 'bg-indigo-500/15 text-indigo-600 dark:text-indigo-400'
                                : 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                            }`}
                          >
                            {role.builtin ? '内置' : '自定义'}
                          </span>
                        </td>
                        <td className="px-3 py-1.5">
                          <div className="flex items-center justify-end gap-1.5">
                            <button
                              onClick={() => startEditRole(role)}
                              className="xf-btn-secondary px-2 py-0.5 rounded text-[11px] cursor-pointer"
                            >
                              编辑
                            </button>
                            {!role.builtin && (
                              <button
                                onClick={() => handleDeleteRole(role)}
                                className="p-1 rounded hover:bg-rose-500/10 text-rose-500 cursor-pointer"
                                title="删除自定义角色"
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
          <p className="text-[11px] text-[var(--text-muted)]">
            内置角色不可删除（可禁用）；PATCH 仅支持 description / prompt，其余字段请新建角色。
          </p>
        </div>
      )}

      {/* ---------------- Knowledge base ---------------- */}
      {subTab === 'kb' && (
        <div className="space-y-4">
          {kbStats && (
            <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
              {[
                { label: '文档', value: kbStats.documents },
                { label: '分块', value: kbStats.chunks },
                { label: 'FTS 分块', value: kbStats.fts_chunks },
                { label: '向量维度', value: kbStats.embedding_dim },
              ].map((item) => (
                <div key={item.label} className="xf-surface rounded-xl p-3">
                  <div className="text-[10.5px] uppercase tracking-wider text-[var(--text-muted)]">{item.label}</div>
                  <div className="text-[18px] font-semibold font-mono tabular-nums">{item.value}</div>
                </div>
              ))}
            </div>
          )}

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Ingest */}
            <div className="xf-surface rounded-xl p-4 space-y-3 text-[12px]">
              <div className="font-semibold text-[13px]">新增知识文档（文本入库）</div>
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="block text-[11px] text-[var(--text-secondary)] mb-1">标题</label>
                  <input
                    value={ingestTitle}
                    onChange={(e) => setIngestTitle(e.target.value)}
                    placeholder="如：企业内网渗透检查清单"
                    className="xf-input w-full rounded-md px-2.5 py-1.5"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-[var(--text-secondary)] mb-1">分类</label>
                  <input
                    value={ingestCategory}
                    onChange={(e) => setIngestCategory(e.target.value)}
                    placeholder="如：methodology"
                    className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono"
                  />
                </div>
              </div>
              <div>
                <label className="block text-[11px] text-[var(--text-secondary)] mb-1">正文（Markdown / 纯文本）</label>
                <textarea
                  value={ingestText}
                  onChange={(e) => setIngestText(e.target.value)}
                  rows={6}
                  className="xf-input w-full rounded-md px-2.5 py-1.5 font-mono text-[11.5px]"
                />
              </div>
              <div className="flex justify-end">
                <button
                  onClick={handleIngest}
                  disabled={loading}
                  className="xf-btn-primary px-3.5 py-1.5 rounded-md font-medium cursor-pointer disabled:opacity-50"
                >
                  入库并索引
                </button>
              </div>
            </div>

            {/* Search */}
            <div className="xf-surface rounded-xl p-4 space-y-3 text-[12px]">
              <div className="font-semibold text-[13px]">混合检索（FTS + 向量 RRF）</div>
              <div className="flex items-center gap-2">
                <input
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') handleSearch();
                  }}
                  placeholder="如：sql injection 检测方法"
                  className="xf-input rounded-md px-2.5 py-1.5 flex-1"
                />
                <button
                  onClick={handleSearch}
                  disabled={searchBusy}
                  className="xf-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md cursor-pointer disabled:opacity-50"
                >
                  <Search className="h-3.5 w-3.5" />
                  <span>检索</span>
                </button>
              </div>
              <div className="space-y-2 max-h-[360px] overflow-y-auto">
                {searchResults.length === 0 ? (
                  <div className="p-6 text-center text-[11.5px] text-[var(--text-muted)]">暂无检索结果</div>
                ) : (
                  searchResults.map((hit, index) => (
                    <div
                      key={`${hit.doc_id}-${hit.heading}-${index}`}
                      className="p-2.5 rounded-lg border xf-border bg-[var(--bg-canvas)] space-y-1"
                    >
                      <div className="flex items-center justify-between gap-2 text-[11px]">
                        <span className="font-semibold truncate">{hit.title}</span>
                        <span className="font-mono text-[10px] text-[var(--text-muted)]">
                          {hit.origin} · {hit.score.toFixed(3)}
                        </span>
                      </div>
                      {hit.heading && (
                        <div className="text-[10.5px] text-indigo-600 dark:text-indigo-400">{hit.heading}</div>
                      )}
                      <div className="text-[11.5px] text-[var(--text-secondary)] whitespace-pre-wrap line-clamp-5">
                        {hit.text}
                      </div>
                      <div className="font-mono text-[10px] text-[var(--text-muted)]">{hit.doc_id}</div>
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>

          <div>
            <div className="flex items-center justify-between mb-2">
              <h2 className="text-[13.5px] font-semibold">知识文档（{docs.length}）</h2>
              {kbStats && (
                <span className="text-[11px] text-[var(--text-muted)]">
                  embedder: {kbStats.embedder} · FTS {kbStats.fts_enabled ? '启用' : '降级'}
                </span>
              )}
            </div>
            <div className="xf-surface rounded-xl overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-[11.5px]">
                  <thead>
                    <tr className="border-b xf-border bg-[var(--bg-subtle)]/50 text-[10.5px] text-[var(--text-muted)]">
                      <th className="text-left px-3 py-2 font-medium">标题</th>
                      <th className="text-left px-3 py-2 font-medium">分类 / 标签</th>
                      <th className="text-left px-3 py-2 font-medium">分块</th>
                      <th className="text-left px-3 py-2 font-medium">大小</th>
                      <th className="text-left px-3 py-2 font-medium">入库时间</th>
                      <th className="text-right px-3 py-2 font-medium">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y xf-border">
                    {docs.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="px-3 py-8 text-center text-[12px] text-[var(--text-muted)]">
                          {loading ? '加载中…' : '知识库暂无文档'}
                        </td>
                      </tr>
                    ) : (
                      docs.map((doc) => (
                        <tr key={doc.doc_id} className="hover:bg-[var(--bg-subtle)]/40">
                          <td className="px-3 py-1.5">
                            <div className="font-medium">{doc.title}</div>
                            <div className="font-mono text-[10px] text-[var(--text-muted)]">{doc.doc_id}</div>
                          </td>
                          <td className="px-3 py-1.5 text-[var(--text-secondary)]">
                            <div className="font-mono">{doc.category || '—'}</div>
                            <div className="text-[10px] text-[var(--text-muted)]">{(doc.tags || []).join(', ') || '—'}</div>
                          </td>
                          <td className="px-3 py-1.5 font-mono tabular-nums">{doc.chunk_count}</td>
                          <td className="px-3 py-1.5 font-mono tabular-nums">{formatBytes(doc.size_bytes)}</td>
                          <td className="px-3 py-1.5 text-[10.5px] text-[var(--text-muted)]">{shortTime(doc.created_at)}</td>
                          <td className="px-3 py-1.5 text-right">
                            <button
                              onClick={() => handleDeleteDoc(doc)}
                              className="p-1 rounded hover:bg-rose-500/10 text-rose-500 cursor-pointer"
                              title="删除文档"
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
        </div>
      )}
    </div>
  );
}
