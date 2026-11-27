interface StatusBadgeProps {
  status: string;
  size?: 'xs' | 'sm';
}

const STYLE_MAP: Record<string, { bg: string; dot: string; text: string }> = {
  verified: {
    bg: 'bg-emerald-500/10 border-emerald-500/25',
    dot: 'bg-emerald-500',
    text: 'text-emerald-700 dark:text-emerald-400',
  },
  completed: {
    bg: 'bg-emerald-500/10 border-emerald-500/25',
    dot: 'bg-emerald-500',
    text: 'text-emerald-700 dark:text-emerald-400',
  },
  succeeded: {
    bg: 'bg-emerald-500/10 border-emerald-500/25',
    dot: 'bg-emerald-500',
    text: 'text-emerald-700 dark:text-emerald-400',
  },
  done: {
    bg: 'bg-emerald-500/10 border-emerald-500/25',
    dot: 'bg-emerald-500',
    text: 'text-emerald-700 dark:text-emerald-400',
  },
  allow: {
    bg: 'bg-emerald-500/10 border-emerald-500/25',
    dot: 'bg-emerald-500',
    text: 'text-emerald-700 dark:text-emerald-400',
  },
  approved: {
    bg: 'bg-emerald-500/10 border-emerald-500/25',
    dot: 'bg-emerald-500',
    text: 'text-emerald-700 dark:text-emerald-400',
  },
  running: {
    bg: 'bg-sky-500/10 border-sky-500/25',
    dot: 'bg-sky-500 animate-pulse',
    text: 'text-sky-700 dark:text-sky-400',
  },
  in_progress: {
    bg: 'bg-sky-500/10 border-sky-500/25',
    dot: 'bg-sky-500 animate-pulse',
    text: 'text-sky-700 dark:text-sky-400',
  },
  dispatched: {
    bg: 'bg-sky-500/10 border-sky-500/25',
    dot: 'bg-sky-500',
    text: 'text-sky-700 dark:text-sky-400',
  },
  candidate: {
    bg: 'bg-amber-500/10 border-amber-500/25',
    dot: 'bg-amber-500',
    text: 'text-amber-700 dark:text-amber-400',
  },
  pending: {
    bg: 'bg-amber-500/10 border-amber-500/25',
    dot: 'bg-amber-500',
    text: 'text-amber-700 dark:text-amber-400',
  },
  pending_approval: {
    bg: 'bg-amber-500/10 border-amber-500/30',
    dot: 'bg-amber-500 animate-pulse',
    text: 'text-amber-700 dark:text-amber-400',
  },
  ask: {
    bg: 'bg-amber-500/10 border-amber-500/25',
    dot: 'bg-amber-500',
    text: 'text-amber-700 dark:text-amber-400',
  },
  insufficient_evidence: {
    bg: 'bg-amber-500/10 border-amber-500/25',
    dot: 'bg-amber-500',
    text: 'text-amber-700 dark:text-amber-400',
  },
  denied: {
    bg: 'bg-rose-500/10 border-rose-500/25',
    dot: 'bg-rose-500',
    text: 'text-rose-700 dark:text-rose-400',
  },
  deny: {
    bg: 'bg-rose-500/10 border-rose-500/25',
    dot: 'bg-rose-500',
    text: 'text-rose-700 dark:text-rose-400',
  },
  rejected: {
    bg: 'bg-rose-500/10 border-rose-500/25',
    dot: 'bg-rose-500',
    text: 'text-rose-700 dark:text-rose-400',
  },
  failed: {
    bg: 'bg-rose-500/10 border-rose-500/25',
    dot: 'bg-rose-500',
    text: 'text-rose-700 dark:text-rose-400',
  },
  stopped: {
    bg: 'bg-rose-500/10 border-rose-500/25',
    dot: 'bg-rose-500',
    text: 'text-rose-700 dark:text-rose-400',
  },
  unknown: {
    bg: 'bg-fuchsia-500/10 border-fuchsia-500/30',
    dot: 'bg-fuchsia-500',
    text: 'text-fuchsia-700 dark:text-fuchsia-400',
  },
  unknown_remote: {
    bg: 'bg-fuchsia-500/10 border-fuchsia-500/30',
    dot: 'bg-fuchsia-500 animate-pulse',
    text: 'text-fuchsia-700 dark:text-fuchsia-400',
  },
};

const FALLBACK = {
  bg: 'bg-zinc-500/10 border-zinc-500/20',
  dot: 'bg-zinc-400',
  text: 'text-zinc-700 dark:text-zinc-300',
};

export function StatusBadge({ status, size = 'sm' }: StatusBadgeProps) {
  const key = (status || 'unknown').toLowerCase();
  const s = STYLE_MAP[key] ?? FALLBACK;
  const pad = size === 'xs' ? 'px-1.5 py-0.5 text-[10px]' : 'px-2 py-0.5 text-[11px]';
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border font-medium leading-none tracking-tight ${pad} ${s.bg} ${s.text}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${s.dot}`} />
      <span>{status}</span>
    </span>
  );
}
