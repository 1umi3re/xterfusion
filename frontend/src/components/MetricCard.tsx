import type { ReactNode } from 'react';

interface MetricCardProps {
  label: string;
  value: string | number;
  subtext?: string;
  icon?: ReactNode;
  tone?: 'default' | 'ok' | 'warn' | 'bad';
}

const TONE_VALUE: Record<string, string> = {
  default: '',
  ok: 'text-emerald-600 dark:text-emerald-400',
  warn: 'text-amber-600 dark:text-amber-400',
  bad: 'text-rose-600 dark:text-rose-400',
};

export function MetricCard({ label, value, subtext, icon, tone = 'default' }: MetricCardProps) {
  return (
    <div className="xf-surface rounded-lg px-4 py-3.5 flex flex-col justify-between gap-1.5">
      <div className="flex items-center justify-between gap-2">
        <span className="text-[11px] font-medium uppercase tracking-wider text-[var(--text-muted)]">
          {label}
        </span>
        {icon && <span className="text-[var(--text-muted)]">{icon}</span>}
      </div>
      <div className={`text-2xl font-semibold tracking-tight tabular-nums ${TONE_VALUE[tone]}`}>
        {value}
      </div>
      {subtext && <div className="text-[11px] text-[var(--text-secondary)] truncate">{subtext}</div>}
    </div>
  );
}
