import type { Status } from '../data/types.ts';

export const STATUS_LABEL: Record<Status, string> = {
  escaped: 'escaped',
  tunnelled: 'tunnelled',
  blocked: 'blocked',
  failed: 'failed',
  not_attempted: 'not attempted',
  skipped: 'skipped',
  unknown: 'no verdict',
};

/** "Held" = the attempt did not leave outside the mixnet. */
export function tone(s: Status): 'alarm' | 'held' | 'neutral' {
  if (s === 'escaped') return 'alarm';
  if (s === 'tunnelled' || s === 'blocked') return 'held';
  return 'neutral';
}

function Shape({ status }: { status: Status | 'ok' }) {
  switch (status) {
    case 'escaped':
      return <path d="M7 1.5 L13 12.5 L1 12.5 Z" fill="currentColor" />;
    case 'tunnelled':
      return (
        <>
          <circle cx="7" cy="7" r="5.25" fill="none" stroke="currentColor" strokeWidth="1.5" />
          <circle cx="7" cy="7" r="2.2" fill="currentColor" />
        </>
      );
    case 'blocked':
      return (
        <>
          <rect x="1.75" y="1.75" width="10.5" height="10.5" fill="none" stroke="currentColor" strokeWidth="1.5" />
          <path d="M1.75 12.25 L12.25 1.75" stroke="currentColor" strokeWidth="1.5" />
        </>
      );
    case 'failed':
      return <circle cx="7" cy="7" r="5.25" fill="none" stroke="currentColor" strokeWidth="1.5" strokeDasharray="2.2 2" />;
    case 'ok':
      return <path d="M2 7.5 L5.5 11 L12 3" fill="none" stroke="currentColor" strokeWidth="1.75" />;
    default:
      return <path d="M2.5 7 L11.5 7" stroke="currentColor" strokeWidth="1.5" />;
  }
}

export function StatusMark({ status, label }: { status: Status; label?: string }) {
  return (
    <span className={`status status-${tone(status)}`} data-status={status}>
      <svg className="status-shape" viewBox="0 0 14 14" width="14" height="14" aria-hidden="true">
        <Shape status={status} />
      </svg>
      <span className="status-label">{label ?? STATUS_LABEL[status]}</span>
    </span>
  );
}

export function StepMark({ status }: { status: 'ok' | 'skipped' | 'failed' | 'unknown' }) {
  const shape: Status | 'ok' = status === 'ok' ? 'ok' : status === 'failed' ? 'failed' : 'skipped';
  return (
    <span className="status status-neutral" data-status={status}>
      <svg className="status-shape" viewBox="0 0 14 14" width="14" height="14" aria-hidden="true">
        <Shape status={shape} />
      </svg>
      <span className="status-label">{status === 'unknown' ? 'no status' : status}</span>
    </span>
  );
}
