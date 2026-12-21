import type { ModeId } from './data/types.ts';

export const MODE_LABEL: Record<ModeId, string> = {
  control: 'Ordinary container',
  'guard-doc': "Nym's documented check",
  'guard-strict': 'Strict guard, our port',
  box: 'Airlock box',
};

export const MODE_NOTE: Record<ModeId, string> = {
  control: 'Same image, ordinary Docker network, no guard.',
  'guard-doc': 'The in-process check as Nym documents it. It detects and does not stop.',
  'guard-strict': 'Our enforcing port of that guard: fetch() through the mixnet, other direct TCP refused.',
  box: 'No route out. The only exit is the mixnet tunnel.',
};

export function shortCommit(c: string | null | undefined): string {
  return c ? c.slice(0, 12) : 'not recorded';
}

export function utc(iso: string | null | undefined, withDate = false): string {
  if (!iso) return 'not recorded';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const s = d.toISOString();
  return withDate ? `${s.slice(0, 10)} ${s.slice(11, 19)} UTC` : `${s.slice(11, 19)} UTC`;
}

export function day(iso: string | null | undefined): string {
  if (!iso) return 'not recorded';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toISOString().slice(0, 10);
}

export function n(v: number | null | undefined, unit = ''): string {
  if (v === null || v === undefined) return 'n/a';
  return `${Number.isInteger(v) ? v.toLocaleString('en-US') : v.toLocaleString('en-US', { maximumFractionDigits: 1 })}${unit}`;
}
