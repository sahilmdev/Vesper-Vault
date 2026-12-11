import type { Entry, Field, Folder, VaultData } from '../types';
import { strength } from './strength';
import { uid } from './random';

export const DAY = 86400000;

export const live = (d: VaultData) => d.entries.filter(e => !e.deletedAt);

export function childFolders(folders: Folder[], parentId: string | null) {
  return folders.filter(f => f.parentId === parentId).sort((a, b) => a.order - b.order || a.name.localeCompare(b.name));
}

/** The folder and all of its descendants. */
export function descendantIds(folders: Folder[], id: string): Set<string> {
  const out = new Set([id]);
  let grew = true;
  while (grew) {
    grew = false;
    for (const f of folders) if (f.parentId && out.has(f.parentId) && !out.has(f.id)) { out.add(f.id); grew = true; }
  }
  return out;
}

export function folderPath(folders: Folder[], id: string | null): string {
  const parts: string[] = [];
  let cur = folders.find(f => f.id === id);
  let guard = 0;
  while (cur && guard++ < 50) {
    parts.unshift(cur.name);
    cur = folders.find(f => f.id === cur!.parentId);
  }
  return parts.join(' / ');
}

/** Moving a folder under itself or its own child would create a loop. */
export function canMoveFolder(folders: Folder[], id: string, newParent: string | null) {
  return newParent === null || !descendantIds(folders, id).has(newParent);
}

/** PINs / CVVs are short by design, so they are not judged as weak passwords. */
export const isPinLike = (f: Field) => /\b(m?pin|upi pin|cvv|cvc|otp)\b/i.test(f.label) || (/^\d{3,8}$/.test(f.value) && /pin|cvv/i.test(f.label));

export const primaryPassword = (e: Entry): Field | undefined =>
  e.fields.find(f => f.kind === 'password' && f.value && !isPinLike(f)) ?? undefined;

const SUBTITLE_LABELS = /^(user(name)?|e-?mail|login|account( number)?|customer id|card number|network name|host|email)$/i;

export function subtitle(e: Entry): string {
  const f = e.fields.find(f => f.value && SUBTITLE_LABELS.test(f.label.trim())) ?? e.fields.find(f => f.value && (f.kind === 'email' || f.kind === 'text'));
  if (!f) return e.type;
  if (f.kind === 'hidden' || /number/i.test(f.label)) return `${f.label} ending ${f.value.replace(/\s/g, '').slice(-4)}`;
  return f.value;
}

export function matches(e: Entry, q: string, folders: Folder[], includeSecrets: boolean): boolean {
  const s = q.trim().toLowerCase();
  if (!s) return true;
  const hay = [e.title, e.type, e.notes, ...e.tags, folderPath(folders, e.folderId)];
  for (const f of e.fields) {
    hay.push(f.label);
    if (includeSecrets || (f.kind !== 'password' && f.kind !== 'hidden')) hay.push(f.value);
  }
  const text = hay.join('\n').toLowerCase();
  return s.split(/\s+/).every(term => text.includes(term));
}

export interface Health {
  weak: Entry[];
  reused: Entry[];
  old: Entry[];
  expiring: Entry[];
  score: number;
  total: number;
}

export function health(d: VaultData, now = Date.now()): Health {
  const entries = live(d);
  const withPw = entries.filter(e => primaryPassword(e));
  const weak = withPw.filter(e => strength(primaryPassword(e)!.value).score <= 2);
  const counts = new Map<string, number>();
  const reusable = (f: Field) => f.kind === 'password' && !!f.value && !isPinLike(f);
  for (const e of entries) for (const f of e.fields) if (reusable(f)) counts.set(f.value, (counts.get(f.value) ?? 0) + 1);
  const reusedIds = new Set<string>();
  // A password counts as reused if it appears in two or more password fields anywhere,
  // including two fields of the same entry (e.g. login and transaction password).
  for (const e of entries) if (e.fields.some(f => reusable(f) && (counts.get(f.value) ?? 0) > 1)) reusedIds.add(e.id);
  const reused = entries.filter(e => reusedIds.has(e.id));
  const old = withPw.filter(e => now - (e.passwordChangedAt ?? e.createdAt) > 365 * DAY);
  const expiring = entries.filter(e => e.expiresAt && e.expiresAt - now < 30 * DAY);
  const bad = new Set([...weak, ...reused, ...old].map(e => e.id));
  const total = withPw.length;
  const score = total ? Math.round(100 * (1 - bad.size / total)) : 100;
  return { weak, reused, old, expiring, score, total };
}

export function initials(title: string) {
  const t = title.trim();
  const first = [...t][0];
  return first ? first.toUpperCase() : '?';
}

export function formatDate(ms?: number) {
  if (!ms) return '—';
  return new Date(ms).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' });
}

export function relTime(ms?: number, now = Date.now()) {
  if (!ms) return 'never';
  const d = now - ms;
  if (d < 60000) return 'just now';
  if (d < 3600000) return `${Math.floor(d / 60000)} min ago`;
  if (d < DAY) return `${Math.floor(d / 3600000)} h ago`;
  if (d < 2 * DAY) return 'yesterday';
  if (d < 30 * DAY) { const n = Math.floor(d / DAY); return `${n} days ago`; }
  if (d < 365 * DAY) { const n = Math.max(1, Math.floor(d / (30 * DAY))); return `${n} month${n === 1 ? '' : 's'} ago`; }
  const y = Math.floor(d / (365 * DAY));
  return `${y} year${y === 1 ? '' : 's'} ago`;
}

export function formatBytes(n: number) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

/** Snapshot an entry before editing, keeping the 20 most recent versions. */
export function withHistory(prev: Entry, next: Entry): Entry {
  const changed = prev.title !== next.title || prev.notes !== next.notes || JSON.stringify(prev.fields) !== JSON.stringify(next.fields);
  if (!changed) return next;
  const pwPrev = prev.fields.filter(f => f.kind === 'password').map(f => f.value).join('\u0000');
  const pwNext = next.fields.filter(f => f.kind === 'password').map(f => f.value).join('\u0000');
  return {
    ...next,
    passwordChangedAt: pwPrev !== pwNext ? Date.now() : next.passwordChangedAt,
    history: [{ at: prev.updatedAt, title: prev.title, fields: prev.fields, notes: prev.notes }, ...prev.history].slice(0, 20),
  };
}

export function addAudit(d: VaultData, type: string, detail?: string): VaultData {
  return { ...d, audit: [{ at: Date.now(), type, detail }, ...(d.audit ?? [])].slice(0, 200) };
}

/** Repairs data loaded from disk/imports so the UI can rely on every property existing. */
export function normalize(raw: any): VaultData {
  const d = raw && typeof raw === 'object' ? raw : {};
  const now = Date.now();
  const objs = (a: unknown): any[] => (Array.isArray(a) ? a.filter(x => x && typeof x === 'object') : []);
  const id = (x: unknown) => (x === undefined || x === null || x === '' ? uid() : String(x));
  return {
    version: 1,
    createdAt: d.createdAt ?? now,
    settings: d.settings ?? {},
    audit: objs(d.audit),
    folders: objs(d.folders).map((f: any, i: number) => ({ id: id(f.id), name: String(f.name ?? 'Folder'), parentId: f.parentId ?? null, color: f.color ?? '#7d8590', order: f.order ?? i })),
    entries: objs(d.entries).map((e: any) => ({
      id: id(e.id), folderId: e.folderId ?? null, title: String(e.title ?? ''), type: e.type ?? 'Login',
      fields: objs(e.fields).map((f: any) => ({ id: id(f.id), label: String(f.label ?? ''), value: String(f.value ?? ''), kind: f.kind ?? 'text' })),
      notes: String(e.notes ?? ''), tags: Array.isArray(e.tags) ? e.tags.map(String) : [], favorite: !!e.favorite,
      attachments: objs(e.attachments).filter((a: any) => typeof a.data === 'string').map((a: any) => ({ ...a, id: id(a.id), name: String(a.name ?? 'file'), mime: String(a.mime ?? 'application/octet-stream'), size: Number(a.size) || 0 })),
      history: objs(e.history).map((h: any) => ({ ...h, title: String(h.title ?? ''), notes: String(h.notes ?? ''), fields: objs(h.fields).map((f: any) => ({ id: id(f.id), label: String(f.label ?? ''), value: String(f.value ?? ''), kind: f.kind ?? 'text' })) })),
      // only inline raster images: never remote URLs (tracking pixels) or SVG
      icon: typeof e.icon === 'string' && /^data:image\/(png|jpe?g|webp|gif);base64,/i.test(e.icon) ? e.icon : undefined, createdAt: e.createdAt ?? now, updatedAt: e.updatedAt ?? now, lastUsedAt: e.lastUsedAt,
      passwordChangedAt: e.passwordChangedAt, expiresAt: e.expiresAt, deletedAt: e.deletedAt,
    })),
  };
}
