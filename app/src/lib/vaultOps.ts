import type { Attachment, AuditEvent, Entry, Field, FieldKind, Folder, HistoryItem, VaultData } from '../types';
import { strength } from './strength';
import { uid } from './random';
import { FIELD_KINDS } from './templates';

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
export const isPinLike = (f: Field) => /\b(m?pin|upi pin|cvv|cvc|otp)\b/i.test(f.label) || (/^\d{3,8}$/.test(f.value) && /pin(code|\d*)\b|cvv/i.test(f.label));

/** The passwords of an entry that are judged: filled in, and not a PIN. */
export const realPasswords = (e: Entry): Field[] => e.fields.filter(f => f.kind === 'password' && f.value && !isPinLike(f));

export const primaryPassword = (e: Entry): Field | undefined => realPasswords(e)[0];

const SUBTITLE_LABELS = /^(user(name)?|e-?mail|login|account( number)?|customer id|card number|network name|host|email)$/i;

export function subtitle(e: Entry): string {
  const tail = (f: Field) => f.value.replace(/\s/g, '').slice(-4);
  // never a password, and never a hidden value so short that its "ending" is the whole thing
  const showable = (f: Field) => f.value && f.kind !== 'password' && f.kind !== 'link' && (f.kind !== 'hidden' || f.value.replace(/\s/g, '').length > 6);
  const f = e.fields.find(f => showable(f) && SUBTITLE_LABELS.test(f.label.trim())) ?? e.fields.find(f => f.value && (f.kind === 'email' || f.kind === 'text'));
  if (!f) return e.type;
  if (f.kind === 'hidden' || /number/i.test(f.label)) return `${f.label} ending ${tail(f)}`;
  return f.value;
}

export function matches(e: Entry, q: string, folders: Folder[], includeSecrets: boolean): boolean {
  const s = q.normalize('NFC').trim().toLowerCase();
  if (!s) return true;
  const hay = [e.title, e.type, e.notes, ...e.tags, folderPath(folders, e.folderId)];
  for (const f of e.fields) {
    hay.push(f.label);
    if (f.kind === 'link') continue; // the value is an internal id, not text
    if (includeSecrets || (f.kind !== 'password' && f.kind !== 'hidden')) hay.push(f.value);
  }
  const text = hay.join('\n').normalize('NFC').toLowerCase();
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
  const weak = withPw.filter(e => realPasswords(e).some(f => strength(f.value).score <= 2));
  const counts = new Map<string, number>();
  for (const e of entries) for (const f of realPasswords(e)) counts.set(f.value, (counts.get(f.value) ?? 0) + 1);
  const reusedIds = new Set<string>();
  // A password counts as reused if it appears in two or more password fields anywhere,
  // including two fields of the same entry (e.g. login and transaction password).
  for (const e of entries) if (realPasswords(e).some(f => (counts.get(f.value) ?? 0) > 1)) reusedIds.add(e.id);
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
  // only a new value counts: not reordering or removing, and not a PIN unless the entry has nothing else
  const judged = primaryPassword(next) ? realPasswords(next) : next.fields.filter(f => f.kind === 'password' && f.value);
  const before = new Set(prev.fields.filter(f => f.kind === 'password').map(f => f.value));
  return {
    ...next,
    passwordChangedAt: judged.some(f => !before.has(f.value)) ? Date.now() : next.passwordChangedAt,
    history: [{ at: prev.updatedAt, title: prev.title, fields: prev.fields, notes: prev.notes }, ...prev.history].slice(0, 20),
  };
}

export function addAudit(d: VaultData, type: string, detail?: string): VaultData {
  return { ...d, audit: [{ at: Date.now(), type, detail }, ...(d.audit ?? [])].slice(0, 200) };
}

/** Any JSON value as text. String() alone throws on objects such as {"toString": 1}. */
const str = (v: unknown, def = ''): string =>
  v === undefined || v === null ? def : typeof v === 'object' ? JSON.stringify(v) : String(v);

/** A timestamp that Date can represent, otherwise undefined. */
const time = (v: unknown): number | undefined => (typeof v === 'number' && Math.abs(v) <= 8.64e15 ? v : undefined);

/** Hands out ids, replacing missing ones and any already used in the same list. */
function idMaker() {
  const seen = new Set<string>();
  return (v: unknown): string => {
    let id = str(v);
    if (!id || seen.has(id)) id = uid();
    seen.add(id);
    return id;
  };
}

/** Folders whose parent is missing, or that sit in a loop, would be unreachable: move them to the top level. */
function rootStrays(folders: Folder[]) {
  const byId = new Map(folders.map(f => [f.id, f]));
  const ok = new Set<string>();
  for (const start of folders) {
    const path = new Set<string>();
    let f = start;
    while (!ok.has(f.id)) {
      path.add(f.id);
      const parent = f.parentId === null ? undefined : byId.get(f.parentId);
      if (!parent || path.has(parent.id)) { f.parentId = null; break; }
      f = parent;
    }
    path.forEach(id => ok.add(id));
  }
}

/** Repairs data loaded from disk/imports so the UI can rely on every property existing. */
export function normalize(raw: any): VaultData {
  const d = raw && typeof raw === 'object' ? raw : {};
  const now = Date.now();
  const objs = (a: unknown): any[] => (Array.isArray(a) ? a.filter(x => x && typeof x === 'object') : []);
  const ref = (v: unknown) => str(v) || null;
  const fieldsOf = (a: unknown): Field[] => {
    const id = idMaker();
    return objs(a).map(f => ({ id: id(f.id), label: str(f.label), value: str(f.value), kind: FIELD_KINDS.some(k => k.kind === f.kind) ? f.kind as FieldKind : 'text' }));
  };
  const folderId = idMaker(), entryId = idMaker();
  const folders: Folder[] = objs(d.folders).map((f, i) => ({ id: folderId(f.id), name: str(f.name, 'Folder'), parentId: ref(f.parentId), color: typeof f.color === 'string' ? f.color : '#7d8590', order: Number.isFinite(f.order) ? f.order : i }));
  rootStrays(folders);
  const known = new Set(folders.map(f => f.id));
  return {
    version: 1,
    createdAt: time(d.createdAt) ?? now,
    settings: d.settings && typeof d.settings === 'object' && !Array.isArray(d.settings) ? d.settings : {},
    audit: objs(d.audit).map((a): AuditEvent => ({ at: time(a.at) ?? 0, type: str(a.type), ...(a.detail === undefined || a.detail === null ? {} : { detail: str(a.detail) }) })),
    folders,
    entries: objs(d.entries).map((e): Entry => {
      const attachmentId = idMaker();
      const folder = ref(e.folderId);
      return {
        id: entryId(e.id), folderId: folder && known.has(folder) ? folder : null, title: str(e.title), type: str(e.type, 'Login'),
        fields: fieldsOf(e.fields),
        notes: str(e.notes), tags: Array.isArray(e.tags) ? e.tags.map((t: unknown) => str(t)) : [], favorite: !!e.favorite,
        attachments: objs(e.attachments).filter(a => typeof a.data === 'string').map((a): Attachment => ({ ...a, id: attachmentId(a.id), name: str(a.name, 'file'), mime: str(a.mime, 'application/octet-stream'), size: Number.isFinite(a.size) ? a.size : 0 })),
        history: objs(e.history).map((h): HistoryItem => ({ ...h, at: time(h.at) ?? 0, title: str(h.title), notes: str(h.notes), fields: fieldsOf(h.fields) })),
        // only inline raster images: never remote URLs (tracking pixels) or SVG
        icon: typeof e.icon === 'string' && /^data:image\/(png|jpe?g|webp|gif);base64,/i.test(e.icon) ? e.icon : undefined, createdAt: time(e.createdAt) ?? now, updatedAt: time(e.updatedAt) ?? now, lastUsedAt: time(e.lastUsedAt),
        passwordChangedAt: time(e.passwordChangedAt), expiresAt: time(e.expiresAt), deletedAt: e.deletedAt ? time(e.deletedAt) ?? now : undefined,
      };
    }),
  };
}
