import { create } from 'zustand';
import type { AppConfig, AppInfo, Entry, Folder, VaultData } from './types';
import { api, parseError } from './api';
import { mergeConfig, FOLDER_COLORS } from './lib/defaults';
import { addAudit, descendantIds, normalize, withHistory } from './lib/vaultOps';
import { uid } from './lib/random';
import { fieldsFor } from './lib/templates';

export type Phase = 'boot' | 'setup' | 'locked' | 'unlocked';
export type View =
  | { kind: 'all' | 'favorites' | 'recent' | 'health' | 'trash' }
  | { kind: 'folder'; id: string }
  | { kind: 'tag'; tag: string };

export type Modal =
  | null
  | { kind: 'settings'; tab?: string }
  | { kind: 'import' }
  | { kind: 'export' }
  | { kind: 'folder'; folder?: Folder; parentId: string | null }
  | { kind: 'largeType'; value: string; label: string }
  | { kind: 'move'; ids: string[] }
  | { kind: 'history'; entryId: string };

export interface Toast { id: string; text: string; kind: 'info' | 'error' | 'copy'; seconds?: number }

export interface ConfirmReq {
  title: string;
  body?: string;
  confirmLabel?: string;
  danger?: boolean;
  resolve: (ok: boolean) => void;
}

export type SortKey = 'name' | 'updated' | 'created' | 'used';

interface State {
  phase: Phase;
  info: AppInfo | null;
  config: AppConfig;
  data: VaultData | null;
  vaultPath: string;
  view: View;
  selectedId: string | null;
  multi: string[];
  search: string;
  sort: SortKey;
  editing: Entry | null;
  editDirty: boolean;
  editingIsNew: boolean;
  modal: Modal;
  confirmReq: ConfirmReq | null;
  toasts: Toast[];
  lastActivity: number;
  revealAll: boolean;
  noticeAfterUnlock: string | null;

  boot(): Promise<void>;
  refreshInfo(): Promise<AppInfo>;
  setConfig(patch: Partial<AppConfig>): Promise<void>;
  opened(dataJson: string, path: string, failedSince?: number): void;
  lockNow(full: boolean): Promise<void>;
  commit(fn: (d: VaultData) => VaultData): Promise<void>;
  setView(v: View): void;
  select(id: string | null): void;
  toggleMulti(id: string, range?: boolean, visible?: string[]): void;
  clearMulti(): void;
  setSearch(q: string): void;
  setSort(s: SortKey): void;
  startNew(type?: string): void;
  startEdit(id: string): void;
  cancelEdit(): void;
  saveEdit(e: Entry): Promise<void>;
  trash(ids: string[]): Promise<void>;
  restore(ids: string[]): Promise<void>;
  destroy(ids: string[]): Promise<void>;
  toggleFavorite(id: string): Promise<void>;
  moveEntries(ids: string[], folderId: string | null): Promise<void>;
  touch(id: string): void;
  saveFolder(f: Partial<Folder> & { name: string; parentId: string | null }): Promise<void>;
  moveFolder(id: string, parentId: string | null): Promise<void>;
  deleteFolder(id: string): Promise<void>;
  openModal(m: Modal): void;
  closeModal(): void;
  toast(text: string, kind?: Toast['kind'], seconds?: number): void;
  dismissToast(id: string): void;
  confirm(o: Omit<ConfirmReq, 'resolve'>): Promise<boolean>;
  activity(): void;
  copy(text: string, label: string, entryId?: string): Promise<void>;
}

let saveChain: Promise<void> = Promise.resolve();
/** Resolves once every queued save has finished (use before operations that rewrite the vault file). */
export const flushSaves = () => saveChain.catch(() => {});

export const useStore = create<State>((set, get) => ({
  phase: 'boot',
  info: null,
  config: mergeConfig(undefined),
  data: null,
  vaultPath: '',
  view: { kind: 'all' },
  selectedId: null,
  multi: [],
  search: '',
  sort: 'name',
  editing: null,
  editDirty: false,
  editingIsNew: false,
  modal: null,
  confirmReq: null,
  toasts: [],
  lastActivity: Date.now(),
  revealAll: false,
  noticeAfterUnlock: null,

  async boot() {
    const info = await get().refreshInfo();
    const config = mergeConfig(info.config);
    const vaultPath = info.vaultPath || info.defaultVaultPath;
    const known = info.vaultExists || (config.recentVaults?.length ?? 0) > 0;
    set({ config, vaultPath, phase: known ? 'locked' : 'setup' });
  },

  async refreshInfo() {
    const info = await api.appInfo();
    set({ info });
    return info;
  },

  async setConfig(patch) {
    const config = mergeConfig({ ...get().config, ...patch });
    set({ config });
    try { await api.setConfig(config); } catch (e) { get().toast(parseError(e).message, 'error'); }
  },

  opened(dataJson, path, failedSince = 0) {
    let data: VaultData;
    try { data = normalize(JSON.parse(dataJson)); } catch { get().toast('Vault data could not be read', 'error'); return; }
    const notice = failedSince > 0 ? `${failedSince} wrong unlock attempt${failedSince === 1 ? '' : 's'} since you last opened the vault.` : null;
    set({ data, phase: 'unlocked', vaultPath: path || get().vaultPath, lastActivity: Date.now(), selectedId: null, multi: [], editing: null, editDirty: false, modal: null, revealAll: false, search: '', noticeAfterUnlock: notice, view: { kind: 'all' } });
    get().commit(d => addAudit(d, 'unlock', failedSince ? `${failedSince} failed attempts before` : undefined));
    // remember this vault so it reopens on next start and shows in the vault picker
    const p = get().vaultPath, cfg = get().config;
    if (p && (cfg.lastVault !== p || cfg.recentVaults?.[0] !== p)) {
      get().setConfig({ lastVault: p, recentVaults: [p, ...(cfg.recentVaults ?? []).filter(x => x !== p)].slice(0, 10) });
    }
  },

  async lockNow(full) {
    if (get().phase !== 'unlocked') return;
    const hadUnsaved = !!get().editing;
    // a pending confirm dialog may describe an entry: dismiss it (resolves as "cancel")
    get().confirmReq?.resolve(false);
    // wipe decrypted data from UI memory first
    set({ data: null, editing: null, editDirty: false, modal: null, confirmReq: null, selectedId: null, multi: [], search: '', revealAll: false, noticeAfterUnlock: null, phase: 'locked' });
    if (hadUnsaved) get().toast('Vault locked. Unsaved edits were discarded.', 'error');
    await saveChain.catch(() => {});
    try { await api.lock(full); } catch { /* ignore */ }
    try { await get().refreshInfo(); } catch { /* lock screen works without fresh info */ }
  },

  async commit(fn) {
    const cur = get().data;
    if (!cur) return;
    const next = fn(cur);
    set({ data: next });
    const json = JSON.stringify(next);
    saveChain = saveChain.then(() => api.save(json)).catch(e => { get().toast('Could not save: ' + parseError(e).message, 'error'); });
    return saveChain;
  },

  setView(view) { leaveEdit(get).then(ok => { if (ok) set({ view, selectedId: null, multi: [], search: '', editing: null, editDirty: false }); }); },
  select(id) { if (get().editing && get().selectedId === id) return; leaveEdit(get).then(ok => { if (ok) set({ selectedId: id, multi: [], editing: null, editDirty: false }); }); },
  toggleMulti(id, range, visible) {
    const { multi, selectedId } = get();
    if (range && visible) {
      const anchor = multi[multi.length - 1] ?? selectedId;
      const a = visible.indexOf(anchor ?? id), b = visible.indexOf(id);
      if (a >= 0 && b >= 0) {
        const [lo, hi] = a < b ? [a, b] : [b, a];
        set({ multi: Array.from(new Set([...multi, ...visible.slice(lo, hi + 1)])) });
        return;
      }
    }
    const base = multi.length ? multi : selectedId ? [selectedId] : [];
    set({ multi: base.includes(id) ? base.filter(x => x !== id) : [...base, id] });
  },
  clearMulti() { set({ multi: [] }); },
  setSearch(search) { set({ search, selectedId: null, multi: [] }); },
  setSort(sort) { set({ sort }); },

  startNew(type = 'Login') {
    if (get().editing && get().editDirty) { leaveEdit(get).then(ok => { if (ok) { set({ editing: null, editDirty: false }); get().startNew(type); } }); return; }
    const v = get().view;
    const now = Date.now();
    set({
      editingIsNew: true, editDirty: false,
      editing: { id: uid(), folderId: v.kind === 'folder' ? v.id : null, title: '', type, fields: fieldsFor(type), notes: '', tags: v.kind === 'tag' ? [v.tag] : [], favorite: v.kind === 'favorites', attachments: [], history: [], createdAt: now, updatedAt: now, passwordChangedAt: now },
    });
  },
  startEdit(id) {
    if (get().editing && get().editDirty) { leaveEdit(get).then(ok => { if (ok) { set({ editing: null, editDirty: false }); get().startEdit(id); } }); return; }
    const e = get().data?.entries.find(x => x.id === id);
    if (e) set({ editing: structuredClone(e), editingIsNew: false, editDirty: false, selectedId: id });
  },
  cancelEdit() { set({ editing: null, editDirty: false }); },
  async saveEdit(e) {
    const isNew = get().editingIsNew;
    const now = Date.now();
    const clean: Entry = { ...e, title: e.title.trim(), updatedAt: now };
    await get().commit(d => {
      if (isNew) return { ...d, entries: [...d.entries, clean] };
      return { ...d, entries: d.entries.map(x => (x.id === e.id ? withHistory(x, clean) : x)) };
    });
    set({ editing: null, editDirty: false, selectedId: clean.id });
    get().toast(isNew ? 'Entry created' : 'Changes saved');
  },

  async trash(ids) {
    const now = Date.now();
    await get().commit(d => ({ ...d, entries: d.entries.map(e => (ids.includes(e.id) ? { ...e, deletedAt: now } : e)) }));
    set({ selectedId: null, multi: [] });
    get().toast(ids.length === 1 ? 'Moved to Trash' : `${ids.length} entries moved to Trash`);
  },
  async restore(ids) {
    await get().commit(d => ({ ...d, entries: d.entries.map(e => (ids.includes(e.id) ? { ...e, deletedAt: undefined, folderId: d.folders.some(f => f.id === e.folderId) ? e.folderId : null } : e)) }));
    set({ selectedId: null, multi: [] });
    get().toast('Restored');
  },
  async destroy(ids) {
    await get().commit(d => ({ ...d, entries: d.entries.filter(e => !ids.includes(e.id)) }));
    set({ selectedId: null, multi: [] });
  },
  async toggleFavorite(id) {
    await get().commit(d => ({ ...d, entries: d.entries.map(e => (e.id === id ? { ...e, favorite: !e.favorite } : e)) }));
  },
  async moveEntries(ids, folderId) {
    await get().commit(d => ({ ...d, entries: d.entries.map(e => (ids.includes(e.id) ? { ...e, folderId, updatedAt: Date.now() } : e)) }));
    set({ multi: [] });
  },
  touch(id) {
    // last-used is cosmetic; saved with the next change rather than writing the file on every copy
    const d = get().data;
    if (d) set({ data: { ...d, entries: d.entries.map(e => (e.id === id ? { ...e, lastUsedAt: Date.now() } : e)) } });
  },

  async saveFolder(f) {
    await get().commit(d => {
      if (f.id) return { ...d, folders: d.folders.map(x => (x.id === f.id ? { ...x, ...f } as Folder : x)) };
      const siblings = d.folders.filter(x => x.parentId === f.parentId).length;
      return { ...d, folders: [...d.folders, { id: uid(), name: f.name, parentId: f.parentId, color: f.color ?? FOLDER_COLORS[d.folders.length % FOLDER_COLORS.length], order: siblings }] };
    });
  },
  async moveFolder(id, parentId) {
    const d0 = get().data;
    // never move a folder into itself or one of its own subfolders (would orphan the subtree)
    if (!d0 || (parentId && descendantIds(d0.folders, id).has(parentId))) return;
    await get().commit(d => ({ ...d, folders: d.folders.map(f => (f.id === id ? { ...f, parentId, order: d.folders.filter(x => x.parentId === parentId).length } : f)) }));
  },
  async deleteFolder(id) {
    const d = get().data;
    if (!d) return;
    const ids = descendantIds(d.folders, id);
    const now = Date.now();
    await get().commit(d => ({
      ...d,
      folders: d.folders.filter(f => !ids.has(f.id)),
      entries: d.entries.map(e => (e.folderId && ids.has(e.folderId) ? { ...e, folderId: null, deletedAt: e.deletedAt ?? now } : e)),
    }));
    const v = get().view;
    if (v.kind === 'folder' && ids.has(v.id)) set({ view: { kind: 'all' } });
  },

  openModal(modal) { set({ modal }); },
  closeModal() { set({ modal: null }); },
  toast(text, kind = 'info', seconds) {
    const id = uid();
    set({ toasts: [...get().toasts.filter(t => !(kind === 'copy' && t.kind === 'copy')), { id, text, kind, seconds }] });
    setTimeout(() => get().dismissToast(id), kind === 'error' ? 6000 : kind === 'copy' ? 3500 : 2600);
  },
  dismissToast(id) { set({ toasts: get().toasts.filter(t => t.id !== id) }); },
  confirm(o) {
    get().confirmReq?.resolve(false); // never orphan an earlier pending confirm
    return new Promise(resolve => set({ confirmReq: { ...o, resolve: (ok: boolean) => { set({ confirmReq: null }); resolve(ok); } } }));
  },
  activity() { set({ lastActivity: Date.now() }); },
  async copy(text, label, entryId) {
    const secs = get().config.clipboardClearSeconds;
    try {
      await api.copySecret(text, secs);
      get().toast(secs > 0 ? `${label} copied · clears in ${secs}s` : `${label} copied`, 'copy', secs);
      if (entryId) get().touch(entryId);
    } catch (e) {
      get().toast(parseError(e).message, 'error');
    }
  },
}));


/** Ask before discarding unsaved edits in the entry editor. */
function leaveEdit(get: () => State): Promise<boolean> {
  const s = get();
  if (!s.editing || !s.editDirty) return Promise.resolve(true);
  return s.confirm({ title: 'Discard unsaved changes?', body: 'You have edits in this entry that have not been saved.', confirmLabel: 'Discard', danger: true });
}
