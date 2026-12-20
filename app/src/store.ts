import { create } from 'zustand';
import type { AppConfig, AppInfo, Entry, Folder, VaultData } from './types';
import { api, parseError } from './api';
import { mergeConfig, FOLDER_COLORS } from './lib/defaults';
import { addAudit, descendantIds, normalize, withHistory } from './lib/vaultOps';
import { uid } from './lib/random';
import { fieldsFor } from './lib/templates';
import { clearStrengthCache } from './lib/strength';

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
  /** true while the newest data exists only in memory because the last save failed */
  unsaved: boolean;
  /** why the last save failed */
  saveError: string;
  /** what is wrong with the backups since the last save ('' = nothing) */
  backupError: string;
  /** the user closed the warning; it comes back if the problem changes */
  backupErrorHidden: boolean;

  boot(): Promise<void>;
  refreshInfo(): Promise<AppInfo>;
  setConfig(patch: Partial<AppConfig>): Promise<void>;
  opened(dataJson: string, path: string, failedSince?: number): void;
  /** Locks at once, discarding unsaved edits (auto-lock, Windows lock, tray). */
  lockNow(full: boolean): Promise<void>;
  /** Lock chosen by the user inside the window: asks first if something would be lost. */
  requestLock(full: boolean): Promise<void>;
  /** Quit chosen by the user (Settings, tray, window close): asks first if something would be lost. */
  quitApp(): Promise<void>;
  /** Resolves to true only if the change really reached the vault file. */
  commit(fn: (d: VaultData) => VaultData): Promise<boolean>;
  /** Resolves to false if the user chose to keep editing. */
  setView(v: View): Promise<boolean>;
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
  setFavorite(ids: string[], on: boolean): Promise<void>;
  /** Resolves to true once the move is saved. */
  moveEntries(ids: string[], folderId: string | null): Promise<boolean>;
  touch(id: string): void;
  saveFolder(f: Partial<Folder> & { name: string; parentId: string | null }): Promise<void>;
  moveFolder(id: string, parentId: string | null): Promise<void>;
  deleteFolder(id: string): Promise<void>;
  openModal(m: Modal): void;
  closeModal(): void;
  toast(text: string, kind?: Toast['kind'], seconds?: number): void;
  dismissToast(id: string): void;
  confirm(o: Omit<ConfirmReq, 'resolve'>): Promise<boolean>;
  /** Text for a wrong master password typed inside the open vault. If it caused a lockout the backend
   *  has already wiped the key, so the window must lock too: nothing could be saved any more. */
  credentialError(e: unknown): string;
  activity(): void;
  /** Auto-locks if the idle limit has passed. */
  checkIdle(): void;
  copy(text: string, label: string, entryId?: string): Promise<void>;
}

let saveChain: Promise<void> = Promise.resolve();
/** Resolves once every queued save has finished (use before operations that rewrite the vault file). */
export const flushSaves = () => saveChain.catch(() => {});

let locking: Promise<void> = Promise.resolve();
/** Resolves once a lock in progress has reached the backend. Unlocking before that would let the
 *  late "lock" call wipe the new session while the UI shows the vault as open. */
export const flushLock = () => locking;

/** Activity is passed on to Rust at most this often (its backstop auto-lock allows a minute of slack). */
const TOUCH_EVERY_MS = 15000;
let lastTouch = 0;

const idleExpired = (s: State) => s.phase === 'unlocked' && s.config.autoLockMinutes > 0 && Date.now() - s.lastActivity > s.config.autoLockMinutes * 60000;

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
  unsaved: false,
  saveError: '',
  backupError: '',
  backupErrorHidden: false,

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
    try { data = normalize(JSON.parse(dataJson)); } catch { get().toast('Vault data could not be read', 'error'); api.lock(true).catch(() => {}); return; }
    // the setup / recovery screen unmounts only after phase is 'unlocked', so its own cleanup keeps the new master password
    clearStrengthCache();
    const notice = failedSince > 0 ? `${failedSince} wrong unlock attempt${failedSince === 1 ? '' : 's'} since you last opened the vault.` : null;
    set({ data, phase: 'unlocked', vaultPath: path || get().vaultPath, lastActivity: Date.now(), selectedId: null, multi: [], editing: null, editDirty: false, modal: null, revealAll: false, search: '', noticeAfterUnlock: notice, unsaved: false, backupError: '', backupErrorHidden: false, view: { kind: 'all' } });
    get().commit(d => addAudit(d, 'unlock', failedSince ? `${failedSince} failed attempts before` : undefined));
    // remember this vault so it reopens on next start and shows in the vault picker
    const p = get().vaultPath, cfg = get().config;
    if (p && (cfg.lastVault !== p || cfg.recentVaults?.[0] !== p)) {
      get().setConfig({ lastVault: p, recentVaults: [p, ...(cfg.recentVaults ?? []).filter(x => x !== p)].slice(0, 10) });
    }
  },

  async requestLock(full) {
    const s = get();
    if ((s.editing && s.editDirty) || s.unsaved) {
      const ok = await s.confirm({ title: 'Lock without saving?', body: s.unsaved ? 'Your latest changes could not be saved to the vault file. They will be lost if saving fails again.' : 'You have edits in this entry that have not been saved.', confirmLabel: 'Lock anyway', danger: true });
      if (!ok) return;
    }
    await get().lockNow(full);
  },

  async quitApp() {
    if (get().phase === 'unlocked') {
      await get().requestLock(true);
      if (get().phase === 'unlocked') { api.setUnsaved(hasUnsaved(get())).catch(() => {}); return; } // chose to keep editing
    }
    await flushLock(); // pending saves land before the process ends
    await api.clearClipboard().catch(() => {});
    await api.quit();
  },

  lockNow(full) {
    if (get().phase !== 'unlocked') return locking;
    const hadUnsaved = !!get().editing && get().editDirty;
    const last = get().data;
    // a pending confirm dialog may describe an entry: dismiss it (resolves as "cancel")
    get().confirmReq?.resolve(false);
    // wipe decrypted data from UI memory first
    set({ data: null, editing: null, editDirty: false, modal: null, confirmReq: null, selectedId: null, multi: [], search: '', view: { kind: 'all' }, toasts: get().toasts.filter(t => t.kind === 'error'), revealAll: false, noticeAfterUnlock: null, phase: 'locked' });
    clearStrengthCache(); // its keys are the vault's passwords
    if (hadUnsaved) get().toast('Vault locked. Unsaved edits were discarded.', 'error');
    return (locking = (async () => {
      await flushSaves();
      if (get().unsaved) {
        // last chance: after the lock the key is gone and the newest changes with it
        try { await api.save(JSON.stringify(last)); }
        catch (e) { get().toast('Vault locked, but your last changes could not be saved: ' + parseError(e).message, 'error'); }
        set({ unsaved: false });
      }
      try { await api.lock(full); } catch { /* ignore */ }
      try { await get().refreshInfo(); } catch { /* lock screen works without fresh info */ }
    })());
  },

  async commit(fn) {
    const cur = get().data;
    if (!cur) return false;
    const next = fn(cur);
    set({ data: next });
    const json = JSON.stringify(next);
    const attempt = flushSaves().then(() => api.save(json)).then(
      trouble => {
        const backupError = trouble || '';
        set(s => ({ unsaved: false, backupError, backupErrorHidden: s.backupErrorHidden && s.backupError === backupError }));
        return true;
      },
      e => { set({ unsaved: true, saveError: parseError(e).message }); return false; }, // App shows this until a save works
    );
    saveChain = attempt.then(() => {});
    return attempt;
  },

  async setView(view) {
    const ok = await leaveEdit(get);
    if (ok) set({ view, selectedId: null, multi: [], search: '', editing: null, editDirty: false });
    return ok;
  },
  select(id) { if (id && get().editing?.id === id) return; // already open in the editor
    leaveEdit(get).then(ok => { if (ok) set({ selectedId: id, multi: [], editing: null, editDirty: false }); }); },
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
    const next = base.includes(id) ? base.filter(x => x !== id) : [...base, id];
    // one entry left is a plain selection: otherwise the list marks one entry and the detail pane (with its Trash button) shows another
    set(next.length > 1 ? { multi: next } : { multi: [], selectedId: next[0] ?? null });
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
    const { editingIsNew: isNew, editing: opened } = get();
    if (opened?.id !== e.id) return; // second click of a double-click, or the vault locked meanwhile
    const saving = get().commit(d => {
      const folderOk = (id: string | null) => (d.folders.some(f => f.id === id) ? id : null); // deleted while editing
      const clean: Entry = { ...e, title: e.title.trim(), updatedAt: Date.now(), folderId: folderOk(e.folderId) };
      const cur = d.entries.find(x => x.id === e.id);
      if (!cur) return { ...d, entries: [...d.entries, clean] };
      // moved, starred or used from the list while the editor was open: keep that unless changed here too
      if (e.folderId === opened.folderId) clean.folderId = folderOk(cur.folderId);
      if (e.favorite === opened.favorite) clean.favorite = cur.favorite;
      clean.lastUsedAt = cur.lastUsedAt;
      return { ...d, entries: d.entries.map(x => (x.id === e.id ? withHistory(x, clean) : x)) };
    });
    // Close the editor now, not after the (possibly slow) write: by then another one may be open.
    set({ editing: null, editDirty: false, selectedId: e.id });
    if (await saving) get().toast(isNew ? 'Entry created' : 'Changes saved');
  },

  async trash(ids) {
    const now = Date.now();
    const saving = get().commit(d => ({ ...d, entries: d.entries.map(e => (ids.includes(e.id) ? { ...e, deletedAt: now } : e)) }));
    set({ selectedId: null, multi: [] });
    if (await saving) get().toast(ids.length === 1 ? 'Moved to Trash' : `${ids.length} entries moved to Trash`);
  },
  async restore(ids) {
    const saving = get().commit(d => ({ ...d, entries: d.entries.map(e => (ids.includes(e.id) ? { ...e, deletedAt: undefined, folderId: d.folders.some(f => f.id === e.folderId) ? e.folderId : null } : e)) }));
    set({ selectedId: null, multi: [] });
    if (await saving) get().toast('Restored');
  },
  async destroy(ids) {
    // only entries already in the Trash can be erased, whatever list the ids came from
    const saving = get().commit(d => ({ ...d, entries: d.entries.filter(e => !(e.deletedAt && ids.includes(e.id))) }));
    set({ selectedId: null, multi: [] });
    await saving;
  },
  async toggleFavorite(id) {
    await get().commit(d => ({ ...d, entries: d.entries.map(e => (e.id === id ? { ...e, favorite: !e.favorite } : e)) }));
  },
  async setFavorite(ids, on) {
    await get().commit(d => ({ ...d, entries: d.entries.map(e => (ids.includes(e.id) ? { ...e, favorite: on } : e)) }));
  },
  async moveEntries(ids, folderId) {
    const saving = get().commit(d => ({ ...d, entries: d.entries.map(e => (ids.includes(e.id) ? { ...e, folderId, updatedAt: Date.now() } : e)) }));
    set({ multi: [] });
    return saving;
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
    const v = get().view;
    const saving = get().commit(d => ({
      ...d,
      folders: d.folders.filter(f => !ids.has(f.id)),
      entries: d.entries.map(e => (e.folderId && ids.has(e.folderId) ? { ...e, folderId: null, deletedAt: e.deletedAt ?? now } : e)),
    }));
    if (v.kind === 'folder' && ids.has(v.id)) set({ view: { kind: 'all' } });
    await saving;
  },

  openModal(modal) { set({ modal }); },
  closeModal() { set({ modal: null }); },
  toast(text, kind = 'info', seconds) {
    const id = uid();
    set({ toasts: [...get().toasts.filter(t => !(kind === 'copy' && t.kind === 'copy') && !(t.text === text && t.kind === kind)), { id, text, kind, seconds }] });
    setTimeout(() => get().dismissToast(id), kind === 'error' ? 6000 : kind === 'copy' ? 3500 : 2600);
  },
  dismissToast(id) { set({ toasts: get().toasts.filter(t => t.id !== id) }); },
  confirm(o) {
    get().confirmReq?.resolve(false); // never orphan an earlier pending confirm
    return new Promise(resolve => set({ confirmReq: { ...o, resolve: (ok: boolean) => { set({ confirmReq: null }); resolve(ok); } } }));
  },
  credentialError(e) {
    const p = parseError(e);
    if (p.lockedSeconds) {
      get().lockNow(true);
      get().toast('Too many wrong attempts. The vault was locked.', 'error');
    }
    return p.attemptsLeft !== undefined ? `${p.message}. ${p.attemptsLeft} attempt${p.attemptsLeft === 1 ? '' : 's'} left.` : p.message;
  },
  activity() {
    // Timers are paused during sleep and throttled in a hidden window, so the first mouse move after a
    // long absence can arrive before the auto-lock timer: it must lock, not restart the countdown.
    if (idleExpired(get())) { get().lockNow(true); get().toast('Locked after inactivity'); return; }
    const now = Date.now();
    set({ lastActivity: now });
    if (now - lastTouch > TOUCH_EVERY_MS) { lastTouch = now; api.touch().catch(() => {}); }
  },
  checkIdle() { if (idleExpired(get())) get().activity(); },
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


/** Changes that exist only in the window: a failed save, or an entry being edited. */
export const hasUnsaved = (s: Pick<State, 'unsaved' | 'editing' | 'editDirty'>) => s.unsaved || (!!s.editing && s.editDirty);

/** Ask before discarding unsaved edits in the entry editor. */
function leaveEdit(get: () => State): Promise<boolean> {
  const s = get();
  if (!s.editing || !s.editDirty) return Promise.resolve(true);
  return s.confirm({ title: 'Discard unsaved changes?', body: 'You have edits in this entry that have not been saved.', confirmLabel: 'Discard', danger: true });
}
