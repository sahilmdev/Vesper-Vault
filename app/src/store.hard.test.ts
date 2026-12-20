// Adversarial store tests: locking in the middle of things, failed saves, double submits,
// and stale async results that land after the user has moved on.
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Entry, VaultData } from './types';

let saves: { data: VaultData; ok: () => void; fail: (e?: string) => void }[] = [];
let auto: 'ok' | 'fail' | 'manual' = 'ok';
let lockGate: Promise<void> = Promise.resolve();
const log: string[] = [];
vi.mock('./api', () => ({
  isTauri: false,
  parseError: (e: unknown) => ({ message: String(e) }),
  api: {
    save: vi.fn((json: string) => {
      log.push('save');
      if (auto === 'ok') { saves.push({ data: JSON.parse(json), ok() {}, fail() {} }); return Promise.resolve(); }
      if (auto === 'fail') return Promise.reject('disk full');
      return new Promise<void>((ok, no) => saves.push({ data: JSON.parse(json), ok, fail: (e = 'disk full') => no(e) }));
    }),
    lock: vi.fn(async (full: boolean) => { await lockGate; log.push('lock:' + full); }),
    appInfo: vi.fn(async () => ({})),
    setConfig: vi.fn(async () => {}),
    copySecret: vi.fn(async () => {}),
    touch: vi.fn(async () => { log.push('touch'); }),
    setUnsaved: vi.fn(async (u: boolean) => { log.push('unsaved:' + u); }),
    clearClipboard: vi.fn(async () => { log.push('clear'); }),
    quit: vi.fn(async () => { log.push('quit'); }),
  },
}));

const { useStore, flushLock, hasUnsaved } = await import('./store');
const S = () => useStore.getState();
const tick = () => new Promise(r => setTimeout(r, 0));
const entry = (id: string, p: Partial<Entry> = {}): Entry => ({ id, folderId: null, title: id, type: 'Login', fields: [], notes: '', tags: [], favorite: false, attachments: [], history: [], createdAt: 1, updatedAt: 1, ...p });
const texts = () => S().toasts.map(t => t.text).join(' | ');
const byId = (id: string) => S().data!.entries.find(e => e.id === id);

beforeEach(async () => {
  auto = 'ok'; saves = []; log.length = 0; lockGate = Promise.resolve();
  useStore.setState({
    phase: 'unlocked', confirmReq: null, editing: null, editDirty: false, editingIsNew: false, view: { kind: 'all' }, search: '', toasts: [], selectedId: null, multi: [], modal: null,
    unsaved: false, lastActivity: Date.now(),
    data: { version: 1, createdAt: 0, settings: {}, audit: [], folders: [{ id: 'f', name: 'F', parentId: null, color: '#fff', order: 0 }, { id: 'g', name: 'G', parentId: null, color: '#fff', order: 1 }], entries: [entry('a'), entry('b'), entry('t', { deletedAt: 5 })] },
  });
});

describe('saving an entry', () => {
  it('a double-clicked Save creates the entry once', async () => {
    S().startNew();
    const e = { ...S().editing!, title: 'New' };
    await Promise.all([S().saveEdit(e), S().saveEdit(e)]);
    expect(S().data!.entries.filter(x => x.title === 'New')).toHaveLength(1);
  });

  it('a slow save finishing does not close the next editor or change the selection', async () => {
    auto = 'manual';
    S().startEdit('a');
    const done = S().saveEdit({ ...S().editing!, title: 'A2' });
    await tick();
    S().startEdit('b');
    saves.shift()!.ok();
    await done;
    expect(S().editing?.id).toBe('b');
    expect(S().selectedId).toBe('b');
  });

  it('a slow trash finishing does not clear the next selection', async () => {
    auto = 'manual';
    const done = S().trash(['a']);
    S().select('b');
    await tick();
    saves.shift()!.ok();
    await done;
    expect(S().selectedId).toBe('b');
  });

  it('keeps moves and stars made from the list while the editor was open', async () => {
    S().startEdit('a');
    const e = { ...S().editing!, title: 'A2' };
    await S().moveEntries(['a'], 'f');
    await S().toggleFavorite('a');
    await S().saveEdit(e);
    expect(byId('a')).toMatchObject({ title: 'A2', folderId: 'f', favorite: true });
  });

  it('never saves into a folder that was deleted while editing', async () => {
    S().setView({ kind: 'folder', id: 'f' });
    await tick();
    S().startNew();
    const e = { ...S().editing!, title: 'N' };
    await S().deleteFolder('f');
    await S().saveEdit(e);
    expect(byId(e.id)!.folderId).toBeNull();
  });
});

describe('failed saves', () => {
  it('are never reported as saved, keep the data, and are flagged until a save works', async () => {
    auto = 'fail';
    S().startEdit('a');
    await S().saveEdit({ ...S().editing!, title: 'A2' });
    expect(texts()).not.toMatch(/Changes saved/);
    expect(S().saveError).toBe('disk full');
    expect(byId('a')!.title).toBe('A2');
    expect(S().unsaved).toBe(true);
    auto = 'ok';
    expect(await S().commit(d => d)).toBe(true);
    expect(S().unsaved).toBe(false);
    expect(saves[saves.length - 1].data.entries[0].title).toBe('A2');
  });

  it('locking retries a failed save before the key is wiped', async () => {
    auto = 'fail';
    await S().trash(['a']);
    auto = 'ok';
    await S().lockNow(true);
    expect(saves[saves.length - 1].data.entries[0].deletedAt).toBeTruthy();
    expect(log.slice(-2)).toEqual(['save', 'lock:true']);
  });

  it('locking says so when the retry fails too', async () => {
    auto = 'fail';
    await S().trash(['a']);
    await S().lockNow(true);
    expect(texts()).toMatch(/could not be saved/);
    expect(S().unsaved).toBe(false);
  });

  it('commit after lock reports failure instead of pretending', async () => {
    await S().lockNow(false);
    expect(await S().commit(d => d)).toBe(false);
  });
});

describe('locking', () => {
  it('during a save: the edit is kept, not reported as discarded, and nothing leaks back', async () => {
    auto = 'manual';
    S().startEdit('a');
    useStore.setState({ editDirty: true });
    const saving = S().saveEdit({ ...S().editing!, title: 'A2' });
    const locking = S().lockNow(false);
    await tick();
    expect(saves[0].data.entries[0].title).toBe('A2');
    saves.shift()!.ok();
    await Promise.all([saving, locking]);
    expect(texts()).not.toMatch(/discarded/);
    expect(S()).toMatchObject({ phase: 'locked', data: null, editing: null, selectedId: null });
  });

  it('only says edits were discarded when there were some', async () => {
    S().startEdit('a');
    await S().lockNow(false);
    expect(texts()).not.toMatch(/discarded/);
  });

  it('wipes every trace of vault content from state', async () => {
    const mark = 'S3CRET';
    useStore.setState({ data: { ...S().data!, entries: [entry('x', { title: mark })] }, search: mark, editing: entry('x', { title: mark }), selectedId: mark, multi: [mark], view: { kind: 'tag', tag: mark }, modal: { kind: 'largeType', value: mark, label: mark } });
    S().toast(`${mark} copied`, 'copy', 30);
    S().toast(`Moved to ${mark}`);
    void S().confirm({ title: mark });
    await S().lockNow(true);
    expect(JSON.stringify(S())).not.toContain(mark);
  });

  it('an unlock can wait for the previous lock to reach the backend', async () => {
    let open!: () => void;
    lockGate = new Promise(r => { open = r; });
    void S().lockNow(false);
    let settled = false;
    const p = flushLock().then(() => { settled = true; });
    await tick();
    expect(settled).toBe(false);
    open();
    await p;
    expect(log).toContain('lock:false');
  });

  it('the first mouse move after the idle limit locks instead of resetting the timer', async () => {
    useStore.setState({ lastActivity: Date.now() - (S().config.autoLockMinutes * 60000 + 1000) });
    S().activity();
    expect(S().phase).toBe('locked');
    await flushLock();
    expect(log).toContain('lock:true');
  });

  it('a manual lock asks before dropping unsaved edits; a forced one does not', async () => {
    S().startEdit('a');
    useStore.setState({ editDirty: true });
    const p = S().requestLock(false);
    S().confirmReq!.resolve(false);
    await p;
    expect(S()).toMatchObject({ phase: 'unlocked' });
    expect(S().editing).not.toBeNull();
    await S().lockNow(false);
    expect(S().phase).toBe('locked');
  });
});

describe('navigation and bulk actions', () => {
  it('permanent delete only ever touches entries that are in the Trash', async () => {
    await S().destroy(['a', 'b', 't']);
    expect(S().data!.entries.map(e => e.id)).toEqual(['a', 'b']);
  });

  it('setView resolves once the view changed, so "New entry here" lands in that folder', async () => {
    if (await S().setView({ kind: 'folder', id: 'f' })) S().startNew();
    expect(S().editing?.folderId).toBe('f');
  });

  it('starring many entries is one save (each save rotates a backup)', async () => {
    await S().setFavorite(['a', 'b'], true);
    expect(saves).toHaveLength(1);
    expect(S().data!.entries.map(e => e.favorite)).toEqual([true, true, false]);
  });
});

describe('one vault at a time', () => {
  it('a slow save of vault A reaches the backend before its lock, and the next unlock waits for both', async () => {
    auto = 'manual';
    void S().trash(['a']);
    void S().trash(['b']);
    void S().lockNow(true);
    let unlocked = false;
    const next = flushLock().then(() => { unlocked = true; log.push('unlock B'); });
    await tick(); saves.shift()!.ok(); await tick();
    expect(unlocked).toBe(false);
    saves.shift()!.ok();
    await next;
    expect(log).toEqual(['save', 'save', 'lock:true', 'unlock B']);
  });

  it('"different vault" errors stay visible and the data stays in memory', async () => {
    auto = 'manual';
    const p = S().trash(['a']);
    await tick();
    saves.shift()!.fail('The file at this location is now a different vault. Nothing was saved.');
    await p;
    expect(S().saveError).toMatch(/^The file at this location is now a different vault/);
    expect(S().unsaved).toBe(true);
    expect(byId('a')!.deletedAt).toBeTruthy();
  });
});

describe('backup warnings', () => {
  it('show until a save works, stay closed once dismissed, and return for a new problem', async () => {
    const { api } = await import('./api');
    const say = (m: string | null) => vi.mocked(api.save).mockImplementationOnce(async () => m);
    say('usb gone');
    expect(await S().commit(d => d)).toBe(true);
    expect(S()).toMatchObject({ backupError: 'usb gone', backupErrorHidden: false, unsaved: false });
    useStore.setState({ backupErrorHidden: true });
    say('usb gone'); await S().commit(d => d);
    expect(S().backupErrorHidden).toBe(true);
    say('disk full'); await S().commit(d => d);
    expect(S()).toMatchObject({ backupError: 'disk full', backupErrorHidden: false });
    say(null); await S().commit(d => d);
    expect(S().backupError).toBe('');
  });
});

describe('selection', () => {
  it('ctrl-clicking down to one entry selects that one, so list and detail pane agree', () => {
    useStore.setState({ selectedId: 'a' });
    S().toggleMulti('b');
    expect(S().multi).toEqual(['a', 'b']);
    S().toggleMulti('a');
    expect([S().multi, S().selectedId]).toEqual([[], 'b']);
    S().toggleMulti('b');
    expect([S().multi, S().selectedId]).toEqual([[], null]);
  });

  it('clicking the entry that was selected before "New entry" opens it again', async () => {
    useStore.setState({ selectedId: 'a' });
    S().startNew();
    S().select('a');
    await tick();
    expect([S().editing, S().selectedId]).toEqual([null, 'a']);
  });

  it('clicking the entry that is being edited never throws the edits away', async () => {
    S().startEdit('a');
    useStore.setState({ editDirty: true });
    S().setSearch('a');
    S().select('a');
    await tick();
    expect([S().editing?.id, S().confirmReq]).toEqual(['a', null]);
  });

  it('a move reports whether it was really saved', async () => {
    expect(await S().moveEntries(['a'], 'f')).toBe(true);
    auto = 'fail';
    expect(await S().moveEntries(['a'], 'g')).toBe(false);
  });
});

describe('opening a vault', () => {
  it('drops a master password typed on the setup or recovery screen from the strength cache', async () => {
    const { strength, peekStrength } = await import('./lib/strength');
    useStore.setState({ phase: 'locked', data: null });
    strength('fake-master-PW-123');
    S().opened(JSON.stringify({ version: 1, createdAt: 0, settings: {}, audit: [], folders: [], entries: [] }), 'C:/x.vault');
    expect(peekStrength('fake-master-PW-123')).toBeUndefined();
  });
});

describe('quitting (Settings, tray Quit, closing the window)', () => {
  it('quits straight away when nothing would be lost, saving first', async () => {
    await S().quitApp();
    expect(log.filter(x => x !== 'save' && x !== 'touch')).toEqual(['lock:true', 'clear', 'quit']);
  });
  it('asks about a failed save, and keeping the vault open cancels the quit and re-arms the question', async () => {
    useStore.setState({ unsaved: true });
    const q = S().quitApp();
    await tick();
    expect(S().confirmReq?.title).toMatch(/without saving/);
    S().confirmReq!.resolve(false);
    await q;
    expect(log).not.toContain('quit');
    expect(log).toContain('unsaved:true');
    expect(S().phase).toBe('unlocked');
  });
  it('asks about an edited entry, and "lock anyway" quits', async () => {
    S().startEdit('a');
    useStore.setState({ editDirty: true });
    const q = S().quitApp();
    await tick();
    S().confirmReq!.resolve(true);
    await q;
    expect(log[log.length - 1]).toBe('quit');
  });
  it('quits from the lock screen without asking', async () => {
    await S().lockNow(true);
    log.length = 0;
    await S().quitApp();
    expect(log).toEqual(['clear', 'quit']);
  });
  it('counts a failed save or a dirty editor as unsaved', () => {
    expect(hasUnsaved({ unsaved: false, editing: null, editDirty: false })).toBe(false);
    expect(hasUnsaved({ unsaved: true, editing: null, editDirty: false })).toBe(true);
    expect(hasUnsaved({ unsaved: false, editing: entry('a'), editDirty: true })).toBe(true);
    expect(hasUnsaved({ unsaved: false, editing: entry('a'), editDirty: false })).toBe(false);
  });
});

describe('activity is passed to the Rust backstop auto-lock', () => {
  it('at most once per 15 seconds', () => {
    const now = vi.spyOn(Date, 'now');
    let t = 10_000_000;
    now.mockImplementation(() => t);
    log.length = 0;
    S().activity(); t += 5000; S().activity(); t += 5000; S().activity();
    expect(log.filter(x => x === 'touch')).toHaveLength(1);
    t += 16000; S().activity();
    expect(log.filter(x => x === 'touch')).toHaveLength(2);
    now.mockRestore();
  });
});
