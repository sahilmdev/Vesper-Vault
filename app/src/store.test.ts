// Store-level races: overlapping confirm dialogs, locking with a dialog open, the unsaved-edits
// guard, and saves that overlap (they must reach the backend one at a time, in order).
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Entry, VaultData } from './types';

const calls: string[] = [];
let releaseSave: (() => void)[] = [];
vi.mock('./api', () => ({
  isTauri: false,
  parseError: (e: unknown) => ({ message: String(e) }),
  api: {
    save: vi.fn((json: string) => new Promise<void>(res => {
      calls.push('start:' + JSON.parse(json).entries.length);
      releaseSave.push(() => { calls.push('end:' + JSON.parse(json).entries.length); res(); });
    })),
    lock: vi.fn(async () => { calls.push('lock'); }),
    appInfo: vi.fn(async () => ({ lockout: { locked: false, secondsLeft: 0, attemptsLeft: 15, failedSinceSuccess: 0 } })),
    setConfig: vi.fn(async () => {}),
  },
}));

const { useStore } = await import('./store');
const tick = () => new Promise(r => setTimeout(r, 0));
const vault = () => ({ version: 1, createdAt: 0, folders: [], entries: [], settings: {}, audit: [] });
const ask = () => useStore.getState().confirm({ title: 'Delete?', body: 'x' });

beforeEach(() => {
  calls.length = 0;
  releaseSave = [];
  useStore.setState({ phase: 'unlocked', data: vault() as never, confirmReq: null, editing: null, editDirty: false, view: { kind: 'all' } });
});

describe('confirm dialogs', () => {
  it('a second dialog cancels the first instead of leaving it hanging', async () => {
    const first = ask();
    const second = ask();
    await expect(first).resolves.toBe(false);
    expect(useStore.getState().confirmReq).not.toBeNull();
    useStore.getState().confirmReq!.resolve(true);
    await expect(second).resolves.toBe(true);
    expect(useStore.getState().confirmReq).toBeNull();
  });

  it('many dialogs at once: all but the last cancel, the last one is shown', async () => {
    const ps = Array.from({ length: 10 }, ask);
    useStore.getState().confirmReq!.resolve(true);
    expect(await Promise.all(ps)).toEqual([...Array(9).fill(false), true]);
  });

  it('locking with a dialog open resolves it as cancel and clears it', async () => {
    const p = ask();
    await useStore.getState().lockNow(false);
    await expect(p).resolves.toBe(false);
    expect(useStore.getState().confirmReq).toBeNull();
    expect(useStore.getState().phase).toBe('locked');
  });

  it('unsaved-edits guard: Cancel keeps the editor, Discard leaves it', async () => {
    useStore.setState({ editing: { id: 'e1' } as never, editDirty: true });
    useStore.getState().setView({ kind: 'favorites' });
    await tick();
    useStore.getState().confirmReq!.resolve(false);
    await tick();
    expect(useStore.getState().editing).not.toBeNull();
    expect(useStore.getState().view.kind).toBe('all');
    useStore.getState().setView({ kind: 'favorites' });
    await tick();
    useStore.getState().confirmReq!.resolve(true);
    await tick();
    expect(useStore.getState().editing).toBeNull();
    expect(useStore.getState().view.kind).toBe('favorites');
  });
});

describe('overlapping saves', () => {
  it('run one at a time in order, and lock waits for them', async () => {
    const { commit } = useStore.getState();
    const add = (id: string) => (d: VaultData): VaultData => ({ ...d, entries: [...d.entries, { id } as Entry] });
    void commit(add('a'));
    void commit(add('b'));
    void commit(add('c'));
    const locked = useStore.getState().lockNow(false);
    for (let i = 0; i < 3; i++) {
      await tick();
      expect(calls.filter(c => c.startsWith('start')).length).toBe(i + 1); // never two in flight
      releaseSave.shift()!();
    }
    await locked;
    expect(calls).toEqual(['start:1', 'end:1', 'start:2', 'end:2', 'start:3', 'end:3', 'lock']);
  });
});
