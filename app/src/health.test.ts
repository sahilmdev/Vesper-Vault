// Background password scoring: shared, incremental, honest while running, and gone after a lock.
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { Entry } from './types';

vi.mock('./api', () => ({
  isTauri: false,
  parseError: (e: unknown) => ({ message: String(e) }),
  api: { save: vi.fn(async () => {}), lock: vi.fn(async () => {}), appInfo: vi.fn(async () => ({})), setConfig: vi.fn(async () => {}) },
}));
const { useStore } = await import('./store');
const { useHealth } = await import('./health');
const { peekStrength } = await import('./lib/strength');

const pw = (i: number) => `Zx${i * 7919}#qLm${i}`;
const entries = (n: number): Entry[] => Array.from({ length: n }, (_, i) => ({ id: 'e' + i, folderId: null, title: 'E' + i, type: 'Login', fields: [{ id: 'f', label: 'Password', value: i === n - 1 ? 'password' : pw(i), kind: 'password' }], notes: '', tags: [], favorite: false, attachments: [], history: [], createdAt: Date.now(), updatedAt: Date.now() }));
const load = (n: number) => useStore.setState({ phase: 'unlocked', data: { version: 1, createdAt: 0, settings: {}, audit: [], folders: [], entries: entries(n) } });
const pause = (ms: number) => new Promise(r => setTimeout(r, ms));
const finished = async () => { while (!useHealth.getState().result) await pause(5); return useHealth.getState().result!; };

beforeEach(async () => { await useStore.getState().lockNow(true); useStore.setState({ data: null, phase: 'locked' }); });

describe('background scoring', () => {
  it('shows no verdict until the last password is scored', async () => {
    load(300);
    expect(useHealth.getState().result).toBeNull();
    expect(useHealth.getState()).toMatchObject({ total: 300 });
    const h = await finished();
    expect(h.weak.map(e => e.id)).toContain('e299');
    expect(h.total).toBe(300);
  }, 30000);

  it('locking stops it, empties the cache, and nothing refills it', async () => {
    load(300);
    await pause(30);
    expect(peekStrength(pw(0))).toBeTruthy();
    await useStore.getState().lockNow(false);
    await pause(60);
    expect(entries(300).filter(e => peekStrength(e.fields[0].value))).toEqual([]);
    expect(useHealth.getState()).toEqual({ result: null, done: 0, total: 0 });
  });

  it('a change while running restarts from the cached scores and reports the new data only', async () => {
    load(200);
    await pause(20);
    void useStore.getState().commit(d => ({ ...d, entries: d.entries.slice(0, 50) }));
    expect((await finished()).total).toBe(50);
    await pause(60);
    expect(useHealth.getState().result!.total).toBe(50);
  }, 30000);
});
