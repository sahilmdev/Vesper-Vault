// Password scoring for the whole vault. One score costs several milliseconds, so a large vault is
// scored in short slices that leave the window responsive. Sidebar, HealthView and EntryList all
// read this one result; nothing is reported as healthy until every password has been looked at.
import { create } from 'zustand';
import { useStore } from './store';
import { peekStrength, strength } from './lib/strength';
import { health, live, primaryPassword, type Health } from './lib/vaultOps';
import type { VaultData } from './types';

const SLICE_MS = 12;
const REPORT_MS = 250;

/** `result` is null while passwords are still being scored. */
export const useHealth = create<{ result: Health | null; done: number; total: number }>(() => ({ result: null, done: 0, total: 0 }));

let run = 0; // only the newest run may continue: a lock or a change to the vault cancels the older one

function start(data: VaultData | null) {
  const me = ++run;
  if (!data) { useHealth.setState({ result: null, done: 0, total: 0 }); return; }
  const all = new Set(live(data).map(e => primaryPassword(e)?.value).filter((v): v is string => !!v));
  const todo = [...all].filter(p => !peekStrength(p));
  let i = 0, reported = 0;
  const slice = () => {
    if (me !== run) return;
    const t0 = performance.now();
    while (i < todo.length && performance.now() - t0 < SLICE_MS) strength(todo[i++]);
    if (i >= todo.length) { useHealth.setState({ result: health(data), done: all.size, total: all.size }); return; }
    if (!reported || t0 - reported > REPORT_MS) { reported = t0; useHealth.setState({ result: null, done: all.size - todo.length + i, total: all.size }); }
    setTimeout(slice, 0);
  };
  slice();
}

useStore.subscribe((s, prev) => { if (s.data !== prev.data) start(s.data); });
start(useStore.getState().data);
