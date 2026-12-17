import { useState } from 'react';
import { useStore } from '../store';
import { useHealth } from '../health';
import { subtitle, formatDate, relTime } from '../lib/vaultOps';
import type { Entry } from '../types';
import { EntryIcon, entryColor } from './EntryList';

type Key = 'weak' | 'reused' | 'old' | 'expiring';
const INFO: Record<Key, [string, string]> = {
  weak: ['Weak', 'Easy to guess. Generate a new one.'],
  reused: ['Reused', 'The same password is used in more than one place, even twice inside one entry. If one site leaks, the others are at risk.'],
  old: ['Older than a year', 'Not changed in over 12 months.'],
  expiring: ['Reminders', 'Entries whose change-by date is near or past.'],
};

export function HealthView() {
  const { data, startEdit } = useStore();
  const { result: h, done, total } = useHealth();
  const [tab, setTab] = useState<Key>('weak');
  if (!data) return null;
  if (!h) return (
    <section className="col detail" style={{ gridColumn: '2 / 4' }}>
      <div className="healthwrap" style={{ maxWidth: '62rem' }}>
        <div className="crumb">Checked on this device only · nothing is sent online</div>
        <h1 style={{ fontWeight: 500, fontSize: '2.4rem', letterSpacing: '-.03em', marginBottom: '1.6rem' }}>Password health</h1>
        <div className="score" role="status"><span className="spin" /><div className="muted">Checking passwords… {done} of {total}</div></div>
      </div>
    </section>
  );
  const list: Entry[] = h[tab];
  const tone = h.score >= 80 ? 'var(--ok)' : h.score >= 50 ? 'var(--warn)' : 'var(--danger)';
  return (
    <section className="col detail" style={{ gridColumn: '2 / 4' }}>
      <div className="healthwrap" style={{ maxWidth: '62rem' }}>
        <div className="crumb">Checked on this device only · nothing is sent online</div>
        <h1 style={{ fontWeight: 500, fontSize: '2.4rem', letterSpacing: '-.03em', marginBottom: '1.6rem' }}>Password health</h1>
        <div className="score">
          <div className="num" style={{ color: tone }}>{h.score}</div>
          <div><div style={{ fontSize: '1.1rem', fontWeight: 500 }}>{h.score >= 80 ? 'Looking good' : h.score >= 50 ? 'Some passwords need attention' : 'Several passwords are at risk'}</div>
            <div className="muted" style={{ fontSize: '.9rem', marginTop: '.2rem' }}>{h.total} passwords checked for strength, reuse and age.</div></div>
        </div>
        <div className="hcards">
          {(Object.keys(INFO) as Key[]).map(k => (
            <button key={k} className={`hcard ${tab === k ? 'on' : ''}`} onClick={() => setTab(k)}>
              <div className="n" style={{ color: h[k].length ? (k === 'expiring' || k === 'old' ? 'var(--warn)' : 'var(--danger)') : 'var(--ok)' }}>{h[k].length}</div>
              <div className="l">{INFO[k][0]}</div>
            </button>
          ))}
        </div>
        <p className="muted" style={{ margin: '1.6rem 0 .6rem', fontSize: '.92rem' }}>{INFO[tab][1]}</p>
        <div>
          {list.map(e => (
            <div key={e.id} className="ent" style={{ cursor: 'default' }}>
              <EntryIcon e={e} color={entryColor(data, e)} />
              <div className="tx"><div className="t">{e.title || 'Untitled'}</div><div className="s">{subtitle(e)} · {tab === 'expiring' ? `change by ${formatDate(e.expiresAt)}` : `password set ${relTime(e.passwordChangedAt ?? e.createdAt)}`}</div></div>
              <button className="btn ghost sm" onClick={() => useStore.setState({ view: { kind: 'all' }, selectedId: e.id })}>Open</button>
              <button className="btn primary sm" onClick={() => { useStore.setState({ view: { kind: 'all' } }); startEdit(e.id); }}>Fix</button>
            </div>
          ))}
          {!list.length && <div className="empty" style={{ padding: '2rem 0', textAlign: 'left' }}>Nothing here. Nice.</div>}
        </div>
      </div>
    </section>
  );
}
