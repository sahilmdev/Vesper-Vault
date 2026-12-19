import { useEffect, useRef, useState } from 'react';
import { api, dialogs, parseError } from '../api';
import { flushLock, useStore } from '../store';
import { Icon } from './Icon';
import { PasswordInput, StrengthBars } from './common';

const fileName = (p: string) => p.split(/[\\/]/).pop() || p;

function Clock() {
  const [now, setNow] = useState(new Date());
  useEffect(() => { const t = setInterval(() => setNow(new Date()), 10000); return () => clearInterval(t); }, []);
  return <div className="lock-time">{now.toLocaleDateString(undefined, { weekday: 'long', day: 'numeric', month: 'long' })} · {now.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })}</div>;
}

function Countdown({ seconds, onDone }: { seconds: number; onDone: () => void }) {
  const [left, setLeft] = useState(seconds);
  const doneRef = useRef(onDone);
  doneRef.current = onDone;
  // depends on `seconds` only: an inline onDone must not restart the countdown on every parent render
  useEffect(() => {
    const end = Date.now() + seconds * 1000;
    setLeft(seconds);
    const t = setInterval(() => { const l = Math.max(0, Math.round((end - Date.now()) / 1000)); setLeft(l); if (l === 0) { clearInterval(t); doneRef.current(); } }, 500);
    return () => clearInterval(t);
  }, [seconds]);
  return <div className="lockout-clock">{String(Math.floor(left / 60)).padStart(2, '0')}:{String(left % 60).padStart(2, '0')}</div>;
}

type Mode = 'password' | 'pin' | 'recovery' | 'vaults';

export function LockScreen() {
  const { info, vaultPath, config, opened, refreshInfo, setConfig } = useStore();
  const [wanted, setMode] = useState<Mode>('password');
  const [password, setPassword] = useState('');
  const [show, setShow] = useState(false);
  const [keyfile, setKeyfile] = useState<string | null>(config.keyfiles[vaultPath] ?? null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ text: string; warn?: boolean } | null>(null);
  const [lockedFor, setLockedFor] = useState(0);
  const [exists, setExists] = useState(true);
  const formRef = useRef<HTMLFormElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  // PIN / Hello reopen the vault that was just locked, so offer them only while that one is shown
  const sameVault = info?.vaultPath === vaultPath;
  const quickPin = sameVault && !!info?.quickPin, quickHello = sameVault && !!info?.quickHello;
  const mode: Mode = wanted === 'pin' && !quickPin ? 'password' : wanted;

  useEffect(() => { setKeyfile(config.keyfiles[vaultPath] ?? null); api.vaultExists(vaultPath).then(setExists).catch(() => setExists(false)); }, [vaultPath]); // eslint-disable-line
  useEffect(() => { if (info?.lockout.locked) setLockedFor(info.lockout.secondsLeft); }, [info]);
  useEffect(() => { if (quickPin && mode === 'password') setMode('pin'); }, [quickPin]); // eslint-disable-line

  // the field is disabled while checking, which drops its focus: give it back for the next try
  useEffect(() => { if (!busy) inputRef.current?.focus(); }, [busy]);

  const shake = () => { const f = formRef.current; if (f) { f.classList.remove('shake'); void f.offsetWidth; f.classList.add('shake'); } };

  function handleError(e: unknown) {
    const p = parseError(e);
    if (p.lockedSeconds) { setLockedFor(p.lockedSeconds); setMsg(null); refreshInfo().catch(() => {}); return; }
    shake();
    const warn = p.attemptsLeft !== undefined && p.attemptsLeft <= 5;
    setMsg({ text: p.attemptsLeft !== undefined ? `${p.message}. ${p.attemptsLeft} attempt${p.attemptsLeft === 1 ? '' : 's'} left before a 30-minute lock.` : p.message, warn: !warn ? undefined : true });
  }

  async function submit(e?: React.FormEvent) {
    e?.preventDefault();
    if (!password || busy) { if (!password) shake(); return; }
    setBusy(true); setMsg(null);
    try {
      await flushLock();
      const r = await api.unlock(vaultPath, password, keyfile);
      if (config.rememberKeyfile) {
        const keyfiles = { ...config.keyfiles };
        if (keyfile) keyfiles[vaultPath] = keyfile; else delete keyfiles[vaultPath];
        setConfig({ keyfiles });
      }
      setPassword('');
      opened(r.data, r.path, r.failedSinceSuccess);
    } catch (err) { handleError(err); setPassword(''); }
    finally { setBusy(false); }
  }

  async function hello() {
    setBusy(true); setMsg(null);
    try { await flushLock(); const r = await api.quickUnlockHello(); opened(r.data, r.path, r.failedSinceSuccess); }
    catch (err) { handleError(err); }
    finally { setBusy(false); }
  }

  async function chooseKeyfile() {
    const p = await dialogs.openFile('Choose your key file');
    if (p) setKeyfile(p);
  }

  if (lockedFor > 0) {
    return (
      <div className="lockwrap"><div className="lockcard">
        <Clock />
        <h1 className="lock-title">Locked <em>out</em></h1>
        <p className="lock-sub">Too many wrong attempts. Every unlock method is paused.</p>
        <Countdown seconds={lockedFor} onDone={() => { setLockedFor(0); setMode('password'); refreshInfo().catch(() => {}); }} />
        <p className="muted" style={{ fontSize: '.9rem' }}>After this, you'll need your master password.</p>
      </div></div>
    );
  }

  if (mode === 'recovery') return <RecoveryFlow onBack={() => setMode('password')} onError={handleError} />;
  if (mode === 'vaults') return <VaultPicker onBack={() => setMode('password')} />;

  return (
    <div className="lockwrap"><div className="lockcard">
      <Clock />
      <h1 className="lock-title">{config.theme === 'aurora' ? <>Welcome <em>back</em></> : config.theme === 'paper' ? <>Vesper<em>.</em></> : <>Vesper <em>Vault</em></>}</h1>
      <p className="lock-sub">{fileName(vaultPath).replace(/\.vault$/, '')} · encrypted on this device</p>

      {!exists ? (
        <div className="stack">
          <div className="banner warn"><Icon name="warn" />This vault file can't be found. It may have been moved or deleted.</div>
          <button className="btn ghost" onClick={() => setMode('vaults')}>Choose another vault</button>
        </div>
      ) : mode === 'pin' && quickPin ? (
        <PinEntry busy={busy} onSubmit={async pin => {
          setBusy(true); setMsg(null);
          try { await flushLock(); const r = await api.quickUnlockPin(pin); opened(r.data, r.path, r.failedSinceSuccess); }
          catch (err) { handleError(err); }
          finally { setBusy(false); }
        }} formRef={formRef} inputRef={inputRef} />
      ) : (
        <form className="pw" ref={formRef} onSubmit={submit}>
          <input ref={inputRef} type={show ? 'text' : 'password'} placeholder="Master password" value={password} onChange={e => setPassword(e.target.value)} autoFocus spellCheck={false} autoComplete="off" disabled={busy} aria-label="Master password" />
          <button type="button" className="eye" onClick={() => setShow(!show)} aria-label={show ? 'Hide password' : 'Show password'}><Icon name={show ? 'eyeoff' : 'eye'} /></button>
          <button className="go" type="submit" aria-label="Unlock" disabled={busy}>{busy ? <span className="spin" /> : <Icon name="arrow" />}</button>
        </form>
      )}

      <div className={`lock-msg ${msg?.warn ? 'warn' : ''}`}>{msg?.text}</div>

      {exists && (
        <div className="lock-alt">
          {quickHello && <button className="chip" onClick={hello} disabled={busy}><Icon name="hello" />Windows Hello</button>}
          {quickPin && mode !== 'pin' && <button className="chip" onClick={() => setMode('pin')}><Icon name="key" />Use PIN</button>}
          {mode === 'pin' && <button className="chip" onClick={() => setMode('password')}><Icon name="lock" />Use master password</button>}
          {mode === 'password' && (
            <button className={`chip ${keyfile ? 'on' : ''}`} onClick={keyfile ? () => setKeyfile(null) : chooseKeyfile} title={keyfile ?? 'Add a key file'}>
              <Icon name="file" /><span>{keyfile ? fileName(keyfile) : 'Key file'}</span>{keyfile && <Icon name="x" />}
            </button>
          )}
        </div>
      )}

      <div className="lock-foot">
        <button disabled={busy} onClick={() => setMode('vaults')}>Vault <b>{fileName(vaultPath)}</b> · switch</button>
        <button disabled={busy} onClick={() => setMode('recovery')}>Forgot password?</button>
      </div>
    </div></div>
  );
}

function PinEntry({ onSubmit, busy, formRef, inputRef }: { onSubmit: (pin: string) => void; busy: boolean; formRef: React.RefObject<HTMLFormElement>; inputRef: React.RefObject<HTMLInputElement> }) {
  const [pin, setPin] = useState('');
  return (
    <form ref={formRef} onSubmit={e => { e.preventDefault(); if (pin.length >= 4) { onSubmit(pin); setPin(''); } }}>
      <div className="pw">
        <input ref={inputRef} type="password" inputMode="numeric" placeholder="PIN" value={pin} maxLength={12} autoFocus disabled={busy} aria-label="PIN"
          onChange={e => setPin(e.target.value.replace(/\D/g, ''))} />
        <button className="go" type="submit" aria-label="Unlock with PIN" disabled={busy || pin.length < 4}>{busy ? <span className="spin" /> : <Icon name="arrow" />}</button>
      </div>
    </form>
  );
}

function RecoveryFlow({ onBack, onError }: { onBack: () => void; onError: (e: unknown) => void }) {
  const { vaultPath, opened } = useStore();
  const [key, setKey] = useState('');
  const [pw, setPw] = useState('');
  const [pw2, setPw2] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  async function go(e: React.FormEvent) {
    e.preventDefault();
    if (pw.length < 8) return setErr('Use at least 8 characters for the new master password.');
    if (pw !== pw2) return setErr('The two passwords do not match.');
    setBusy(true); setErr('');
    try {
      await flushLock();
      const r = await api.unlockRecovery(vaultPath, key, pw, null);
      const { config, setConfig } = useStore.getState();
      if (config.keyfiles[vaultPath]) { const keyfiles = { ...config.keyfiles }; delete keyfiles[vaultPath]; setConfig({ keyfiles }); } // no longer needed
      opened(r.data, r.path);
      useStore.getState().commit(d => ({ ...d, audit: [{ at: Date.now(), type: 'recovery', detail: 'Unlocked with recovery key; master password reset' }, ...d.audit] }));
      useStore.getState().toast('Master password reset. Your recovery key still works.');
    } catch (x) { const p = parseError(x); if (p.lockedSeconds) onError(x); else setErr(p.attemptsLeft !== undefined ? `${p.message}. ${p.attemptsLeft} attempts left.` : p.message); }
    finally { setBusy(false); }
  }
  return (
    <div className="lockwrap"><form className="setup" onSubmit={go}>
      <button type="button" className="link" onClick={onBack} style={{ marginBottom: '1.5rem' }}>← Back</button>
      <h1>Recover your vault</h1>
      <p className="lead">Enter the recovery key you saved when you created this vault, then choose a new master password. Any key file requirement is removed; you can add one again in Settings.</p>
      <div className="stack">
        <div><label className="label">Recovery key</label><input className="input mono" value={key} onChange={e => setKey(e.target.value)} placeholder="XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX" autoFocus spellCheck={false} /></div>
        <div><label className="label">New master password</label><PasswordInput value={pw} onChange={setPw} /><div style={{ marginTop: '.5rem' }}><StrengthBars value={pw} /></div></div>
        <div><label className="label">Repeat new master password</label><PasswordInput value={pw2} onChange={setPw2} /></div>
        {err && <div className="error-text">{err}</div>}
        <button className="btn primary block" disabled={busy || !key}>{busy ? <span className="spin" /> : 'Unlock and reset password'}</button>
      </div>
    </form></div>
  );
}

function VaultPicker({ onBack }: { onBack: () => void }) {
  const { config, vaultPath } = useStore();
  const recent = Array.from(new Set([vaultPath, ...(config.recentVaults ?? [])])).filter(Boolean);
  const pick = (p: string) => { useStore.setState({ vaultPath: p }); onBack(); };
  return (
    <div className="lockwrap"><div className="setup">
      <button className="link" onClick={onBack} style={{ marginBottom: '1.5rem' }}>← Back</button>
      <h1>Your vaults</h1>
      <p className="lead">Each vault is a separate encrypted file with its own master password.</p>
      <div className="vaultpick">
        {recent.map(p => (
          <button key={p} onClick={() => pick(p)}>
            <Icon name="vault" />
            <div style={{ minWidth: 0, flex: 1 }}><div>{fileName(p)}</div><div className="p">{p}</div></div>
            {p === vaultPath && <span className="pill">current</span>}
          </button>
        ))}
      </div>
      <div className="row" style={{ marginTop: '1rem' }}>
        <button className="btn ghost" onClick={async () => { const p = await dialogs.openFile('Open a vault file', [{ name: 'Vault', extensions: ['vault'] }]); if (p) pick(p); }}><Icon name="upload" />Open vault file…</button>
        <button className="btn ghost" onClick={() => useStore.setState({ phase: 'setup' })}><Icon name="plus" />Create new vault</button>
      </div>
    </div></div>
  );
}
