import { useEffect, useState } from 'react';
import { api, dialogs, onBackendEvent, parseError } from '../api';
import { flushLock, useStore } from '../store';
import { emptyVault, FOLDER_COLORS } from '../lib/defaults';
import { strength } from '../lib/strength';
import { uid } from '../lib/random';
import { Icon } from './Icon';
import { PasswordInput, StrengthBars } from './common';

const STARTER = ['Email', 'Banks', 'Social', 'Work'];

export function Setup() {
  const { info, vaultPath, config, opened, setConfig } = useStore();
  const firstVault = !(config.recentVaults?.length) && !info?.vaultExists;
  const [step, setStep] = useState(0);
  const [path, setPath] = useState(firstVault ? info?.defaultVaultPath ?? vaultPath : '');
  const [pw, setPw] = useState('');
  const [pw2, setPw2] = useState('');
  const [useKeyfile, setUseKeyfile] = useState(false);
  const [keyfile, setKeyfile] = useState<string | null>(null);
  const [starter, setStarter] = useState(true);
  const [recovery, setRecovery] = useState('');
  const [saved, setSaved] = useState(false);
  const [pending, setPending] = useState<{ data: string; path: string } | null>(null);
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);

  const s = strength(pw);
  // Clear a validation message as soon as the user changes what it was about.
  useEffect(() => { setErr(''); }, [pw, pw2, useKeyfile, keyfile, path]);

  // Last step: the new vault is already open in Rust while the recovery key is shown. Lock it on the
  // same triggers as an open vault (idle, Windows lock or sleep, minimise, tray), or it would sit
  // unlocked for as long as this screen stays up.
  const open = step === 4 && !!pending;
  useEffect(() => {
    if (!open) return;
    let done = false, last = Date.now(), lastTouch = 0;
    const lockNow = async () => {
      if (done) return;
      done = true;
      setRecovery(''); setPending(null);
      try { await api.lock(true); } catch { /* ignore */ }
      const st = useStore.getState();
      await st.boot().catch(() => {});
      st.toast('The new vault was locked before you opened it. Unlock it with your password; if you did not save the recovery key, create a new one in Settings.', 'error');
    };
    const act = () => { const n = Date.now(); if (n - last > 1000) { last = n; if (n - lastTouch > 15000) { lastTouch = n; api.touch().catch(() => {}); } } };
    const evs = ['pointerdown', 'keydown', 'wheel', 'mousemove'] as const;
    evs.forEach(e => window.addEventListener(e, act, { passive: true }));
    const timer = setInterval(() => { const m = useStore.getState().config.autoLockMinutes; if (m > 0 && Date.now() - last > m * 60000) lockNow(); }, 5000);
    const hidden = () => { if (useStore.getState().config.lockOnMinimize) lockNow(); };
    const vis = () => { if (document.hidden) hidden(); };
    document.addEventListener('visibilitychange', vis);
    const offs = [
      onBackendEvent('backend-lock', lockNow),
      onBackendEvent('tray-lock', lockNow),
      onBackendEvent('window-hidden', hidden),
      onBackendEvent('system-lock', () => { if (useStore.getState().config.lockOnSystemLock) lockNow(); }),
    ];
    return () => {
      done = true;
      evs.forEach(e => window.removeEventListener(e, act));
      clearInterval(timer);
      document.removeEventListener('visibilitychange', vis);
      offs.forEach(p => p.then(off => off()).catch(() => {}));
    };
  }, [open]);

  async function pickLocation() {
    try {
      const p = await dialogs.saveFile('Where should the vault be saved?', path || 'personal.vault', [{ name: 'Vault', extensions: ['vault'] }]);
      if (p) { setErr(''); setPath(p.endsWith('.vault') ? p : p + '.vault'); }
    } catch (e) { setErr(parseError(e).message); }
  }

  async function makeKeyfile() {
    try {
      const p = await dialogs.saveFile('Save your new key file (keep it somewhere safe, e.g. a USB drive)', 'vault.key', [{ name: 'Key file', extensions: ['key'] }]);
      if (!p) return;
      await api.generateKeyfile(p); setKeyfile(p);
    } catch (e) { setErr(parseError(e).message); }
  }

  async function next() {
    setErr('');
    if (step === 0) {
      if (!path) return setErr('Choose where to save the vault.');
      try { if (await api.vaultExists(path)) return setErr('A vault file already exists there. Click Change to pick another name.'); }
      catch { /* checked again when creating */ }
    }
    if (step === 1) {
      if (pw.length < 8) return setErr('Use at least 8 characters. A short sentence works well.');
      if (pw !== pw2) return setErr('The two passwords do not match.');
    }
    if (step === 2 && useKeyfile && !keyfile) return setErr('Choose or create a key file, or turn the key file option off.');
    setStep(step + 1);
  }

  async function create() {
    setBusy(true); setErr('');
    try {
      await flushLock();
      if (await api.vaultExists(path)) { setBusy(false); return setErr('A file already exists at that location. Choose another name.'); }
      const data = emptyVault();
      if (starter) data.folders = STARTER.map((name, i) => ({ id: uid(), name, parentId: null, color: FOLDER_COLORS[i], order: i }));
      const json = JSON.stringify(data);
      const r = await api.createVault(path, pw, useKeyfile ? keyfile : null, json);
      if (useKeyfile && keyfile && config.rememberKeyfile) setConfig({ keyfiles: { ...config.keyfiles, [path]: keyfile } });
      setRecovery(r.recoveryKey);
      setPending({ data: json, path });
      setPw(''); setPw2('');
      setStep(4);
    } catch (e) { setErr(parseError(e).message); }
    finally { setBusy(false); }
  }

  const steps = 5;
  return (
    <div className="lockwrap">
      <div className="setup">
        <div className="steps">{Array.from({ length: steps }, (_, i) => <i key={i} className={i <= step ? 'on' : ''} />)}</div>

        {step === 0 && (<>
          <h1>{firstVault ? 'Welcome to your vault' : 'Create a new vault'}</h1>
          <p className="lead">Everything you store is encrypted with AES-256 and saved in one file on this laptop. Nothing is ever sent anywhere: the app has no internet access at all.</p>
          <label className="label">Vault file</label>
          <div className="row">
            <input className="input" value={path} readOnly placeholder="Choose where to save the vault" onClick={pickLocation} style={{ cursor: 'pointer' }} />
            <button className="btn ghost" onClick={pickLocation}>Change</button>
          </div>
          <p className="help">You can keep it in the default place or anywhere you like, such as a folder you back up.</p>
          {!firstVault && <button className="link" style={{ marginTop: '1rem' }} onClick={() => useStore.setState({ phase: 'locked' })}>← Back to unlock</button>}
        </>)}

        {step === 1 && (<>
          <h1>Choose a master password</h1>
          <p className="lead">This is the one password you need to remember. It is never stored anywhere, so nobody, including this app, can recover it without your recovery key.</p>
          <div className="stack">
            <div><label className="label">Master password</label><PasswordInput value={pw} onChange={setPw} autoFocus onEnter={next} /><div style={{ marginTop: '.55rem' }}><StrengthBars value={pw} /></div>
              {pw && s.warning && <p className="help">{s.warning}</p>}
              {pw && s.score < 3 && <p className="help" style={{ color: 'var(--warn)' }}>This could be guessed. A longer phrase of 4–5 random words is much stronger.</p>}</div>
            <div><label className="label">Repeat it</label><PasswordInput value={pw2} onChange={setPw2} onEnter={next} /></div>
          </div>
        </>)}

        {step === 2 && (<>
          <h1>Add a key file? <span className="faint" style={{ fontSize: '1.2rem' }}>Optional</span></h1>
          <p className="lead">A key file is a second factor: any file that must be present together with your password. Keep it on a USB drive and the vault can't be opened without it, even if someone learns your password.</p>
          <div className="stack">
            <button className={`opt ${!useKeyfile ? 'on' : ''}`} onClick={() => setUseKeyfile(false)}><Icon name="lock" /><div><b>Password only</b><span>Simple. Recommended for most people.</span></div></button>
            <button className={`opt ${useKeyfile ? 'on' : ''}`} onClick={() => setUseKeyfile(true)}><Icon name="file" /><div><b>Password + key file</b><span>Stronger. If you lose the key file you'll need your recovery key.</span></div></button>
            {useKeyfile && (
              <div className="row">
                <button className="btn ghost" onClick={makeKeyfile}><Icon name="key" />Create a new key file</button>
                <button className="btn ghost" onClick={async () => { const p = await dialogs.openFile('Use an existing file as key file'); if (p) setKeyfile(p); }}><Icon name="file" />Use existing file</button>
              </div>
            )}
            {useKeyfile && keyfile && <div className="banner info"><Icon name="check" /><span className="mono" style={{ fontSize: '.85rem', wordBreak: 'break-all' }}>{keyfile}</span></div>}
          </div>
        </>)}

        {step === 3 && (<>
          <h1>Ready to create</h1>
          <p className="lead">Your vault will be saved at:<br /><span className="mono" style={{ fontSize: '.85rem', wordBreak: 'break-all' }}>{path}</span></p>
          <p className="help" style={{ marginBottom: '1rem' }}>{useKeyfile && keyfile ? <>Unlocking will need your master password <b>and</b> the key file <span className="mono">{keyfile.split(/[\\/]/).pop()}</span>.</> : 'Unlocking will need only your master password.'}</p>
          <label className="check"><input type="checkbox" checked={starter} onChange={e => setStarter(e.target.checked)} /><span>Start with a few folders (Email, Banks, Social, Work). You can rename or delete them.</span></label>
        </>)}

        {step === 4 && (<>
          <h1>Save your recovery key</h1>
          <p className="lead">If you ever forget your master password or lose your key file, this key is the only way back in. Write it down or store it somewhere safe and offline. It will not be shown again (you can create a new one later in Settings).</p>
          <div className="reckey">{recovery}</div>
          <div className="row" style={{ marginTop: '.8rem' }}>
            <button className="btn ghost sm" onClick={() => useStore.getState().copy(recovery, 'Recovery key')}><Icon name="copy" />Copy</button>
          </div>
          <label className="check" style={{ marginTop: '1.4rem' }}><input type="checkbox" checked={saved} onChange={e => setSaved(e.target.checked)} /><span>I have saved my recovery key somewhere safe.</span></label>
        </>)}

        {err && <div className="error-text">{err}</div>}

        <div className="row" style={{ marginTop: '2rem' }}>
          {step > 0 && step < 4 && <button className="btn ghost" onClick={() => { setErr(''); setStep(step - 1); }} disabled={busy}>Back</button>}
          <div className="spacer" />
          {step < 3 && <button className="btn primary" onClick={next} disabled={step === 0 && !path}>Continue</button>}
          {step === 3 && <button className="btn primary" onClick={create} disabled={busy}>{busy ? <span className="spin" /> : 'Create vault'}</button>}
          {step === 4 && <button className="btn primary" disabled={!saved} onClick={() => { setRecovery(''); if (pending) opened(pending.data, pending.path); }}>Open my vault</button>}
        </div>
      </div>
    </div>
  );
}
