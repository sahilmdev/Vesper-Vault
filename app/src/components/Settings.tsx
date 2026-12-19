import { useEffect, useRef, useState } from 'react';
import { flushLock, flushSaves, useStore } from '../store';
import { api, dialogs, parseError, setAutostart } from '../api';
import { FONTS, MONO_FONTS } from '../lib/defaults';
import { addAudit, formatBytes, formatDate, relTime } from '../lib/vaultOps';
import type { AppConfig, ThemeName } from '../types';
import { Icon } from './Icon';
import { ControlLabel, Modal, PasswordInput, StrengthBars, Switch } from './common';

const THEMES: { id: ThemeName; name: string; desc: string; sw: [string, string, string] }[] = [
  { id: 'noir', name: 'Noir', desc: 'Warm black, brass', sw: ['#11100e', '#171512', '#cfae72'] },
  { id: 'paper', name: 'Paper', desc: 'Light, editorial', sw: ['#efebe2', '#fbf9f5', '#d9431e'] },
  { id: 'aurora', name: 'Aurora', desc: 'Dark glass, soft glow', sw: ['#0b0c12', '#1a1d28', '#8b9bff'] },
];

function Row({ title, desc, children }: { title: string; desc?: React.ReactNode; children: React.ReactNode }) {
  return <div className="srow"><div><div className="st">{title}</div>{desc && <div className="sd">{desc}</div>}</div><div className="ctl"><ControlLabel.Provider value={title}>{children}</ControlLabel.Provider></div></div>;
}

function Appearance() {
  const { config, setConfig } = useStore();
  return (<>
    <div className="sgroup"><h4>Theme</h4>
      <div className="themecards">
        {THEMES.map(t => (
          <button key={t.id} className={`themecard ${config.theme === t.id ? 'on' : ''}`} onClick={() => setConfig({ theme: t.id })}>
            <div className="sw" style={{ background: t.sw[0] }}>
              <div style={{ borderRight: `1px solid ${t.sw[1]}` }} />
              <div style={{ background: t.sw[1], margin: '.6rem .6rem 0 0', borderRadius: '.3rem', padding: '.5rem', display: 'grid', gap: '.3rem', alignContent: 'start' }}>
                <i style={{ height: '.35rem', width: '60%', background: t.sw[2], borderRadius: 2 }} /><i style={{ height: '.3rem', width: '85%', background: t.id === 'paper' ? '#ddd6c8' : '#ffffff22', borderRadius: 2 }} /><i style={{ height: '.3rem', width: '70%', background: t.id === 'paper' ? '#ddd6c8' : '#ffffff22', borderRadius: 2 }} />
              </div>
            </div>
            <div className="nm">{t.name}</div><div className="ds">{t.desc}</div>
          </button>
        ))}
      </div>
    </div>
    <div className="sgroup"><h4>Font · used everywhere, in every theme</h4>
      <div className="fontcards">
        {FONTS.map(f => (
          <button key={f.id} className={`fontcard ${config.font === f.id ? 'on' : ''}`} onClick={() => setConfig({ font: f.id })}>
            <div className="aa" style={{ fontFamily: f.stack }}>Aa 123</div><div className="fl">{f.label}</div>
          </button>
        ))}
      </div>
    </div>
    <div className="sgroup"><h4>Text size</h4>
      <Row title="Size" desc="Scales the whole interface.">
        <button className="ib" onClick={() => setConfig({ fontSize: config.fontSize - 1 })} disabled={config.fontSize <= 12} aria-label="Smaller">A−</button>
        <input type="range" min={12} max={20} value={config.fontSize} onChange={e => setConfig({ fontSize: +e.target.value })} style={{ width: '9rem', accentColor: 'var(--accent)' }} aria-label="Text size" />
        <button className="ib" onClick={() => setConfig({ fontSize: config.fontSize + 1 })} disabled={config.fontSize >= 20} aria-label="Larger">A+</button>
        <span className="mono muted" style={{ width: '3rem', textAlign: 'right' }}>{config.fontSize}px</span>
      </Row>
      <Row title="Password font" desc="Monospaced, so every character is easy to tell apart.">
        <select className="select" style={{ width: '12rem' }} value={config.monoFont} onChange={e => setConfig({ monoFont: e.target.value as AppConfig['monoFont'] })}>{MONO_FONTS.map(m => <option key={m.id} value={m.id}>{m.label}</option>)}</select>
      </Row>
      <div className="preview-box">
        <div style={{ fontSize: '1.4rem', fontWeight: 500, letterSpacing: '-.02em' }}>Sample entry</div>
        <div className="muted" style={{ fontSize: '.9rem', margin: '.2rem 0 .6rem' }}>Banks / SBI · Bank account</div>
        <div className="mono secret">Ab<span className="y">#</span>cd<span className="d">3</span><span className="y">&amp;</span>Ef<span className="d">5</span><span className="y">%</span>Gh<span className="d">9</span></div>
      </div>
    </div>
    <div className="sgroup"><h4>Layout</h4>
      <Row title="List density"><div className="seg">{(['comfortable', 'compact'] as const).map(d => <button key={d} className={config.density === d ? 'on' : ''} onClick={() => setConfig({ density: d })}>{d === 'comfortable' ? 'Comfortable' : 'Compact'}</button>)}</div></Row>
      <Row title="Colour-coded passwords" desc="Digits and symbols get their own colour so 0/O and 1/l never get mixed up."><Switch on={config.colorCodedPasswords} onChange={v => setConfig({ colorCodedPasswords: v })} /></Row>
      <Row title="Reduce motion" desc="Turns off animations."><Switch on={config.reduceMotion} onChange={v => setConfig({ reduceMotion: v })} /></Row>
    </div>
  </>);
}

function Security() {
  const { config, setConfig, data } = useStore();
  return (<>
    <div className="sgroup"><h4>Locking</h4>
      <Row title="Auto-lock after inactivity" desc="Any click or key press resets the timer. After auto-lock the master password is required.">
        <select className="select" style={{ width: '9rem' }} value={config.autoLockMinutes} onChange={e => setConfig({ autoLockMinutes: +e.target.value })}>
          {[1, 2, 5, 10, 15, 30, 60, 120].map(m => <option key={m} value={m}>{m < 60 ? `${m} min` : `${m / 60} hour${m > 60 ? 's' : ''}`}</option>)}
        </select>
      </Row>
      <Row title="Lock when Windows locks or sleeps" desc="Win+L, closing the lid, or sleep."><Switch on={config.lockOnSystemLock} onChange={v => setConfig({ lockOnSystemLock: v })} /></Row>
      <Row title="Lock when minimised"><Switch on={config.lockOnMinimize} onChange={v => setConfig({ lockOnMinimize: v })} /></Row>
      <Row title="Failed attempts" desc="After 15 wrong attempts with any method, unlocking is blocked for 30 minutes. Data is never wiped."><span className="muted">15 tries · 30 min</span></Row>
    </div>
    <div className="sgroup"><h4>Clipboard & screen</h4>
      <Row title="Clear clipboard after copying" desc="Copied values are also hidden from Windows clipboard history (Win+V) and cloud clipboard.">
        <select className="select" style={{ width: '9rem' }} value={config.clipboardClearSeconds} onChange={e => setConfig({ clipboardClearSeconds: +e.target.value })}>
          {[10, 15, 20, 30, 45, 60, 90, 0].map(s => <option key={s} value={s}>{s ? `${s} seconds` : 'Never'}</option>)}
        </select>
      </Row>
      <Row title="Block screenshots & screen sharing" desc="The window appears black in screenshots, recordings and screen shares."><Switch on={config.captureProtection} onChange={v => setConfig({ captureProtection: v })} /></Row>
      <Row title="Search inside passwords" desc="Off by default so passwords never match a search."><Switch on={config.searchSecrets} onChange={v => setConfig({ searchSecrets: v })} /></Row>
    </div>
    <div className="sgroup"><h4>Recent activity</h4>
      <div className="audit">
        {(data?.audit ?? []).slice(0, 12).map((a, i) => <div key={i}><span>{auditLabel(a.type)}{a.detail ? <span className="faint"> · {a.detail}</span> : null}</span><span className="faint">{relTime(a.at)}</span></div>)}
      </div>
    </div>
  </>);
}

const auditLabel = (t: string) => ({ unlock: 'Unlocked', created: 'Vault created', export: 'Exported', 'password-changed': 'Master password changed', recovery: 'Recovery key used', 'recovery-regenerated': 'New recovery key created', import: 'Imported' } as Record<string, string>)[t] ?? t;

function Unlock() {
  const { data, commit, info, toast, confirm } = useStore();
  const [pin, setPin] = useState('');
  const [pin2, setPin2] = useState('');
  const [pinBusy, setPinBusy] = useState(false);
  const hasPin = !!data?.settings.pinHash;
  const hello = !!data?.settings.helloEnabled;
  return (<>
    <div className="sgroup"><h4>Quick unlock</h4>
      <p className="help" style={{ marginBottom: '.6rem' }}>Quick unlock works only while the app is running and you locked it yourself (Lock button, tray, Windows lock or sleep). After a restart, auto-lock or a lockout, your master password is always required.</p>
      <Row title="Windows Hello" desc={info?.helloAvailable ? 'Face, fingerprint or Windows PIN.' : 'Windows Hello is not set up on this PC (Settings → Accounts → Sign-in options).'}>
        <Switch on={hello} onChange={async v => {
          if (v) {
            try { if (!(await api.helloCheck())) return toast('Windows Hello did not verify you', 'error'); }
            catch (e) { return toast(parseError(e).message, 'error'); }
          }
          if (await commit(d => ({ ...d, settings: { ...d.settings, helloEnabled: v } }))) toast(v ? 'Windows Hello enabled' : 'Windows Hello disabled');
        }} />
      </Row>
      <Row title="PIN" desc={hasPin ? 'A PIN is set.' : '4–12 digits for quick re-unlock.'}>
        {hasPin ? <button className="btn ghost sm" onClick={async () => { if (!(await confirm({ title: 'Remove PIN?', body: 'You will need your master password (or Windows Hello, if enabled) to unlock after locking.', confirmLabel: 'Remove PIN', danger: true }))) return; if (await commit(d => ({ ...d, settings: { ...d.settings, pinHash: undefined } }))) toast('PIN removed'); }}>Remove PIN</button> : (
          <form className="row" onSubmit={async e => {
            e.preventDefault();
            if (pin !== pin2) return toast('The two PINs do not match', 'error');
            if (/^(\d)\1+$/.test(pin) || '01234567890123456789'.includes(pin) || '98765432109876543210'.includes(pin)) {
              if (!(await confirm({ title: 'This PIN is easy to guess', body: 'Repeated or sequential digits are the first ones people try. Use it anyway?', confirmLabel: 'Use anyway' }))) return;
            }
            setPinBusy(true);
            try { const h = await api.hashPin(pin); const ok = await commit(d => ({ ...d, settings: { ...d.settings, pinHash: h } })); setPin(''); setPin2(''); if (ok) toast('PIN set'); }
            catch (x) { toast(parseError(x).message, 'error'); } finally { setPinBusy(false); }
          }}>
            <input className="input mono" style={{ width: '8rem' }} type="password" inputMode="numeric" placeholder="New PIN" aria-label="New PIN" value={pin} maxLength={12} onChange={e => setPin(e.target.value.replace(/\D/g, ''))} />
            <input className="input mono" style={{ width: '8rem' }} type="password" inputMode="numeric" placeholder="Repeat PIN" aria-label="Repeat PIN" value={pin2} maxLength={12} onChange={e => setPin2(e.target.value.replace(/\D/g, ''))} />
            <button className="btn primary sm" disabled={pin.length < 4 || pin2.length < 4 || pinBusy}>Set PIN</button>
          </form>
        )}
      </Row>
    </div>
    <MasterPassword />
    <RecoveryKey />
  </>);
}

function MasterPassword() {
  const { toast, commit, credentialError } = useStore();
  const [open, setOpen] = useState(false);
  const [cur, setCur] = useState(''); const [curKf, setCurKf] = useState<string | null>(null);
  const [pw, setPw] = useState(''); const [pw2, setPw2] = useState(''); const [kf, setKf] = useState<string | null>(null);
  const [err, setErr] = useState(''); const [busy, setBusy] = useState(false);
  const [meta, setMeta] = useState<{ keyfile: boolean } | null>(null);
  const shown = useRef(true); // Settings can be closed while the change is still running
  useEffect(() => { shown.current = true; return () => { shown.current = false; }; }, []);
  useEffect(() => { api.vaultMeta().then(setMeta).catch(() => {}); }, [open]);
  const pick = async (set: (p: string) => void) => { const p = await dialogs.openFile('Choose key file'); if (p) set(p); };
  const make = async () => { const p = await dialogs.saveFile('Save new key file', 'vault.key'); if (p) { try { await api.generateKeyfile(p); setKf(p); } catch (e) { setErr(parseError(e).message); } } };
  async function go() {
    if (busy || !cur) return;
    setErr('');
    if (pw.length < 8) return setErr('Use at least 8 characters.');
    if (pw !== pw2) return setErr('The new passwords do not match.');
    setBusy(true);
    try {
      // change_password re-encrypts the file as it is on disk: let queued saves land first so none are lost
      await flushSaves();
      await api.changePassword(cur, curKf, pw, kf);
      // the lock screen fills in the remembered key file: it must be the new one from now on
      const { config, vaultPath, setConfig } = useStore.getState();
      const keyfiles = { ...config.keyfiles };
      if (kf && config.rememberKeyfile) keyfiles[vaultPath] = kf; else delete keyfiles[vaultPath];
      if (keyfiles[vaultPath] !== config.keyfiles[vaultPath]) setConfig({ keyfiles });
      await commit(d => addAudit(d, 'password-changed', kf ? 'with key file' : undefined));
      toast('Master password changed'); setOpen(false); setCur(''); setPw(''); setPw2(''); setCurKf(null); setKf(null);
    } catch (e) { const m = credentialError(e); setErr(m); if (!shown.current) toast(`Master password not changed: ${m}`, 'error'); }
    finally { setBusy(false); }
  }
  return (
    <div className="sgroup"><h4>Master password & key file</h4>
      <Row title="Change master password" desc={meta ? (meta.keyfile ? 'This vault currently needs a key file too.' : 'This vault currently uses a password only.') : undefined}>
        <button className="btn ghost sm" onClick={() => setOpen(!open)}>{open ? 'Cancel' : 'Change'}</button>
      </Row>
      {open && (
        <div className="stack" style={{ padding: '.4rem 0 1rem' }}>
          <div><label className="label">Current master password</label><PasswordInput value={cur} onChange={setCur} autoFocus /></div>
          {meta?.keyfile && <div className="row"><button className="btn ghost sm" onClick={() => pick(setCurKf)}><Icon name="file" />{curKf ? curKf.split(/[\\/]/).pop() : 'Current key file'}</button></div>}
          <div><label className="label">New master password</label><PasswordInput value={pw} onChange={setPw} /><div style={{ marginTop: '.5rem' }}><StrengthBars value={pw} /></div></div>
          <div><label className="label">Repeat new password</label><PasswordInput value={pw2} onChange={setPw2} onEnter={go} /></div>
          <div className="row" style={{ flexWrap: 'wrap' }}>
            <span className="muted" style={{ fontSize: '.88rem' }}>New key file:</span>
            {kf ? <span className="tag">{kf.split(/[\\/]/).pop()} <button onClick={() => setKf(null)}>×</button></span> : <span className="faint" style={{ fontSize: '.88rem' }}>none</span>}
            <button className="btn ghost sm" onClick={make}>Create</button><button className="btn ghost sm" onClick={() => pick(setKf)}>Choose</button>
          </div>
          {err && <div className="error-text">{err}</div>}
          <div><button className="btn primary" onClick={go} disabled={busy || !cur}>{busy ? <span className="spin" /> : 'Change password'}</button></div>
        </div>
      )}
    </div>
  );
}

function RecoveryKey() {
  const { toast, commit, copy, credentialError } = useStore();
  const [open, setOpen] = useState(false);
  const [pw, setPw] = useState(''); const [kf, setKf] = useState<string | null>(null);
  const [key, setKey] = useState(''); const [err, setErr] = useState(''); const [busy, setBusy] = useState(false);
  // The new key only replaces the old one after "I saved it". Leaving before that says so.
  const state = useRef<'idle' | 'open' | 'gone'>('idle');
  const notUsed = () => { state.current = 'idle'; toast('New recovery key not activated. Your old one still works.', 'error'); };
  useEffect(() => {
    if (state.current === 'gone') state.current = 'idle'; // React runs effects twice in development
    return () => { if (state.current === 'open') notUsed(); state.current = 'gone'; };
  }, []);
  async function create() {
    if (busy || !pw) return;
    setBusy(true); setErr('');
    state.current = 'open';
    try { await flushSaves(); setKey(await api.regenerateRecovery(pw, kf)); setPw(''); }
    catch (e) { if (state.current === 'open') state.current = 'idle'; setErr(credentialError(e)); } finally { setBusy(false); }
  }
  async function saved() {
    if (busy) return;
    setBusy(true); setErr('');
    state.current = 'idle';
    try {
      await flushSaves();
      await api.confirmRecovery(key);
      setKey(''); setOpen(false);
      toast('New recovery key is active. Keep it somewhere safe and offline');
      await commit(d => addAudit(d, 'recovery-regenerated'));
    } catch (e) {
      if ((state.current as string) === 'gone') notUsed(); // Settings was closed meanwhile: the error below has nowhere to show
      else state.current = 'open';
      setErr(parseError(e).message);
    } finally { setBusy(false); }
  }
  return (
    <div className="sgroup"><h4>Recovery key</h4>
      <Row title="Create a new recovery key" desc="Use this if you lost your old one. The old key stops working once you confirm you saved the new one.">
        <button className="btn ghost sm" disabled={busy} onClick={() => { if (key) notUsed(); setOpen(!open); setKey(''); setErr(''); }}>{open ? 'Close' : 'Create new'}</button>
      </Row>
      {open && !key && (
        <div className="stack" style={{ padding: '.4rem 0 1rem' }}>
          <div><label className="label">Confirm with your master password</label><PasswordInput value={pw} onChange={setPw} autoFocus onEnter={create} /></div>
          <div className="row"><button className="btn ghost sm" onClick={async () => { const p = await dialogs.openFile('Key file (if your vault uses one)'); if (p) setKf(p); }}><Icon name="file" />{kf ? kf.split(/[\\/]/).pop() : 'Key file (if used)'}</button></div>
          {err && <div className="error-text">{err}</div>}
          <div><button className="btn primary" disabled={!pw || busy} onClick={create}>{busy ? <span className="spin" /> : 'Create recovery key'}</button></div>
        </div>
      )}
      {key && (<div style={{ padding: '.4rem 0 1rem' }}>
        <div className="reckey">{key}</div>
        <p className="help" style={{ marginTop: '.6rem' }}>Write this down or store it offline now. Your old key keeps working until you press “I saved it”.</p>
        {err && <div className="error-text">{err}</div>}
        <div className="row" style={{ marginTop: '.7rem' }}><button className="btn ghost sm" onClick={() => copy(key, 'Recovery key')}><Icon name="copy" />Copy</button><div className="spacer" /><button className="btn primary sm" disabled={busy} onClick={saved}>I saved it</button></div>
      </div>)}
    </div>
  );
}

function Backups() {
  const { config, setConfig, toast, commit, backupError } = useStore();
  // saves once so a new folder gets its first copy now and any problem shows at once
  const setFolder = async (backupFolder: string) => {
    await setConfig({ backupFolder });
    if (await commit(d => d) && backupFolder && !useStore.getState().backupError) toast('First copy saved there');
  };
  const [info, setInfo] = useState<{ dir: string; files: { name: string; size: number }[] } | null>(null);
  const [meta, setMeta] = useState<{ path: string; size: number; created: number } | null>(null);
  useEffect(() => { api.backupsInfo().then(setInfo).catch(() => {}); api.vaultMeta().then(setMeta).catch(() => {}); }, []);
  return (<>
    <div className="sgroup"><h4>This vault</h4>
      <Row title="Location" desc={<span className="mono" style={{ wordBreak: 'break-all' }}>{meta?.path}</span>}><span className="muted">{meta ? formatBytes(meta.size) : ''}</span></Row>
      <Row title="Created">{meta ? formatDate(meta.created * 1000) : ''}</Row>
    </div>
    <div className="sgroup"><h4>Automatic backups</h4>
      {backupError && <div className="banner warn" role="alert"><Icon name="warn" />{backupError}<div className="spacer" /><button className="link" style={{ whiteSpace: 'nowrap' }} onClick={async () => { const ok = await commit(d => d) && !useStore.getState().backupError; toast(ok ? 'Backups are working again' : 'The backup still does not work', ok ? 'info' : 'error'); }}>Try again</button></div>}
      <Row title="Keep backups" desc="Every save keeps a copy of the previous version. Backups are encrypted exactly like the vault.">
        <select className="select" style={{ width: '8rem' }} value={config.backupCount} onChange={e => setConfig({ backupCount: +e.target.value })}>
          {[0, 3, 5, 10, 20, 50].map(n => <option key={n} value={n}>{n ? `Last ${n}` : 'Off'}</option>)}
        </select>
      </Row>
      <Row title="Also copy to another folder" desc={config.backupFolder ? <span className="mono">{config.backupFolder}</span> : 'For example a USB drive or a folder you sync yourself.'}>
        {config.backupFolder && <button className="btn ghost sm" onClick={() => setFolder('')}>Remove</button>}
        <button className="btn ghost sm" onClick={async () => { const p = await dialogs.openFolder('Choose a backup folder'); if (p) await setFolder(p); }}>Choose…</button>
      </Row>
      {info && (<div style={{ marginTop: '.6rem' }}>
        <div className="help" style={{ wordBreak: 'break-all' }}>Saved in {info.dir}</div>
        <div className="audit" style={{ marginTop: '.5rem' }}>{info.files.slice(0, 8).map(f => <div key={f.name}><span className="mono" style={{ fontSize: '.8rem' }}>{f.name}</span><span className="faint">{formatBytes(f.size)}</span></div>)}
          {!info.files.length && <div className="faint">No backups yet. One is made on the next save.</div>}</div>
        <p className="help">To restore one, open it from the lock screen with “switch → Open vault file”. Backups open with your current master password: they are updated when you change it. Copies you made yourself (Export, or files you moved elsewhere) are not, so delete those if an old password leaks.</p>
      </div>)}
    </div>
  </>);
}

function General() {
  const { config, setConfig, requestLock, toast } = useStore();
  async function quit() {
    await requestLock(true);
    if (useStore.getState().phase !== 'locked') return; // chose to keep editing
    await flushLock(); // pending saves land before the process ends
    await api.clearClipboard().catch(() => {});
    await api.quit();
  }
  return (<>
    <div className="sgroup"><h4>Windows</h4>
      <Row title="Start with Windows"><Switch on={config.startWithWindows} onChange={async v => { try { await setAutostart(v); setConfig({ startWithWindows: v }); } catch (e) { toast(parseError(e).message, 'error'); } }} /></Row>
      <Row title="Start minimised to tray" desc="When starting with Windows."><Switch on={config.startMinimized} onChange={v => setConfig({ startMinimized: v })} /></Row>
      <Row title="Closing the window keeps Vault in the tray" desc="Use the tray icon's Quit to exit completely."><Switch on={config.closeToTray} onChange={v => setConfig({ closeToTray: v })} /></Row>
    </div>
    <div className="sgroup"><h4>Key files</h4>
      <Row title="Remember key file location" desc="Saves only where the key file is, never its contents."><Switch on={config.rememberKeyfile} onChange={v => setConfig({ rememberKeyfile: v, keyfiles: v ? config.keyfiles : {} })} /></Row>
    </div>
    <div className="sgroup"><h4>Vaults</h4>
      <Row title="Switch to another vault" desc="Locks this vault. Then choose “switch” on the lock screen."><button className="btn ghost sm" onClick={() => requestLock(true)}>Lock & switch</button></Row>
      <Row title="Quit Vesper Vault" desc="Locks, clears the clipboard and closes the app."><button className="btn ghost sm" onClick={quit}>Quit</button></Row>
    </div>
    <div className="sgroup"><h4>About</h4>
      <p className="help" style={{ lineHeight: 1.7 }}>Vesper Vault 1.0 · fully offline. Encryption: Argon2id (64 MiB, 3 passes) + AES-256-GCM. The app has no network permission; your data never leaves this computer.</p>
    </div>
  </>);
}

export function SettingsModal({ tab: initial }: { tab?: string }) {
  const { closeModal, openModal } = useStore();
  const [tab, setTab] = useState(initial ?? 'appearance');
  const tabs: [string, string, string][] = [['appearance', 'Appearance', 'palette'], ['security', 'Security', 'shield'], ['unlock', 'Unlock & keys', 'key'], ['backups', 'Backups', 'database'], ['data', 'Import & export', 'download'], ['general', 'General', 'gear']];
  return (
    <Modal title="Settings" onClose={closeModal} size="xwide">
      <div className="settings">
        <nav className="stabs">{tabs.map(([id, l, ic]) => <button key={id} className={tab === id ? 'on' : ''} onClick={() => setTab(id)}><Icon name={ic} />{l}</button>)}</nav>
        <div className="spane">
          {tab === 'appearance' && <Appearance />}
          {tab === 'security' && <Security />}
          {tab === 'unlock' && <Unlock />}
          {tab === 'backups' && <Backups />}
          {tab === 'general' && <General />}
          {tab === 'data' && (
            <div className="sgroup"><h4>Move data in and out</h4>
              <Row title="Import" desc="From Chrome, Edge, Firefox, Bitwarden, 1Password, LastPass, KeePassXC (CSV export) or any CSV."><button className="btn ghost sm" onClick={() => openModal({ kind: 'import' })}><Icon name="upload" />Import…</button></Row>
              <Row title="Export" desc="Encrypted copy of the vault, or plain CSV / JSON."><button className="btn ghost sm" onClick={() => openModal({ kind: 'export' })}><Icon name="download" />Export…</button></Row>
            </div>
          )}
        </div>
      </div>
    </Modal>
  );
}
