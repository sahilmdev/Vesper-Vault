import { useEffect } from 'react';
import { hasUnsaved, useStore } from './store';
import { api, onBackendEvent } from './api';
import { FONTS, MONO_FONTS } from './lib/defaults';
import { LockScreen } from './components/LockScreen';
import { Setup } from './components/Setup';
import { Sidebar, TopBar } from './components/Sidebar';
import { EntryList } from './components/EntryList';
import { EntryDetail } from './components/EntryDetail';
import { EntryEditor } from './components/EntryEditor';
import { HealthView } from './components/HealthView';
import { SettingsModal } from './components/Settings';
import { ExportDialog, FolderDialog, HistoryDialog, ImportDialog, LargeType, MoveDialog } from './components/Dialogs';
import { ConfirmHost, Toasts } from './components/common';
import { Icon } from './components/Icon';

function useAppearance() {
  const config = useStore(s => s.config);
  useEffect(() => {
    const r = document.documentElement;
    r.dataset.theme = config.theme;
    r.style.fontSize = `${config.fontSize}px`;
    r.style.setProperty('--font-ui', FONTS.find(f => f.id === config.font)?.stack ?? FONTS[0].stack);
    r.style.setProperty('--font-mono', MONO_FONTS.find(f => f.id === config.monoFont)?.stack ?? MONO_FONTS[0].stack);
    r.classList.toggle('reduce-motion', config.reduceMotion);
  }, [config.theme, config.fontSize, config.font, config.monoFont, config.reduceMotion]);
}

/** Auto-lock on inactivity, plus locking on Windows lock / sleep / minimise / tray. */
function useLocking() {
  const phase = useStore(s => s.phase);
  useEffect(() => {
    if (phase !== 'unlocked') return;
    let last = 0;
    const act = () => { const n = Date.now(); if (n - last > 1000) { last = n; useStore.getState().activity(); } };
    const evs = ['pointerdown', 'keydown', 'wheel', 'mousemove'] as const;
    evs.forEach(e => window.addEventListener(e, act, { passive: true }));
    const timer = setInterval(() => {
      useStore.getState().checkIdle();
    }, 5000);
    const hidden = () => { const s = useStore.getState(); if (s.config.lockOnMinimize && s.phase === 'unlocked') s.lockNow(false); };
    const vis = () => { if (document.hidden) hidden(); };
    document.addEventListener('visibilitychange', vis);
    const offs: Promise<() => void>[] = [
      onBackendEvent('system-lock', () => { const s = useStore.getState(); if (s.config.lockOnSystemLock && s.phase === 'unlocked') s.lockNow(false); }),
      onBackendEvent('window-hidden', hidden), // closed to the tray
      onBackendEvent('tray-lock', () => { const s = useStore.getState(); if (s.phase === 'unlocked') s.lockNow(false); }),
    ];
    return () => {
      evs.forEach(e => window.removeEventListener(e, act));
      clearInterval(timer);
      document.removeEventListener('visibilitychange', vis);
      offs.forEach(p => p.then(off => off()).catch(() => {}));
    };
  }, [phase]);
}

/** Events from Rust that matter in every phase. */
function useBackendEvents() {
  useEffect(() => {
    // Rust locked by itself (frozen window, idle, sleep, quick-lock time limit): follow it, or
    // refresh the lock screen so it stops offering a PIN / Windows Hello that no longer works
    const offs = [
      onBackendEvent('backend-lock', () => {
        const s = useStore.getState();
        if (s.phase === 'unlocked') { s.lockNow(true); s.toast('Locked after inactivity'); }
        else s.refreshInfo().catch(() => {});
      }),
      // quit from the tray or by closing the window while there are unsaved changes
      onBackendEvent('exit-requested', () => { useStore.getState().quitApp(); }),
    ];
    // keep Rust told whether quitting now would lose something
    let last = false;
    const unsub = useStore.subscribe(s => {
      const now = hasUnsaved(s);
      if (now !== last) { last = now; api.setUnsaved(now).catch(() => {}); }
    });
    return () => { unsub(); offs.forEach(p => p.then(off => off()).catch(() => {})); };
  }, []);
}

function useWebviewHardening() {
  useEffect(() => {
    // no browser context menu (except in text fields) and no page reload, which would drop the session
    const ctx = (e: MouseEvent) => { const t = e.target as HTMLElement; if (!t.closest('input, textarea')) e.preventDefault(); };
    const keys = (e: KeyboardEvent) => { if (e.key === 'F5' || ((e.ctrlKey || e.metaKey) && ['r', 'p', 'u'].includes(e.key.toLowerCase()))) e.preventDefault(); };
    window.addEventListener('contextmenu', ctx);
    window.addEventListener('keydown', keys);
    return () => { window.removeEventListener('contextmenu', ctx); window.removeEventListener('keydown', keys); };
  }, []);
}

function Modals() {
  const modal = useStore(s => s.modal);
  if (!modal) return null;
  switch (modal.kind) {
    case 'settings': return <SettingsModal tab={modal.tab} />;
    case 'folder': return <FolderDialog folder={modal.folder} parentId={modal.parentId} />;
    case 'move': return <MoveDialog ids={modal.ids} />;
    case 'largeType': return <LargeType value={modal.value} label={modal.label} />;
    case 'history': return <HistoryDialog entryId={modal.entryId} />;
    case 'import': return <ImportDialog />;
    case 'export': return <ExportDialog />;
  }
}

function Unlocked() {
  const { view, editing, search } = useStore();
  const health = view.kind === 'health' && !search.trim() && !editing;
  return (
    <main className="app">
      <Sidebar />
      {health ? <HealthView /> : <><EntryList />{editing ? <EntryEditor key={editing.id} /> : <EntryDetail />}</>}
    </main>
  );
}

/** Warnings that stay until dealt with. Hidden behind dialogs, which they would otherwise cover. */
function Messages() {
  const { phase, modal, confirmReq, noticeAfterUnlock, unsaved, saveError, commit, backupError, backupErrorHidden, openModal } = useStore();
  const backupWarning = !!backupError && !backupErrorHidden;
  if (phase !== 'unlocked' || modal || confirmReq || !(noticeAfterUnlock || unsaved || backupWarning)) return <Toasts />;
  return <Toasts standing={<>
    {unsaved && <div className="toast error" role="alert"><Icon name="warn" /><span>Your latest changes are not saved: {saveError}</span><button className="link" style={{ whiteSpace: 'nowrap' }} onClick={async () => { const ok = await commit(d => d); useStore.getState().toast(ok ? 'Saved' : 'Still could not save', ok ? 'info' : 'error'); }}>Try again</button></div>}
    {backupWarning && <div className="toast error" role="alert"><Icon name="warn" /><span>Your changes are saved, but: {backupError}</span><button className="link" style={{ whiteSpace: 'nowrap' }} onClick={() => openModal({ kind: 'settings', tab: 'backups' })}>Backup settings</button><button className="ib plain" aria-label="Dismiss" onClick={() => useStore.setState({ backupErrorHidden: true })}><Icon name="x" /></button></div>}
    {noticeAfterUnlock && <div className="toast error" onClick={() => useStore.setState({ noticeAfterUnlock: null })}><Icon name="warn" /><span>{noticeAfterUnlock}</span><Icon name="x" /></div>}
  </>} />;
}

export default function App() {
  const phase = useStore(s => s.phase);
  const density = useStore(s => s.config.density);
  useAppearance();
  useLocking();
  useBackendEvents();
  useWebviewHardening();
  useEffect(() => { useStore.getState().boot().catch(e => useStore.getState().toast(String(e), 'error')); }, []);

  return (
    <div className={`${phase === 'unlocked' ? 'unlocked' : ''} ${density === 'compact' ? 'compact' : ''}`} style={{ height: '100%' }}>
      <div className="bgfx" />
      {phase === 'unlocked' ? <TopBar /> : <header className="topbar"><div className="brand"><div className="mark" /><span>Vesper Vault</span></div></header>}
      {phase === 'setup' && <Setup />}
      {phase === 'locked' && <LockScreen />}
      {phase === 'unlocked' && <Unlocked />}
      {phase === 'unlocked' && <Modals />}
      <ConfirmHost />
      <Messages />
    </div>
  );
}
