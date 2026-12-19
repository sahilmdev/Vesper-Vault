import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { Icon } from './Icon';
import { useStore } from '../store';
import { clearStrengthCache, strength } from '../lib/strength';

export function Modal({ title, onClose, children, footer, size = '', isConfirm = false }: { title: string; onClose: () => void; children: ReactNode; footer?: ReactNode; size?: '' | 'wide' | 'xwide'; isConfirm?: boolean }) {
  const overlay = useRef<HTMLDivElement>(null);
  const [opener] = useState(() => document.activeElement as HTMLElement | null);
  // Keyboard focus moves into the dialog, stays there while it is the top one, and returns afterwards.
  useEffect(() => {
    const el = overlay.current!;
    if (!el.contains(document.activeElement)) (el.querySelector<HTMLElement>('[data-autofocus], input, select, textarea') ?? el.querySelector<HTMLElement>('.modal'))?.focus();
    const tab = (e: KeyboardEvent) => {
      const open = document.querySelectorAll('.overlay');
      if (e.key !== 'Tab' || open[open.length - 1] !== el) return;
      const can = [...el.querySelectorAll<HTMLElement>('button, input, select, textarea, [tabindex="0"]')].filter(x => !(x as HTMLButtonElement).disabled && x.offsetParent);
      const at = can.indexOf(document.activeElement as HTMLElement);
      if (!can.length || (at > 0 && at < can.length - 1)) return;
      if (at < 0 || (e.shiftKey ? at === 0 : at === can.length - 1)) { e.preventDefault(); (e.shiftKey ? can[can.length - 1] : can[0])?.focus(); }
    };
    window.addEventListener('keydown', tab);
    return () => {
      window.removeEventListener('keydown', tab);
      if (opener?.isConnected && document.activeElement === document.body) opener.focus();
    };
  }, [opener]);
  const closeRef = useRef(onClose);
  closeRef.current = onClose; // subscribing again during a key press would lose that press
  useEffect(() => {
    // Escape closes only the top-most dialog: a confirm prompt over another modal must not close both
    const k = (e: KeyboardEvent) => { if (e.key === 'Escape' && (isConfirm || !useStore.getState().confirmReq)) closeRef.current(); };
    window.addEventListener('keydown', k);
    return () => window.removeEventListener('keydown', k);
  }, [isConfirm]);
  return createPortal(
    <div className="overlay" ref={overlay} onMouseDown={e => { if (e.target === e.currentTarget) onClose(); }}>
      <div className={`modal ${size}`} role="dialog" tabIndex={-1} aria-modal="true" aria-label={title}>
        <div className="mhead"><h3>{title}</h3><button className="ib plain" onClick={onClose} aria-label="Close"><Icon name="x" /></button></div>
        {size === 'xwide' ? children : <div className="mbody">{children}</div>}
        {footer && <div className="mfoot">{footer}</div>}
      </div>
    </div>,
    document.body,
  );
}

export function ConfirmHost() {
  const req = useStore(s => s.confirmReq);
  if (!req) return null;
  return (
    <Modal title={req.title} onClose={() => req.resolve(false)} isConfirm
      footer={<>
        {/* destructive prompts start on Cancel, so a held or repeated Enter cannot confirm them */}
        <button className="btn ghost" autoFocus={!!req.danger} data-autofocus={req.danger || undefined} onClick={() => req.resolve(false)}>Cancel</button>
        <button className={`btn ${req.danger ? 'danger' : 'primary'}`} autoFocus={!req.danger} data-autofocus={!req.danger || undefined} onClick={() => req.resolve(true)}>{req.confirmLabel ?? 'Confirm'}</button>
      </>}>
      {req.body && <p className="muted" style={{ lineHeight: 1.6 }}>{req.body}</p>}
    </Modal>
  );
}

/** Short-lived messages. `standing` ones stay until dealt with and are stacked above, clear of the editor's Save bar. */
export function Toasts({ standing }: { standing?: ReactNode }) {
  const toasts = useStore(s => s.toasts);
  const dismiss = useStore(s => s.dismissToast);
  return (
    <div className="toasts" aria-live="polite">
      {standing}
      <div className="short" style={{ minHeight: standing ? '3rem' : 0 }}>
      {toasts.map(t => (
        <div key={t.id} className={`toast ${t.kind}`} onClick={() => dismiss(t.id)}>
          {t.kind === 'copy' && t.seconds ? (
            <svg className="ring" viewBox="0 0 20 20" style={{ ['--secs' as string]: `${t.seconds}s` }}><circle cx="10" cy="10" r="8" /></svg>
          ) : t.kind === 'error' ? <Icon name="warn" /> : <Icon name="check" />}
          <span>{t.text}</span>
        </div>
      ))}
      </div>
    </div>
  );
}

/** Lets a settings row give its title to the control inside it as an accessible name. */
export const ControlLabel = createContext<string | undefined>(undefined);

export function Switch({ on, onChange, label }: { on: boolean; onChange: (v: boolean) => void; label?: string }) {
  const rowLabel = useContext(ControlLabel);
  return <button role="switch" aria-checked={on} aria-label={label ?? rowLabel} className={`switch ${on ? 'on' : ''}`} onClick={() => onChange(!on)} />;
}

export function StrengthBars({ value, showLabel = true }: { value: string; showLabel?: boolean }) {
  const s = strength(value);
  // a master password typed on the setup or recovery screen must not stay behind in the score cache
  useEffect(() => () => { if (useStore.getState().phase !== 'unlocked') clearStrengthCache(); }, []);
  return (
    <div className="row" style={{ gap: '.7rem', flex: 1 }}>
      <div className={`bars s${s.score}`}>{[0, 1, 2, 3].map(i => <i key={i} className={value && i < Math.max(1, s.score) ? 'on' : ''} />)}</div>
      {showLabel && value && <span className="muted" style={{ fontSize: '.82rem', whiteSpace: 'nowrap' }}>{s.label}{s.crackTime ? ` · cracks in ${s.crackTime}` : ''}</span>}
    </div>
  );
}

/** Password with digits and symbols colour-coded so 0/O, 1/l can't be confused. */
export function Secret({ value }: { value: string }) {
  const color = useStore(s => s.config.colorCodedPasswords);
  if (!color) return <>{value}</>;
  return <>{[...value].map((c, i) => /\d/.test(c) ? <span key={i} className="d">{c}</span> : /[^a-zA-Z0-9\s]/.test(c) ? <span key={i} className="y">{c}</span> : c)}</>;
}

export function Menu({ x, y, onClose, children }: { x: number; y: number; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState({ x, y });
  const closeRef = useRef(onClose);
  closeRef.current = onClose;
  useEffect(() => {
    const el = ref.current;
    if (el) {
      const r = el.getBoundingClientRect();
      setPos({ x: Math.max(8, Math.min(x, window.innerWidth - r.width - 8)), y: Math.max(8, Math.min(y, window.innerHeight - r.height - 8)) });
    }
    const close = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) closeRef.current(); };
    const esc = (e: KeyboardEvent) => { if (e.key === 'Escape') closeRef.current(); };
    // deferred so the opening click doesn't close it; the timer is cleared so no listener leaks after unmount
    const t = setTimeout(() => window.addEventListener('mousedown', close), 0);
    window.addEventListener('keydown', esc);
    return () => { clearTimeout(t); window.removeEventListener('mousedown', close); window.removeEventListener('keydown', esc); };
  }, [x, y]);
  return createPortal(<div ref={ref} className="menu" style={{ left: pos.x, top: pos.y }} onClick={onClose}>{children}</div>, document.body);
}

export function PasswordInput({ value, onChange, placeholder, autoFocus, id, onEnter }: { value: string; onChange: (v: string) => void; placeholder?: string; autoFocus?: boolean; id?: string; onEnter?: () => void }) {
  const [show, setShow] = useState(false);
  return (
    <div className="valwrap row" style={{ position: 'relative' }}>
      <input id={id} className="input mono" type={show ? 'text' : 'password'} value={value} onChange={e => onChange(e.target.value)} onKeyDown={e => { if (e.key === 'Enter' && onEnter) { e.preventDefault(); onEnter(); } }} placeholder={placeholder} autoFocus={autoFocus} spellCheck={false} autoComplete="off" />
      <button type="button" className="ib plain" onClick={() => setShow(!show)} aria-label={show ? 'Hide' : 'Show'} style={{ position: 'absolute', right: '.2rem' }}><Icon name={show ? 'eyeoff' : 'eye'} /></button>
    </div>
  );
}
