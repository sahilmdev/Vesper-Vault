import { useEffect, useRef, useState } from 'react';
import { useStore } from '../store';
import { entropyBits, generate } from '../lib/generator';
import type { GeneratorOptions } from '../types';
import { Icon } from './Icon';
import { Secret, StrengthBars } from './common';

/** Generator panel: regenerate until you like it, then "Use". Options are remembered. */
export function GeneratorPanel({ onUse, onClose, style }: { onUse: (pw: string) => void; onClose: () => void; style?: React.CSSProperties }) {
  const { config, setConfig } = useStore();
  const [o, setO] = useState<GeneratorOptions>(config.generator);
  const [value, setValue] = useState(() => generate(config.generator));
  const ref = useRef<HTMLDivElement>(null);

  const update = (patch: Partial<GeneratorOptions>) => {
    const next = { ...o, ...patch };
    setO(next);
    setValue(generate(next));
    setConfig({ generator: next });
  };

  const closeRef = useRef(onClose);
  closeRef.current = onClose;
  useEffect(() => {
    const close = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) closeRef.current(); };
    const esc = (e: KeyboardEvent) => { if (e.key === 'Escape') closeRef.current(); };
    // timer cleared on unmount so the mousedown listener can't leak; effect no longer re-subscribes every parent render
    const t = setTimeout(() => window.addEventListener('mousedown', close), 0);
    window.addEventListener('keydown', esc);
    return () => { clearTimeout(t); window.removeEventListener('mousedown', close); window.removeEventListener('keydown', esc); };
  }, []);
  // On small windows / large text the panel can open below the fold: bring it into view.
  useEffect(() => { ref.current?.scrollIntoView({ block: 'nearest', behavior: 'smooth' }); }, []);

  const bits = Math.round(entropyBits(o));
  const toggles: [keyof GeneratorOptions, string][] = [['upper', 'A–Z'], ['lower', 'a–z'], ['digits', '0–9'], ['symbols', '!@#'], ['avoidAmbiguous', 'No look-alikes']];

  return (
    <div className="pop" ref={ref} style={style} onMouseDown={e => e.stopPropagation()}>
      <div className="seg" style={{ width: '100%', marginBottom: '.8rem' }}>
        {(['random', 'passphrase', 'pin'] as const).map(m => <button key={m} className={o.mode === m ? 'on' : ''} style={{ flex: 1 }} onClick={() => update({ mode: m })}>{m === 'random' ? 'Password' : m === 'passphrase' ? 'Passphrase' : 'PIN'}</button>)}
      </div>
      <div className="genout secret"><Secret value={value} /></div>
      <div className="row" style={{ marginTop: '.6rem', justifyContent: 'space-between' }}>
        <StrengthBars value={value} showLabel={false} />
        <span className="faint" style={{ fontSize: '.8rem' }}>{bits} bits of randomness</span>
      </div>

      {o.mode === 'random' && (<>
        <div className="genrow"><span>Length</span><input type="range" aria-label="Length" min={8} max={64} value={o.length} onChange={e => update({ length: +e.target.value })} /><b className="mono" style={{ width: '2rem', textAlign: 'right' }}>{o.length}</b></div>
        <div className="chips">{toggles.map(([k, l]) => <button key={k} className={`chipt ${o[k] ? 'on' : ''}`} onClick={() => update({ [k]: !o[k] } as Partial<GeneratorOptions>)}>{l}</button>)}</div>
      </>)}
      {o.mode === 'passphrase' && (<>
        <div className="genrow"><span>Words</span><input type="range" aria-label="Words" min={3} max={10} value={o.words} onChange={e => update({ words: +e.target.value })} /><b className="mono" style={{ width: '2rem', textAlign: 'right' }}>{o.words}</b></div>
        <div className="chips">
          {['-', '.', '_', ' '].map(s => <button key={s} className={`chipt ${o.separator === s ? 'on' : ''}`} onClick={() => update({ separator: s })}>{s === ' ' ? 'space' : s}</button>)}
          <button className={`chipt ${o.capitalize ? 'on' : ''}`} onClick={() => update({ capitalize: !o.capitalize })}>Capitalise</button>
          <button className={`chipt ${o.addNumber ? 'on' : ''}`} onClick={() => update({ addNumber: !o.addNumber })}>Add number</button>
        </div>
      </>)}
      {o.mode === 'pin' && (
        <div className="genrow"><span>Digits</span><input type="range" aria-label="Digits" min={4} max={12} value={o.pinLength} onChange={e => update({ pinLength: +e.target.value })} /><b className="mono" style={{ width: '2rem', textAlign: 'right' }}>{o.pinLength}</b></div>
      )}

      <div className="row" style={{ marginTop: '1rem' }}>
        <button className="btn ghost sm" onClick={() => setValue(generate(o))}><Icon name="gen" />New one</button>
        <button className="btn ghost sm" onClick={() => useStore.getState().copy(value, 'Password')}><Icon name="copy" />Copy</button>
        <div className="spacer" />
        <button className="btn primary sm" onClick={() => onUse(value)}>Use this</button>
      </div>
    </div>
  );
}
