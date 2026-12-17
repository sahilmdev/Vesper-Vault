import { useEffect, useState } from 'react';
import { useStore } from '../store';
import { api, dialogs, parseError } from '../api';
import { FIELD_KINDS, TEMPLATES, fieldsFor, isSecretKind } from '../lib/templates';
import { childFolders, formatBytes } from '../lib/vaultOps';
import { uid } from '../lib/random';
import type { Entry, Field, FieldKind, Folder } from '../types';
import { Icon } from './Icon';
import { StrengthBars } from './common';
import { GeneratorPanel } from './Generator';

const MIME: Record<string, string> = { png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', webp: 'image/webp', pdf: 'application/pdf', txt: 'text/plain' };

/** For <input type="date">, in local time (toISOString would show the day before east of Greenwich). */
export function toDateInput(ms?: number) {
  const d = new Date(ms ?? NaN);
  if (isNaN(d.getTime())) return '';
  const p = (n: number, w = 2) => String(n).padStart(w, '0');
  return `${p(d.getFullYear(), 4)}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}

function FolderOptions({ folders }: { folders: Folder[] }) {
  const out: React.ReactNode[] = [];
  const walk = (parent: string | null, depth: number) => {
    for (const f of childFolders(folders, parent)) {
      out.push(<option key={f.id} value={f.id}>{'   '.repeat(depth)}{f.name}</option>);
      walk(f.id, depth + 1);
    }
  };
  walk(null, 0);
  return <>{out}</>;
}

function FieldEditor({ f, onChange, onRemove, onMove, first, last, entries, selfId }: {
  f: Field; onChange: (f: Field) => void; onRemove: () => void; onMove: (d: -1 | 1) => void; first: boolean; last: boolean; entries: Entry[]; selfId: string;
}) {
  const [show, setShow] = useState(f.kind !== 'password' && f.kind !== 'hidden');
  const [gen, setGen] = useState(false);
  const secret = isSecretKind(f.kind);
  const input = f.kind === 'multiline' ? (
    <textarea className={`textarea ${secret ? 'mono' : ''}`} value={f.value} onChange={e => onChange({ ...f, value: e.target.value })} rows={3} spellCheck={false} />
  ) : f.kind === 'link' ? (
    <select className="select" value={f.value} onChange={e => onChange({ ...f, value: e.target.value })}>
      <option value="">Choose an entry…</option>
      {entries.filter(x => x.id !== selfId && !x.deletedAt).sort((a, b) => a.title.localeCompare(b.title)).map(x => <option key={x.id} value={x.id}>{x.title || 'Untitled'}</option>)}
    </select>
  ) : (
    <input
      className={`input ${secret || f.kind === 'number' ? 'mono' : ''}`}
      type={secret && !show ? 'password' : f.kind === 'date' ? 'date' : f.kind === 'email' ? 'email' : f.kind === 'number' ? 'text' : 'text'}
      inputMode={f.kind === 'number' ? 'numeric' : f.kind === 'phone' ? 'tel' : undefined}
      value={f.value}
      onChange={e => onChange({ ...f, value: e.target.value })}
      placeholder={f.kind === 'url' ? 'example.com' : ''}
      spellCheck={false}
      autoComplete="off"
    />
  );
  return (
    <div className="fieldrow">
      <div className="lbl">
        <input className="input" value={f.label} onChange={e => onChange({ ...f, label: e.target.value })} placeholder="Label" aria-label="Field label" />
        <select className="select" value={f.kind} onChange={e => onChange({ ...f, kind: e.target.value as FieldKind })} aria-label="Field type">
          {FIELD_KINDS.map(k => <option key={k.kind} value={k.kind}>{k.label}</option>)}
        </select>
      </div>
      <div style={{ position: 'relative', minWidth: 0 }}>
        {input}
        {f.kind === 'password' && f.value && <div style={{ marginTop: '.45rem' }}><StrengthBars value={f.value} /></div>}
        {gen && <GeneratorPanel style={{ right: 0, top: '3rem' }} onClose={() => setGen(false)} onUse={pw => { onChange({ ...f, value: pw }); setShow(true); setGen(false); }} />}
      </div>
      <div className="tools">
        {f.kind === 'password' && <button title="Generate password" onMouseDown={gen ? e => e.stopPropagation() : undefined /* else the panel closes on press and this click reopens it */} onClick={() => setGen(!gen)}><Icon name="gen" /></button>}
        {secret && f.kind !== 'multiline' && <button title={show ? 'Hide' : 'Show'} onClick={() => setShow(!show)}><Icon name={show ? 'eyeoff' : 'eye'} /></button>}
        <button title="Move up" disabled={first} onClick={() => onMove(-1)}><Icon name="up" /></button>
        <button title="Move down" disabled={last} onClick={() => onMove(1)}><Icon name="down" /></button>
        <button title="Remove field" onClick={onRemove}><Icon name="x" /></button>
      </div>
    </div>
  );
}

function TagInput({ tags, onChange }: { tags: string[]; onChange: (t: string[]) => void }) {
  const [v, setV] = useState('');
  const add = () => { const t = v.trim().replace(/^#/, '').toLowerCase(); if (t && !tags.includes(t)) onChange([...tags, t]); setV(''); };
  return (
    <div className="tagin">
      {tags.map(t => <span key={t} className="tag">#{t}<button onClick={() => onChange(tags.filter(x => x !== t))} aria-label={`Remove ${t}`}>×</button></span>)}
      <input value={v} onChange={e => setV(e.target.value)} placeholder={tags.length ? '' : 'Add tags (press Enter)'} onKeyDown={e => { if (e.key === 'Enter' || e.key === ',') { e.preventDefault(); add(); } else if (e.key === 'Backspace' && !v && tags.length) onChange(tags.slice(0, -1)); }} onBlur={add} />
    </div>
  );
}

async function resizeIcon(dataUrl: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => {
      const c = document.createElement('canvas');
      c.width = c.height = 96;
      const ctx = c.getContext('2d')!;
      const s = Math.min(img.width, img.height);
      ctx.drawImage(img, (img.width - s) / 2, (img.height - s) / 2, s, s, 0, 0, 96, 96);
      resolve(c.toDataURL('image/png'));
    };
    img.onerror = reject;
    img.src = dataUrl;
  });
}

export function EntryEditor() {
  const { editing, editingIsNew, data, cancelEdit, saveEdit, toast, confirm } = useStore();
  const [e, setE] = useState<Entry>(editing!);
  const [dirty, setDirty] = useState(false);
  useEffect(() => { if (dirty) useStore.setState({ editDirty: true }); }, [dirty]);
  if (!data) return null;
  // functional update: async handlers (attachments, icon) must not overwrite edits made while they awaited
  const set = (patch: Partial<Entry>) => { setE(cur => ({ ...cur, ...patch })); setDirty(true); };
  const setField = (i: number, f: Field) => set({ fields: e.fields.map((x, j) => (j === i ? f : x)) });

  async function changeType(type: string) {
    const hasValues = e.fields.some(f => f.value);
    if (!hasValues) return set({ type, fields: fieldsFor(type) });
    // keep filled fields, add the template's missing suggestions
    const existing = new Set(e.fields.map(f => f.label.toLowerCase()));
    set({ type, fields: [...e.fields.filter(f => f.value), ...fieldsFor(type).filter(f => !existing.has(f.label.toLowerCase()))] });
  }

  async function addAttachment() {
    const p = await dialogs.openFile('Attach a file (it will be encrypted inside the vault)');
    if (!p) return;
    try {
      const r = await api.readFileBase64(p);
      const ext = r.name.split('.').pop()?.toLowerCase() ?? '';
      const att = { id: uid(), name: r.name, size: r.size, mime: MIME[ext] ?? 'application/octet-stream', data: r.data, addedAt: Date.now() };
      setE(cur => ({ ...cur, attachments: [...cur.attachments, att] })); setDirty(true);
    } catch (x) { toast(parseError(x).message, 'error'); }
  }

  async function chooseIcon() {
    const p = await dialogs.openFile('Choose an icon image', [{ name: 'Images', extensions: ['png', 'jpg', 'jpeg', 'webp', 'gif'] }]);
    if (!p) return;
    try {
      const r = await api.readFileBase64(p);
      const ext = r.name.split('.').pop()?.toLowerCase() ?? 'png';
      set({ icon: await resizeIcon(`data:${MIME[ext] ?? 'image/png'};base64,${r.data}`) });
    } catch { toast('That image could not be used', 'error'); }
  }

  async function cancel() {
    if (dirty && !(await confirm({ title: 'Discard changes?', body: 'Your edits to this entry will be lost.', confirmLabel: 'Discard', danger: true }))) return;
    cancelEdit();
  }

  const move = (i: number, d: -1 | 1) => { const f = [...e.fields]; [f[i], f[i + d]] = [f[i + d], f[i]]; set({ fields: f }); };

  return (
    <section className="col detail">
      <div className="dwrap editor" style={{ paddingBottom: '1.5rem' }}>
        <div className="crumb">{editingIsNew ? 'New entry' : 'Editing'} · nothing here is required</div>
        <div className="row" style={{ alignItems: 'center', gap: '1rem' }}>
          <button className="ico" title="Choose icon" onClick={chooseIcon} style={{ width: '3.4rem', height: '3.4rem', background: e.icon ? 'transparent' : 'var(--sel)', color: 'var(--muted)', border: '1px dashed var(--line2)' }}>
            {e.icon ? <img src={e.icon} alt="" /> : <Icon name="image" />}
          </button>
          <input className="editor-title" value={e.title} onChange={x => set({ title: x.target.value })} placeholder="Title" autoFocus={editingIsNew} />
        </div>
        {e.icon && <button className="link" style={{ fontSize: '.8rem', marginTop: '.4rem' }} onClick={() => set({ icon: undefined })}>Remove icon</button>}

        <div className="editor-grid">
          <div><label className="label">Type</label>
            <select className="select" aria-label="Type" value={e.type} onChange={x => changeType(x.target.value)}>{TEMPLATES.map(t => <option key={t.type}>{t.type}</option>)}</select></div>
          <div><label className="label">Folder</label>
            <select className="select" aria-label="Folder" value={e.folderId ?? ''} onChange={x => set({ folderId: x.target.value || null })}><option value="">No folder</option><FolderOptions folders={data.folders} /></select></div>
        </div>

        <div className="sectlabel">Fields</div>
        <div>
          {e.fields.map((f, i) => (
            <FieldEditor key={f.id} f={f} entries={data.entries} selfId={e.id} first={i === 0} last={i === e.fields.length - 1}
              onChange={nf => setField(i, nf)} onRemove={() => set({ fields: e.fields.filter((_, j) => j !== i) })} onMove={d => move(i, d)} />
          ))}
          {e.fields.length === 0 && <p className="faint" style={{ fontSize: '.9rem', padding: '.4rem 0' }}>No fields. Add any you need below, or just write notes.</p>}
        </div>
        <div className="row" style={{ marginTop: '.8rem', flexWrap: 'wrap' }}>
          <button className="btn ghost sm" onClick={() => set({ fields: [...e.fields, { id: uid(), label: '', value: '', kind: 'text' }] })}><Icon name="plus" />Add field</button>
          <button className="btn ghost sm" onClick={() => set({ fields: [...e.fields, { id: uid(), label: 'Password', value: '', kind: 'password' }] })}><Icon name="key" />Add password</button>
          <button className="btn ghost sm" onClick={() => set({ fields: [...e.fields, { id: uid(), label: 'Website', value: '', kind: 'url' }] })}><Icon name="link" />Add website</button>
          <button className="btn ghost sm" onClick={() => set({ fields: [...e.fields, { id: uid(), label: 'Security question', value: '', kind: 'text' }, { id: uid(), label: 'Answer', value: '', kind: 'hidden' }] })}><Icon name="info" />Add security question</button>
        </div>

        <div className="sectlabel">Notes <span className="faint" style={{ textTransform: 'none', letterSpacing: 0 }}>Markdown: **bold**, *italic*, - lists</span></div>
        <textarea className="textarea" value={e.notes} onChange={x => set({ notes: x.target.value })} rows={5} placeholder="Anything else: recovery codes, branch details, reminders…" />

        <div className="editor-grid">
          <div><label className="label">Tags</label><TagInput tags={e.tags} onChange={tags => set({ tags })} /></div>
          <div><label className="label">Reminder to change on</label>
            <input className="input" type="date" max="9999-12-31" value={toDateInput(e.expiresAt)} onChange={x => set({ expiresAt: x.target.value ? new Date(x.target.value + 'T00:00:00').getTime() : undefined })} /></div>
        </div>

        <div className="sectlabel">Attachments <span className="faint" style={{ textTransform: 'none', letterSpacing: 0 }}>Encrypted inside the vault · max 25 MB each</span></div>
        <div className="atts">
          {e.attachments.map(a => (
            <div className="att" key={a.id}><Icon name="paperclip" /><div className="nm">{a.name}<div className="faint" style={{ fontSize: '.78rem' }}>{formatBytes(a.size)}</div></div>
              <button className="ib plain" title="Remove" onClick={() => set({ attachments: e.attachments.filter(x => x.id !== a.id) })}><Icon name="x" /></button></div>
          ))}
        </div>
        <button className="btn ghost sm" style={{ marginTop: '.6rem' }} onClick={addAttachment}><Icon name="paperclip" />Attach file</button>

        <label className="check" style={{ marginTop: '1.4rem' }}><input type="checkbox" checked={e.favorite} onChange={x => set({ favorite: x.target.checked })} /><span>Favourite</span></label>

        <div className="editor-bar">
          <button className="btn primary" onClick={() => saveEdit({ ...e, fields: e.fields.filter(f => f.label.trim() || f.value) })}><Icon name="check" />{editingIsNew ? 'Save entry' : 'Save changes'}</button>
          <button className="btn ghost" onClick={cancel}>Cancel</button>
        </div>
      </div>
    </section>
  );
}
