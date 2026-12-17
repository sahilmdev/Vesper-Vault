import { useEffect, useState } from 'react';
import { useStore } from '../store';
import { api, dialogs, openUrl, parseError } from '../api';
import { folderPath, formatBytes, formatDate, isPinLike, relTime } from '../lib/vaultOps';
import { renderMarkdown } from '../lib/markdown';
import { strength } from '../lib/strength';
import { isSecretKind } from '../lib/templates';
import type { Entry, Field } from '../types';
import { Icon } from './Icon';
import { Secret } from './common';
import { EntryIcon, entryColor } from './EntryList';

const normUrl = (v: string) => (/^[a-z]+:\/\//i.test(v) ? v : `https://${v}`);

const open = (v: string) => openUrl(normUrl(v)).catch(() => useStore.getState().toast('Could not open that link', 'error'));
/** "2027-01-15" alone is read as UTC, which is the day before in some time zones. */
const localDate = (v: string) => new Date(/^\d{4}-\d\d-\d\d$/.test(v) ? `${v}T00:00:00` : v).getTime() || undefined;

function FieldRow({ f, e }: { f: Field; e: Entry }) {
  const { copy, openModal, data, select } = useStore();
  const [shown, setShown] = useState(false);
  useEffect(() => setShown(false), [e.id]);
  const secret = isSecretKind(f.kind);
  const isPw = f.kind === 'password';
  const s = isPw && !isPinLike(f) ? strength(f.value) : null;
  if (!f.value) return null;
  let value: React.ReactNode = f.value;
  if (secret) value = shown ? <span className="secret"><Secret value={f.value} /></span> : <span className="dots">{'•'.repeat(Math.min(14, Math.max(8, f.value.length)))}</span>;
  else if (f.kind === 'url') value = <span className="lnk" onClick={() => open(f.value)}>{f.value.replace(/^https?:\/\//, '')}</span>;
  else if (f.kind === 'date') value = formatDate(localDate(f.value)) === '—' ? f.value : formatDate(localDate(f.value));
  else if (f.kind === 'link') {
    const t = data?.entries.find(x => x.id === f.value);
    value = t ? <span className="lnk" onClick={() => select(t.id)}><Icon name="link" style={{ width: '.9rem', height: '.9rem', verticalAlign: '-2px', marginRight: '.3rem' }} />{t.title}</span> : <span className="faint">Linked entry was deleted</span>;
  }
  const mono = secret || /number|ifsc|cif|id$|pin|cvv|key/i.test(f.label) || f.kind === 'number';
  return (
    <div className={`f ${isPw ? 'pwf' : ''}`}>
      <label title={f.label}>{f.label}</label>
      <div className={`v ${mono && f.kind !== 'link' ? 'mono' : ''} ${f.kind === 'multiline' || (secret && shown) ? 'wrap' : ''}`}>{value}</div>
      <div className="acts">
        {f.kind === 'url' && <button title="Open in browser" onClick={() => open(f.value)}><Icon name="ext" /></button>}
        {secret && <button title="Show large" onClick={() => openModal({ kind: 'largeType', value: f.value, label: f.label })}><Icon name="type" /></button>}
        {secret && <button title={shown ? 'Hide' : 'Reveal'} onClick={() => setShown(!shown)}><Icon name={shown ? 'eyeoff' : 'eye'} /></button>}
        {f.kind !== 'link' && <button title="Copy" onClick={() => copy(f.value, f.label, e.id)}><Icon name="copy" /></button>}
      </div>
      {s && (
        <div className="strength">
          <div className={`bars s${s.score}`}>{[0, 1, 2, 3].map(i => <i key={i} className={i < Math.max(1, s.score) ? 'on' : ''} />)}</div>
          <span>{s.label} · {f.value.length} characters</span>
        </div>
      )}
    </div>
  );
}

function CardVisual({ e }: { e: Entry }) {
  const get = (re: RegExp) => e.fields.find(f => re.test(f.label))?.value ?? '';
  const num = get(/card number/i).replace(/\s/g, '');
  if (!num) return null;
  const color = useStore.getState().data ? entryColor(useStore.getState().data!, e) : '#333';
  return (
    <div className="card-visual" style={{ background: `linear-gradient(135deg, ${color}, #0d0e14 120%)` }}>
      <div className="bank">{get(/^bank$/i) || e.title}</div>
      <div className="chip" />
      <div className="num">•••• •••• •••• {num.slice(-4)}</div>
      <div className="bottom"><span>{get(/cardholder|name/i) || ' '}</span><span>{get(/expir/i)}</span></div>
    </div>
  );
}

export function EntryDetail() {
  const { data, selectedId, multi, startEdit, toggleFavorite, trash, restore, destroy, confirm, openModal, toast, commit, revealAll } = useStore();
  void revealAll;
  const e = data?.entries.find(x => x.id === selectedId);
  if (!data || multi.length > 1) return <section className="col detail"><div className="empty" style={{ marginTop: '18vh' }}>{multi.length > 1 ? <><b>{multi.length} entries selected</b>Use the bar above the list to move, star or delete them.</> : null}</div></section>;
  if (!e) return <section className="col detail"><div className="empty" style={{ marginTop: '18vh' }}><b>Select an entry</b>Its details appear here.</div></section>;

  const path = folderPath(data.folders, e.folderId) || 'Unfiled';
  const deleted = !!e.deletedAt;
  const visible = e.fields.filter(f => f.value);
  const expiring = e.expiresAt && e.expiresAt - Date.now() < 30 * 86400000;

  async function saveAttachment(id: string) {
    const a = e!.attachments.find(x => x.id === id);
    if (!a) return;
    const p = await dialogs.saveFile('Save attachment', a.name);
    if (!p || !useStore.getState().data) return; // locked while the file dialog was open
    try { await api.writeFileBase64(p, a.data); toast('Attachment saved (unencrypted copy)'); } catch (x) { toast(parseError(x).message, 'error'); }
  }

  return (
    <section className="col detail">
      <div className="dwrap" key={e.id}>
        <div className="dtop">
          <EntryIcon e={e} color={entryColor(data, e)} />
          <div style={{ minWidth: 0 }}>
            <div className="crumb">{path} · {e.type}</div>
            <h1>{e.title || <span className="faint">Untitled</span>}</h1>
          </div>
          <div className="dactions">
            {deleted ? (<>
              <button className="btn ghost sm" onClick={() => restore([e.id])}><Icon name="restore" />Restore</button>
              <button className="btn danger sm" onClick={async () => { if (await confirm({ title: 'Delete permanently?', body: `“${e.title || 'Untitled'}” will be erased from the vault. This cannot be undone.`, confirmLabel: 'Delete permanently', danger: true })) destroy([e.id]); }}>Delete</button>
            </>) : (<>
              <button className={`ib ${e.favorite ? 'on' : ''}`} title={e.favorite ? 'Remove from favourites' : 'Add to favourites'} onClick={() => toggleFavorite(e.id)}><Icon name="star" style={e.favorite ? { fill: 'currentColor' } : undefined} /></button>
              <button className="ib" title="Edit" onClick={() => startEdit(e.id)}><Icon name="edit" /></button>
              <button className="ib" title="Move to folder" onClick={() => openModal({ kind: 'move', ids: [e.id] })}><Icon name="move" /></button>
              <button className="ib" title="Move to Trash" onClick={() => trash([e.id])}><Icon name="trash" /></button>
            </>)}
          </div>
        </div>

        {deleted && <div className="banner warn"><Icon name="trash" />In Trash since {formatDate(e.deletedAt)}. Restore it to edit.</div>}
        {expiring && !deleted && <div className="banner warn"><Icon name="clock" />{e.expiresAt! < Date.now() ? 'Expired' : 'Expires'} on {formatDate(e.expiresAt)}. Consider changing it.</div>}

        {e.type === 'Card' && <CardVisual e={e} />}

        {visible.length > 0 ? (
          <div className="fields">{e.fields.map(f => <FieldRow key={f.id} f={f} e={e} />)}</div>
        ) : !e.notes && <div className="empty" style={{ padding: '2.5rem 0', textAlign: 'left' }}>No details saved yet. {!deleted && <button className="link" onClick={() => startEdit(e.id)}>Add some</button>}</div>}

        {e.notes && (<>
          <div className="sectlabel">Notes<button className="ib plain" title="Copy notes" onClick={() => useStore.getState().copy(e.notes, 'Notes', e.id)}><Icon name="copy" /></button></div>
          <div className="notes" dangerouslySetInnerHTML={{ __html: renderMarkdown(e.notes) }} />
        </>)}

        {e.attachments.length > 0 && (<>
          <div className="sectlabel">Attachments</div>
          <div className="atts">
            {e.attachments.map(a => (
              <div className="att" key={a.id}>
                {a.mime.startsWith('image/') ? <img className="thumb" src={`data:${a.mime};base64,${a.data}`} alt="" /> : <Icon name="paperclip" />}
                <div className="nm">{a.name}<div className="faint" style={{ fontSize: '.78rem' }}>{formatBytes(a.size)}</div></div>
                <button className="btn ghost sm" onClick={() => saveAttachment(a.id)}><Icon name="download" />Save</button>
              </div>
            ))}
          </div>
        </>)}

        {e.tags.length > 0 && (<>
          <div className="sectlabel">Tags</div>
          <div className="tags">{e.tags.map(t => <button key={t} className="tag" onClick={() => useStore.getState().setView({ kind: 'tag', tag: t })}>#{t}</button>)}</div>
        </>)}

        <div className="metaline">
          <span>Created {formatDate(e.createdAt)}</span>
          <span>Changed {relTime(e.updatedAt)}</span>
          {e.passwordChangedAt && e.fields.some(f => f.kind === 'password' && f.value) && <span>Password set {relTime(e.passwordChangedAt)}</span>}
          {e.history.length > 0 && <button onClick={() => openModal({ kind: 'history', entryId: e.id })}>{e.history.length} earlier version{e.history.length === 1 ? '' : 's'}</button>}
          {!deleted && <button onClick={async () => {
            const copyE: Entry = { ...structuredClone(e), id: crypto.randomUUID().replace(/-/g, ''), title: `${e.title} (copy)`, history: [], createdAt: Date.now(), updatedAt: Date.now() };
            const saving = commit(d => ({ ...d, entries: [...d.entries, copyE] }));
            useStore.getState().select(copyE.id);
            if (await saving) toast('Duplicated');
          }}>Duplicate</button>}
        </div>
      </div>
    </section>
  );
}
