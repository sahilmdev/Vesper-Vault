import { useEffect, useMemo, useRef, useState } from 'react';
import { flushSaves, useStore } from '../store';
import { api, dialogs, parseError } from '../api';
import { FOLDER_COLORS } from '../lib/defaults';
import { addAudit, childFolders, formatDate, normalize, relTime, withHistory } from '../lib/vaultOps';
import { buildEntries, parseImport, type ParsedImport, type Role } from '../lib/importers';
import { exportCSV, exportJSON, exportManagerCSV } from '../lib/exporters';
import { isSecretKind } from '../lib/templates';
import type { Folder } from '../types';
import { Icon } from './Icon';
import { Modal, PasswordInput, Secret } from './common';
import { toDateInput } from './EntryEditor';

export function FolderDialog({ folder, parentId }: { folder?: Folder; parentId: string | null }) {
  const { closeModal, saveFolder, data } = useStore();
  const [name, setName] = useState(folder?.name ?? '');
  const [color, setColor] = useState(folder?.color ?? FOLDER_COLORS[(data?.folders.length ?? 0) % FOLDER_COLORS.length]);
  const parent = data?.folders.find(f => f.id === parentId);
  const save = async () => { if (!name.trim()) return; closeModal(); await saveFolder({ id: folder?.id, name: name.trim(), parentId, color }); }; // closed first: a second click would create it twice
  return (
    <Modal title={folder ? 'Edit folder' : parent ? `New folder in ${parent.name}` : 'New folder'} onClose={closeModal}
      footer={<><button className="btn ghost" onClick={closeModal}>Cancel</button><button className="btn primary" onClick={save} disabled={!name.trim()}>{folder ? 'Save' : 'Create folder'}</button></>}>
      <label className="label">Name</label>
      <input className="input" value={name} onChange={e => setName(e.target.value)} autoFocus placeholder="e.g. Banks" onKeyDown={e => e.key === 'Enter' && save()} />
      <label className="label" style={{ marginTop: '1rem' }}>Colour</label>
      <div className="row">{FOLDER_COLORS.map(c => <button key={c} onClick={() => setColor(c)} aria-label={`Colour ${c}`} style={{ width: '1.8rem', height: '1.8rem', borderRadius: '50%', background: c, outline: color === c ? '2px solid var(--text)' : 'none', outlineOffset: 2 }} />)}</div>
    </Modal>
  );
}

export function MoveDialog({ ids }: { ids: string[] }) {
  const { closeModal, moveEntries, data, toast } = useStore();
  if (!data) return null;
  // closed first: after a slow save it would otherwise close whatever dialog is open by then
  const move = async (folderId: string | null, done: string) => { closeModal(); if (await moveEntries(ids, folderId) && useStore.getState().data) toast(done); };
  const items: React.ReactNode[] = [];
  const walk = (p: string | null, depth: number) => childFolders(data.folders, p).forEach(f => {
    items.push(<button key={f.id} className="nav" style={{ paddingLeft: `${.7 + depth * 1.05}rem` }} onClick={() => move(f.id, `Moved to ${f.name}`)}><span className="dot" style={{ background: f.color }} /><span className="name">{f.name}</span></button>);
    walk(f.id, depth + 1);
  });
  walk(null, 0);
  return (
    <Modal title={`Move ${ids.length === 1 ? 'entry' : `${ids.length} entries`} to…`} onClose={closeModal}>
      <div style={{ maxHeight: '22rem', overflowY: 'auto' }}>
        <button className="nav" onClick={() => move(null, 'Removed from folder')}><Icon name="grid" /><span className="name">No folder</span></button>
        {items}
      </div>
    </Modal>
  );
}

export function LargeType({ value, label }: { value: string; label: string }) {
  const close = useStore(s => s.closeModal);
  return (
    <Modal title={label} onClose={close} size="wide">
      <div className="bigtype secret">
        {[...value].map((c, i) => <div className="c" key={i}><b><Secret value={c} /></b><small>{i + 1}</small></div>)}
      </div>
      <p className="faint" style={{ textAlign: 'center', fontSize: '.85rem' }}>{[...value].length} characters · numbers show each character's position</p>
    </Modal>
  );
}

export function HistoryDialog({ entryId }: { entryId: string }) {
  const { data, closeModal, commit, toast, confirm } = useStore();
  const [shown, setShown] = useState<number | null>(null);
  const e = data?.entries.find(x => x.id === entryId);
  if (!e) return null;
  return (
    <Modal title={`Earlier versions of “${e.title}”`} onClose={closeModal} size="wide">
      {e.history.map((h, i) => (
        <div key={i} style={{ borderBottom: '1px solid var(--line)', padding: '.9rem 0' }}>
          <div className="row">
            <b style={{ fontWeight: 500 }}>{formatDate(h.at)}</b><span className="faint" style={{ fontSize: '.85rem' }}>{relTime(h.at)}</span><div className="spacer" />
            <button className="btn ghost sm" onClick={() => setShown(shown === i ? null : i)}>{shown === i ? 'Hide' : 'Show'}</button>
            <button className="btn ghost sm" onClick={async () => {
              if (!(await confirm({ title: 'Restore this version?', body: 'The current version will be kept in history too.', confirmLabel: 'Restore' }))) return;
              closeModal();
              if (await commit(d => ({ ...d, entries: d.entries.map(x => x.id !== e.id ? x : withHistory(x, { ...x, title: h.title, fields: h.fields, notes: h.notes, updatedAt: Date.now() })) }))) toast('Version restored');
            }}><Icon name="restore" />Restore</button>
          </div>
          {shown === i && (
            <div className="fields" style={{ marginTop: '.8rem' }}>
              {h.fields.filter(f => f.value).map(f => <div className="f" key={f.id}><label>{f.label}</label><div className={`v ${isSecretKind(f.kind) ? 'mono secret' : ''}`}>{isSecretKind(f.kind) ? <Secret value={f.value} /> : f.value}</div><div /></div>)}
              {h.notes && <div className="f"><label>Notes</label><div className="v wrap">{h.notes}</div><div /></div>}
            </div>
          )}
        </div>
      ))}
    </Modal>
  );
}

const ROLES: [Role, string][] = [['ignore', 'Skip'], ['title', 'Title'], ['username', 'Username'], ['email', 'Email'], ['password', 'Password'], ['url', 'Website'], ['notes', 'Notes'], ['folder', 'Folder'], ['favorite', 'Favourite'], ['field', 'Extra field']];

export function ImportDialog() {
  const { closeModal, data, commit, toast } = useStore();
  const [parsed, setParsed] = useState<ParsedImport | null>(null);
  const [target, setTarget] = useState<string>('');
  const [err, setErr] = useState('');
  const [fileName, setFileName] = useState('');

  async function choose() {
    setErr('');
    try {
      const p = await dialogs.openFile('Choose a CSV or JSON export', [{ name: 'CSV or JSON', extensions: ['csv', 'json'] }]);
      if (!p) return;
      const text = await api.readTextFile(p);
      setFileName(p.split(/[\\/]/).pop() ?? p);
      if (p.toLowerCase().endsWith('.json')) {
        const j = JSON.parse(text);
        if (j?.format !== 'local-vault-export') throw new Error('Only JSON exported from this app is supported. For other apps, export as CSV.');
        const ids = new Map<string, string>();
        if (!Array.isArray(j.entries ?? []) || !Array.isArray(j.folders ?? [])) throw new Error('This export file is damaged.');
        const folders: Folder[] = (j.folders ?? []).filter((f: unknown) => f && typeof f === 'object').map((f: Folder) => { const id = crypto.randomUUID().replace(/-/g, ''); ids.set(f.id, id); return { ...f, id }; });
        folders.forEach(f => { f.parentId = f.parentId ? ids.get(f.parentId) ?? null : null; });
        const src: any[] = (j.entries ?? []).filter((e: unknown) => e && typeof e === 'object');
        const eids = new Map<string, string>(src.map(e => [e.id, crypto.randomUUID().replace(/-/g, '')]));
        // "link" fields point at other entries: follow them to the entries' new ids
        const relink = (fs: any) => (Array.isArray(fs) ? fs.map(f => (f?.kind === 'link' ? { ...f, value: eids.get(f.value) ?? f.value } : f)) : fs);
        const entries = src.map(e => ({ ...e, id: eids.get(e.id), folderId: e.folderId ? ids.get(e.folderId) ?? null : null, fields: relink(e.fields), history: Array.isArray(e.history) ? e.history.map((h: any) => ({ ...h, fields: relink(h?.fields) })) : [] }));
        closeModal();
        if (await commit(d => addAudit(normalize({ ...d, folders: [...d.folders, ...folders], entries: [...d.entries, ...entries] }), 'import', `${entries.length} entries from JSON`))) toast(`Imported ${entries.length} entr${entries.length === 1 ? 'y' : 'ies'}`);
        return;
      }
      setParsed(parseImport(text));
    } catch (x) { setErr(x instanceof Error ? x.message : parseError(x).message); }
  }

  const preview = useMemo(() => (parsed && data ? buildEntries(parsed, data, target || null) : null), [parsed, data, target]);

  async function doImport() {
    if (!preview) return;
    closeModal(); // first: a second click would import everything twice
    if (await commit(d => addAudit({ ...d, folders: [...d.folders, ...preview.folders], entries: [...d.entries, ...preview.entries] }, 'import', `${preview.entries.length} entries from ${parsed?.source}`))) toast(`Imported ${preview.entries.length} entr${preview.entries.length === 1 ? 'y' : 'ies'}`);
  }

  return (
    <Modal title="Import" onClose={closeModal} size="wide"
      footer={parsed ? <><button className="btn ghost" onClick={() => setParsed(null)}>Back</button><button className="btn primary" onClick={doImport} disabled={!preview?.entries.length}>Import {preview?.entries.length ?? 0} entr{preview?.entries.length === 1 ? 'y' : 'ies'}</button></> : undefined}>
      {!parsed ? (
        <div className="stack">
          <p className="muted" style={{ lineHeight: 1.6 }}>Export your passwords from the other app as a CSV file, then choose it here. Chrome/Edge: Settings → Passwords → Export. Bitwarden, 1Password, LastPass, Firefox and KeePassXC all have “Export to CSV”. You can also choose a JSON file exported from this app.</p>
          <div className="banner warn"><Icon name="warn" />CSV exports are unencrypted. Delete the file after importing.</div>
          <div><button className="btn primary" onClick={choose}><Icon name="upload" />Choose file…</button></div>
          {err && <div className="error-text">{err}</div>}
        </div>
      ) : (
        <div className="stack">
          <div className="row"><span className="pill">{parsed.source}</span><span className="muted">{fileName} · {parsed.rows.length} row{parsed.rows.length === 1 ? '' : 's'}</span></div>
          <div className="tablewrap">
            <table className="tbl">
              <thead><tr>{parsed.mapping.map((m, i) => (
                <th key={i}><div className="faint" style={{ fontWeight: 400, marginBottom: '.25rem' }}>{m.header}</div>
                  <select className="select" value={m.role} onChange={e => setParsed({ ...parsed, mapping: parsed.mapping.map((x, j) => (j === i ? { ...x, role: e.target.value as Role } : x)) })}>{ROLES.map(([r, l]) => <option key={r} value={r}>{l}</option>)}</select></th>
              ))}</tr></thead>
              <tbody>{parsed.rows.slice(0, 6).map((r, i) => <tr key={i}>{parsed.mapping.map((m, j) => <td key={j}>{m.role === 'password' && r[j] ? '••••••' : r[j]}</td>)}</tr>)}</tbody>
            </table>
          </div>
          <div style={{ maxWidth: '20rem' }}><label className="label">Put entries in</label>
            <select className="select" value={target} onChange={e => setTarget(e.target.value)}>
              <option value="">Top level (folder column creates folders)</option>
              {data?.folders.map(f => <option key={f.id} value={f.id}>{f.name}</option>)}
            </select></div>
          {preview && preview.folders.length > 0 && <p className="help">{preview.folders.length} new folder{preview.folders.length === 1 ? '' : 's'} will be created.</p>}
        </div>
      )}
    </Modal>
  );
}

export function ExportDialog() {
  const { closeModal, commit, toast, vaultPath, credentialError } = useStore();
  const [kind, setKind] = useState<'encrypted' | 'manager' | 'csv' | 'json'>('encrypted');
  const [pw, setPw] = useState('');
  const [kf, setKf] = useState<string | null>(null);
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const plain = kind !== 'encrypted';
  const open = useRef(true); // false once cancelled or locked, also while the password is still being checked
  useEffect(() => { open.current = true; return () => { open.current = false; }; }, []);
  async function go() {
    if (busy || (plain && !pw)) return;
    setErr(''); setBusy(true);
    try {
      if (plain) {
        try { await api.verifyMaster(pw, kf); } catch (x) { setErr(credentialError(x)); return; }
        if (!open.current) return;
      }
      const base = (vaultPath.split(/[\\/]/).pop() ?? 'vault').replace(/\.vault$/, '');
      const stamp = toDateInput(Date.now());
      const ext = kind === 'encrypted' ? 'vault' : kind === 'manager' ? 'csv' : kind;
      const dest = await dialogs.saveFile('Export to…', `${base}-${stamp}.${ext}`, [{ name: ext.toUpperCase(), extensions: [ext] }]);
      if (!dest) return;
      // read now, not before the file dialog: the vault may have locked while it was open
      const data = useStore.getState().data;
      if (!data) return;
      if (kind === 'encrypted') {
        // copies the file on disk, so the newest changes must be in it
        await flushSaves();
        if (useStore.getState().unsaved && !(await commit(d => d))) return;
        await api.exportEncrypted(dest);
      }
      else await api.writeTextFile(dest, kind === 'manager' ? exportManagerCSV(data) : kind === 'csv' ? exportCSV(data) : exportJSON(data));
      await commit(d => addAudit(d, 'export', kind === 'manager' ? 'csv for another password manager' : kind));
      toast(plain ? 'Exported. Delete the file when you are done with it.' : 'Encrypted copy saved');
      if (open.current) closeModal();
    } catch (x) { const p = parseError(x); if (open.current) setErr(p.message); else toast(`Export failed: ${p.message}`, 'error'); }
    finally { setBusy(false); }
  }
  return (
    <Modal title="Export" onClose={closeModal}
      footer={<><button className="btn ghost" onClick={closeModal}>Cancel</button><button className="btn primary" onClick={go} disabled={busy || (plain && !pw)}>{busy ? <span className="spin" /> : 'Export…'}</button></>}>
      <div className="stack">
        <button className={`opt ${kind === 'encrypted' ? 'on' : ''}`} onClick={() => setKind('encrypted')}><Icon name="lock" /><div><b>Encrypted vault copy</b><span>Safe to store anywhere. Opens with the same master password.</span></div></button>
        <button className={`opt ${kind === 'manager' ? 'on' : ''}`} onClick={() => setKind('manager')}><Icon name="key" /><div><b>CSV for another password manager (unencrypted)</b><span>Every password exactly as it is. Import it as a Chrome CSV. Do not open it in Excel.</span></div></button>
        <button className={`opt ${kind === 'csv' ? 'on' : ''}`} onClick={() => setKind('csv')}><Icon name="file" /><div><b>CSV for spreadsheets (unencrypted)</b><span>All columns. Values that look like formulas get an apostrophe in front so Excel does not run them.</span></div></button>
        <button className={`opt ${kind === 'json' ? 'on' : ''}`} onClick={() => setKind('json')}><Icon name="file" /><div><b>JSON (unencrypted)</b><span>Everything, including notes and attachments. Re-importable here.</span></div></button>
        {plain && (<>
          <div className="banner"><Icon name="warn" />Anyone who gets this file can read all your passwords.</div>
          <div><label className="label">Confirm with your master password</label><PasswordInput value={pw} onChange={setPw} autoFocus onEnter={go} /></div>
          <div><button className="btn ghost sm" onClick={async () => { const p = await dialogs.openFile('Key file (if your vault uses one)'); if (p) setKf(p); }}><Icon name="file" />{kf ? kf.split(/[\\/]/).pop() : 'Key file (if used)'}</button></div>
        </>)}
        {err && <div className="error-text">{err}</div>}
      </div>
    </Modal>
  );
}
