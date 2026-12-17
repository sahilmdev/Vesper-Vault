import { Fragment, useEffect, useMemo, useState } from 'react';
import { useStore, type View } from '../store';
import { childFolders, canMoveFolder, descendantIds, live } from '../lib/vaultOps';
import { useHealth } from '../health';
import type { Folder } from '../types';
import { Icon } from './Icon';
import { Menu } from './common';

export const DRAG_ENTRY = 'application/x-vault-entries';
export const DRAG_FOLDER = 'application/x-vault-folder';

export function TopBar() {
  const { search, setSearch, lastActivity, config, startNew } = useStore();
  const [, tick] = useState(0);
  useEffect(() => { const t = setInterval(() => tick(n => n + 1), 15000); return () => clearInterval(t); }, []);
  const left = Math.max(0, config.autoLockMinutes * 60000 - (Date.now() - lastActivity));
  const mins = Math.ceil(left / 60000);
  return (
    <header className="topbar">
      <div className="brand"><div className="mark" /><span>Vesper Vault</span></div>
      <label className="topsearch">
        <Icon name="search" />
        <input placeholder="Search entries, folders, fields…" value={search} onChange={e => setSearch(e.target.value)} spellCheck={false} aria-label="Search" />
        {search && <button className="ib plain" style={{ width: '1.7rem', height: '1.7rem' }} onClick={() => setSearch('')} aria-label="Clear search"><Icon name="x" /></button>}
      </label>
      <div className="topright">
        {config.autoLockMinutes > 0 && <span className="locks" title="Auto-lock after inactivity"><Icon name="lock" /><span className="lbl">Locks in</span> <b>{mins >= 60 && mins % 60 === 0 ? `${mins / 60} h` : mins >= 60 ? `${Math.floor(mins / 60)} h ${mins % 60} min` : `${Math.max(1, mins)} min`}</b></span>}
        <button className="btn primary" onClick={() => startNew()}><Icon name="plus" />New entry</button>
      </div>
    </header>
  );
}

export function Sidebar() {
  const { data, view, setView, openModal, requestLock, deleteFolder, moveEntries, moveFolder, confirm } = useStore();
  const [open, setOpen] = useState<Record<string, boolean>>({});
  const [menu, setMenu] = useState<{ x: number; y: number; folder: Folder } | null>(null);
  const [dropTarget, setDropTarget] = useState<string | null>(null);

  const entries = useMemo(() => (data ? live(data) : []), [data]);
  const h = useHealth(s => s.result);
  const tags = useMemo(() => Array.from(new Set(entries.flatMap(e => e.tags))).sort(), [entries]);
  if (!data) return null;

  const count = (id: string) => { const ids = descendantIds(data.folders, id); return entries.filter(e => e.folderId && ids.has(e.folderId)).length; };
  const is = (v: View) => JSON.stringify(v) === JSON.stringify(view);
  const trashCount = data.entries.length - entries.length;
  const attention = h ? new Set([...h.weak, ...h.reused, ...h.old, ...h.expiring].map(e => e.id)).size : 0;

  const onDrop = (e: React.DragEvent, folderId: string | null) => {
    e.preventDefault(); setDropTarget(null);
    const ent = e.dataTransfer.getData(DRAG_ENTRY);
    const fol = e.dataTransfer.getData(DRAG_FOLDER);
    if (ent) moveEntries(JSON.parse(ent), folderId);
    else if (fol && fol !== folderId && canMoveFolder(data.folders, fol, folderId)) moveFolder(fol, folderId);
  };
  const dropProps = (id: string | null) => ({
    onDragOver: (e: React.DragEvent) => { if (e.dataTransfer.types.includes(DRAG_ENTRY) || e.dataTransfer.types.includes(DRAG_FOLDER)) { e.preventDefault(); setDropTarget(id ?? '__root'); } },
    onDragLeave: () => setDropTarget(null),
    onDrop: (e: React.DragEvent) => onDrop(e, id),
  });

  const renderFolder = (f: Folder, depth: number): React.ReactNode => {
    const kids = childFolders(data.folders, f.id);
    const isOpen = open[f.id] ?? true;
    return (
      <div key={f.id}>
        <button
          className={`nav ${is({ kind: 'folder', id: f.id }) ? 'on' : ''} ${dropTarget === f.id ? 'drop' : ''}`}
          style={{ paddingLeft: `${0.7 + depth * 1.05}rem` }}
          onClick={() => setView({ kind: 'folder', id: f.id })}
          onContextMenu={e => { e.preventDefault(); setMenu({ x: e.clientX, y: e.clientY, folder: f }); }}
          draggable onDragStart={e => e.dataTransfer.setData(DRAG_FOLDER, f.id)}
          {...dropProps(f.id)}
        >
          {kids.length ? (
            <span className={`caret ${isOpen ? 'open' : ''}`} onClick={e => { e.stopPropagation(); setOpen({ ...open, [f.id]: !isOpen }); }}><Icon name="caret" /></span>
          ) : <span style={{ width: '.75rem' }} />}
          <span className="dot" style={{ background: f.color }} />
          <span className="name">{f.name}</span>
          <span className="ct">{count(f.id) || ''}</span>
          <span className="more" onClick={e => { e.stopPropagation(); const r = (e.currentTarget as HTMLElement).getBoundingClientRect(); setMenu({ x: r.left, y: r.bottom + 4, folder: f }); }} aria-label="Folder options"><Icon name="more" /></span>
        </button>
        {isOpen && kids.map(k => renderFolder(k, depth + 1))}
      </div>
    );
  };

  const nav = (v: View, icon: string, label: string, ct?: number | string, warn = false) => (
    <button className={`nav ${is(v) ? 'on' : ''}`} onClick={() => setView(v)} {...(v.kind === 'all' ? dropProps(null) : {})}>
      <Icon name={icon} /><span className="name">{label}</span>{ct ? <span className={`ct ${warn ? 'warn' : ''}`}>{ct}</span> : null}
    </button>
  );

  return (
    <aside className="col side">
      <div className="side-scroll">
        {nav({ kind: 'all' }, 'grid', 'All items', entries.length)}
        {nav({ kind: 'favorites' }, 'star', 'Favourites', entries.filter(e => e.favorite).length)}
        {nav({ kind: 'recent' }, 'clock', 'Recently used')}
        {nav({ kind: 'health' }, 'shield', 'Password health', h ? attention || '' : '…', attention > 0)}
        {nav({ kind: 'trash' }, 'trash', 'Trash', trashCount || '')}

        <div className="navlabel">Folders<button onClick={() => openModal({ kind: 'folder', parentId: null })} aria-label="New folder" title="New folder"><Icon name="plus" /></button></div>
        {childFolders(data.folders, null).map(f => renderFolder(f, 0))}
        {data.folders.length === 0 && <div className="faint" style={{ fontSize: '.85rem', padding: '.2rem .7rem' }}>No folders yet.</div>}

        {tags.length > 0 && <>
          <div className="navlabel">Tags</div>
          {tags.map(t => <Fragment key={t}>{nav({ kind: 'tag', tag: t }, 'tag', t, entries.filter(e => e.tags.includes(t)).length)}</Fragment>)}
        </>}
      </div>
      <div className="side-foot">
        <button className="footbtn" onClick={() => openModal({ kind: 'settings' })}><Icon name="gear" />Settings</button>
        <button className="footbtn" onClick={() => requestLock(false)}><Icon name="lock" />Lock</button>
      </div>

      {menu && (
        <Menu x={menu.x} y={menu.y} onClose={() => setMenu(null)}>
          <button onClick={async () => { if (await setView({ kind: 'folder', id: menu.folder.id })) useStore.getState().startNew(); }}><Icon name="plus" />New entry here</button>
          <button onClick={() => openModal({ kind: 'folder', parentId: menu.folder.id })}><Icon name="folder" />New subfolder</button>
          <button onClick={() => openModal({ kind: 'folder', folder: menu.folder, parentId: menu.folder.parentId })}><Icon name="edit" />Rename or recolour</button>
          {menu.folder.parentId && <button onClick={() => moveFolder(menu.folder.id, null)}><Icon name="up" />Move to top level</button>}
          <hr />
          <button className="danger" onClick={async () => {
            const n = count(menu.folder.id);
            const ok = await confirm({ title: `Delete “${menu.folder.name}”?`, body: n ? `The folder and its subfolders will be removed. ${n} entr${n === 1 ? 'y' : 'ies'} inside will move to Trash, where you can restore ${n === 1 ? 'it' : 'them'}.` : 'The folder and its subfolders will be removed.', confirmLabel: 'Delete folder', danger: true });
            if (ok) deleteFolder(menu.folder.id);
          }}><Icon name="trash" />Delete folder</button>
        </Menu>
      )}
    </aside>
  );
}
