import { memo, useMemo, useRef, type MouseEvent } from 'react';
import { useStore, type SortKey } from '../store';
import { descendantIds, folderPath, live, matches, subtitle, initials, DAY, relTime, realPasswords } from '../lib/vaultOps';
import type { Entry, VaultData } from '../types';
import { Icon } from './Icon';
import { DRAG_ENTRY } from './Sidebar';
import { peekStrength } from '../lib/strength';
import { useHealth } from '../health';

export function useVisible(): { title: string; items: Entry[]; grouped: boolean } {
  const { data, view, search, sort, config } = useStore();
  return useMemo(() => {
    if (!data) return { title: '', items: [], grouped: false };
    let items: Entry[];
    let title = 'All items';
    const L = live(data);
    if (search.trim()) {
      items = L.filter(e => matches(e, search, data.folders, config.searchSecrets));
      title = 'Search results';
    } else {
      switch (view.kind) {
        case 'favorites': items = L.filter(e => e.favorite); title = 'Favourites'; break;
        case 'recent': items = L.filter(e => e.lastUsedAt).sort((a, b) => (b.lastUsedAt ?? 0) - (a.lastUsedAt ?? 0)).slice(0, 30); title = 'Recently used'; break;
        case 'trash': items = data.entries.filter(e => e.deletedAt).sort((a, b) => (b.deletedAt ?? 0) - (a.deletedAt ?? 0)); title = 'Trash'; break;
        case 'folder': { const ids = descendantIds(data.folders, view.id); items = L.filter(e => e.folderId && ids.has(e.folderId)); title = data.folders.find(f => f.id === view.id)?.name ?? 'Folder'; break; }
        case 'tag': items = L.filter(e => e.tags.includes(view.tag)); title = `#${view.tag}`; break;
        default: items = L;
      }
    }
    if (search.trim() || (view.kind !== 'recent' && view.kind !== 'trash')) items = sortEntries(items, sort);
    return { title, items, grouped: !search.trim() && view.kind === 'all' && sort === 'name' };
  }, [data, view, search, sort, config.searchSecrets]);
}

export function sortEntries(items: Entry[], sort: SortKey) {
  const s = [...items];
  if (sort === 'name') s.sort((a, b) => a.title.localeCompare(b.title, undefined, { sensitivity: 'base' }));
  if (sort === 'updated') s.sort((a, b) => b.updatedAt - a.updatedAt);
  if (sort === 'created') s.sort((a, b) => b.createdAt - a.createdAt);
  if (sort === 'used') s.sort((a, b) => (b.lastUsedAt ?? 0) - (a.lastUsedAt ?? 0));
  return s;
}

function topFolder(d: VaultData, e: Entry) {
  const p = folderPath(d.folders, e.folderId);
  return p ? p.split(' / ')[0] : 'Unfiled';
}

export function EntryIcon({ e, color }: { e: Entry; color: string }) {
  return <div className="ico" style={{ background: e.icon ? 'transparent' : color }}>{e.icon ? <img src={e.icon} alt="" /> : initials(e.title)}</div>;
}

export function entryColor(d: VaultData, e: Entry) {
  return d.folders.find(f => f.id === e.folderId)?.color ?? '#6d6a63';
}

type Click = (id: string, ev: MouseEvent) => void;

/** Memoised: with thousands of entries, drawing every row again on each mouse move or message froze the window. */
const Row = memo(function Row({ e, color, weak, on, multi, inTrash, click }: { e: Entry; color: string; weak: boolean; on: boolean; multi: boolean; inTrash: boolean; click: { current: Click } }) {
  const expired = e.expiresAt && e.expiresAt < Date.now();
  return (
    <button
      className={`ent ${on ? 'on' : ''} ${multi ? 'multi' : ''}`}
      onClick={ev => click.current(e.id, ev)}
      draggable={!inTrash}
      onDragStart={ev => { const sel = useStore.getState().multi; ev.dataTransfer.setData(DRAG_ENTRY, JSON.stringify(sel.includes(e.id) ? sel : [e.id])); ev.dataTransfer.effectAllowed = 'move'; }}
    >
      <EntryIcon e={e} color={color} />
      <div className="tx">
        <div className="t">{e.title || <span className="faint">Untitled</span>}</div>
        <div className="s">{inTrash ? `Deleted ${relTime(e.deletedAt)}` : subtitle(e)}</div>
      </div>
      <div className="badges">
        {expired && <span className="pill danger">expired</span>}
        {weak && !inTrash && <span className="pill warn">weak</span>}
        {e.favorite && !inTrash && <svg className="i star" viewBox="0 0 24 24"><path d="M12 3l2.7 5.6 6.1.9-4.4 4.3 1 6.1L12 17l-5.4 2.9 1-6.1-4.4-4.3 6.1-.9z" /></svg>}
      </div>
    </button>
  );
});

export function EntryList() {
  const { data, view, selectedId, multi, select, toggleMulti, clearMulti, sort, setSort, trash, restore, destroy, confirm, openModal, setFavorite, config } = useStore();
  const { title, items, grouped } = useVisible();
  useHealth(); // scores arrive in the background: show "weak" marks as they do
  const click = useRef<Click>(() => {});
  if (!data) return null;
  // Shift-click ranges follow the on-screen order (grouped by top folder when grouping is on).
  const groups = new Map<string, Entry[]>();
  if (grouped) for (const e of items) { const k = topFolder(data, e); const g = groups.get(k); if (g) g.push(e); else groups.set(k, [e]); }
  const order = [...groups.keys()].sort((a, b) => (a === 'Unfiled' ? 1 : b === 'Unfiled' ? -1 : a.localeCompare(b)));
  const ids = (grouped ? order.flatMap(k => groups.get(k)!) : items).map(e => e.id);
  // a search lists live entries even when started from the Trash: never offer permanent deletion for those
  const inTrash = view.kind === 'trash' && !useStore.getState().search.trim();

  click.current = (id, ev) => (ev.ctrlKey || ev.metaKey ? toggleMulti(id) : ev.shiftKey ? toggleMulti(id, true, ids) : select(id));
  const picked = new Set(multi);
  const row = (e: Entry) => {
    // same rule as the Security view: any of the entry's passwords counts
    const weak = realPasswords(e).some(f => (peekStrength(f.value)?.score ?? 4) <= 1);
    return <Row key={e.id} e={e} color={entryColor(data, e)} weak={weak} on={e.id === selectedId && !multi.length} multi={picked.has(e.id)} inTrash={inTrash} click={click} />;
  };

  let body: React.ReactNode;
  if (!items.length) {
    body = (
      <div className="empty">
        {useStore.getState().search ? <><b>No matches</b>Try a different word. Passwords are not searched unless you turn that on in Settings.</>
          : inTrash ? <><b>Trash is empty</b>Deleted entries stay here until you remove them for good.</>
            : view.kind === 'recent' ? <><b>Nothing used yet</b>Entries you copy from appear here.</>
              : view.kind === 'favorites' ? <><b>No favourites</b>Star an entry to pin it here.</>
                : <><b>Nothing here yet</b>Use “New entry” at the top right to add one.</>}
      </div>
    );
  } else if (grouped) {
    body = order.map(k => <div key={k}><div className="grouplabel">{k}</div>{groups.get(k)!.map(row)}</div>);
  } else body = items.map(row);

  const sel = multi.length ? multi : [];
  const now = Date.now();
  const purge = items.filter(e => e.deletedAt && now - e.deletedAt > 30 * DAY).length;

  return (
    <section className={`col list ${config.density === 'compact' ? 'compact' : ''}`}>
      <div className="listhead">
        <div style={{ minWidth: 0 }}><h2>{title}</h2><div className="meta">{items.length} item{items.length === 1 ? '' : 's'}{purge ? ` · ${purge} older than 30 days` : ''}</div></div>
        {inTrash ? (
          items.length > 0 && <button className="btn danger sm" onClick={async () => {
            if (await confirm({ title: 'Empty Trash?', body: `${items.length} entr${items.length === 1 ? 'y' : 'ies'} will be permanently deleted. This cannot be undone (older backups may still contain ${items.length === 1 ? 'it' : 'them'}).`, confirmLabel: 'Delete permanently', danger: true })) destroy(ids);
          }}>Empty</button>
        ) : (
          <select className="select sortsel" value={sort} onChange={e => setSort(e.target.value as SortKey)} aria-label="Sort by">
            <option value="name">Name</option><option value="updated">Last changed</option><option value="created">Date added</option><option value="used">Last used</option>
          </select>
        )}
      </div>
      {sel.length > 1 && (
        <div className="bulkbar">
          <b style={{ fontWeight: 500 }}>{sel.length} selected</b><div className="spacer" />
          {inTrash ? <>
            <button className="btn ghost sm" onClick={() => restore(sel)}>Restore</button>
            <button className="btn danger sm" onClick={async () => { if (await confirm({ title: `Delete ${sel.length} entries permanently?`, body: 'This cannot be undone.', confirmLabel: 'Delete', danger: true })) destroy(sel); }}>Delete</button>
          </> : <>
            <button className="ib plain" title="Favourite" onClick={() => setFavorite(sel, !sel.every(id => data.entries.find(e => e.id === id)?.favorite))}><Icon name="star" /></button>
            <button className="ib plain" title="Move to folder" onClick={() => openModal({ kind: 'move', ids: sel })}><Icon name="move" /></button>
            <button className="ib plain" title="Move to Trash" onClick={() => trash(sel)}><Icon name="trash" /></button>
          </>}
          <button className="ib plain" title="Clear selection" onClick={clearMulti}><Icon name="x" /></button>
        </div>
      )}
      <div className="entries">{body}</div>
    </section>
  );
}
