import type { Entry, Field, VaultData } from '../types';
import { toCSV } from './csv';
import { folderPath, isPinLike, live } from './vaultOps';
import type { FieldKind } from '../types';

/** "Login password" must never be mistaken for a username, nor "Login URL". */
const plain = (k: FieldKind) => k === 'text' || k === 'number' || k === 'phone';

/** Plain-text CSV: one row per entry; the first Username/Email/Password/Website go in their own
 *  columns and every other field is appended as "Label: value" lines in an Extra column
 *  (continuation lines of multi-line values are indented by two spaces). */
export const CSV_HEADERS = ['folder', 'title', 'type', 'username', 'email', 'password', 'url', 'notes', 'extra', 'tags', 'favorite'];

/** Picks the fields that have a column of their own; the others are returned in `rest`. */
function split(e: Entry) {
  const used = new Set<string>();
  const take = (pred: (l: string, k: FieldKind, f: Field) => boolean) => {
    const f = e.fields.find(f => !used.has(f.id) && f.value && pred(f.label.toLowerCase(), f.kind, f));
    if (f) used.add(f.id);
    return f?.value ?? '';
  };
  const username = take((l, k) => plain(k) && /^\s*user ?name\s*$/.test(l)) || take((l, k) => plain(k) && /user ?name|login|customer id/.test(l));
  const email = take((l, k) => k === 'email' || (plain(k) && /e-?mail/.test(l)));
  // a PIN is not the password: it stays in `rest`, under its own name
  const password = take((_, k, f) => k === 'password' && !isPinLike(f));
  const url = take((_, k) => k === 'url');
  return { username, email, password, url, rest: e.fields.filter(f => !used.has(f.id) && f.value) };
}

export function exportCSV(d: VaultData): string {
  const rows: string[][] = [CSV_HEADERS];
  const titles = new Map(d.entries.map(e => [e.id, e.title]));
  for (const e of live(d)) {
    const { username, email, password, url, rest } = split(e);
    // "\" and ": " inside a label are escaped, so the importer splits label and value at the right place
    const extra = rest.map(f => `${f.label.replace(/\s+/g, ' ').trim().replace(/\\/g, '\\\\').replace(/: /g, '\\: ')}: ${(f.kind === 'link' ? titles.get(f.value) ?? '' : f.value).replace(/\n/g, '\n  ')}`).join('\n');
    rows.push([folderPath(d.folders, e.folderId), e.title, e.type, username, email, password, url, e.notes, extra, e.tags.join(', '), e.favorite ? '1' : '']);
  }
  return '\uFEFF' + toCSV(rows); // without the BOM Excel garbles every non-English letter
}

/** For other password managers: the column layout Chrome uses, which nearly all of them import, with
 *  every value exactly as stored, except that web addresses get the https:// that importers insist on. What has no column of its own goes into the note. */
export function exportManagerCSV(d: VaultData): string {
  const rows: string[][] = [['name', 'url', 'username', 'password', 'note']];
  const titles = new Map(d.entries.map(e => [e.id, e.title]));
  for (const e of live(d)) {
    const { username, email, password, url, rest } = split(e);
    const folder = folderPath(d.folders, e.folderId);
    const note = [
      e.notes,
      username && email ? `Email: ${email}` : '',
      ...rest.map(f => `${f.label}: ${f.kind === 'link' ? titles.get(f.value) ?? '' : f.value}`),
      folder && `Folder: ${folder}`,
      e.tags.length ? `Tags: ${e.tags.join(', ')}` : '',
    ].filter(Boolean).join('\n');
    rows.push([e.title, !url || url.includes('://') ? url : 'https://' + url.trim(), username || email, password, note]);
  }
  return toCSV(rows, false);
}

/** Full plain JSON (everything except security settings), re-importable. */
export function exportJSON(d: VaultData): string {
  return JSON.stringify({ format: 'local-vault-export', version: 1, exportedAt: new Date().toISOString(), folders: d.folders, entries: live(d) }, null, 2);
}
