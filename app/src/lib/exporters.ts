import type { VaultData } from '../types';
import { toCSV } from './csv';
import { folderPath, live } from './vaultOps';
import type { FieldKind } from '../types';

/** "Login password" must never be mistaken for a username, nor "Login URL". */
const plain = (k: FieldKind) => k === 'text' || k === 'number' || k === 'phone';

/** Plain-text CSV: one row per entry; the first Username/Email/Password/Website go in their own
 *  columns and every other field is appended as "Label: value" lines in an Extra column
 *  (continuation lines of multi-line values are indented by two spaces). */
export const CSV_HEADERS = ['folder', 'title', 'type', 'username', 'email', 'password', 'url', 'notes', 'extra', 'tags', 'favorite'];

export function exportCSV(d: VaultData): string {
  const rows: string[][] = [CSV_HEADERS];
  const titles = new Map(d.entries.map(e => [e.id, e.title]));
  for (const e of live(d)) {
    const used = new Set<string>();
    const take = (pred: (l: string, k: FieldKind) => boolean) => {
      const f = e.fields.find(f => !used.has(f.id) && f.value && pred(f.label.toLowerCase(), f.kind));
      if (f) used.add(f.id);
      return f?.value ?? '';
    };
    const username = take((l, k) => plain(k) && /user ?name|login|customer id/.test(l));
    const email = take((l, k) => k === 'email' || (plain(k) && /e-?mail/.test(l)));
    const password = take((_, k) => k === 'password');
    const url = take((_, k) => k === 'url');
    const extra = e.fields.filter(f => !used.has(f.id) && f.value).map(f => `${f.label}: ${(f.kind === 'link' ? titles.get(f.value) ?? '' : f.value).replace(/\n/g, '\n  ')}`).join('\n');
    rows.push([folderPath(d.folders, e.folderId), e.title, e.type, username, email, password, url, e.notes, extra, e.tags.join(', '), e.favorite ? '1' : '']);
  }
  return toCSV(rows);
}

/** Full plain JSON (everything except security settings), re-importable. */
export function exportJSON(d: VaultData): string {
  return JSON.stringify({ format: 'local-vault-export', version: 1, exportedAt: new Date().toISOString(), folders: d.folders, entries: live(d) }, null, 2);
}
