import type { VaultData } from '../types';
import { toCSV } from './csv';
import { folderPath, live } from './vaultOps';

/** Plain-text CSV: one row per entry; the first Username/Email/Password/Website go in their own
 *  columns and every other field is appended as "Label: value" lines in an Extra column. */
export function exportCSV(d: VaultData): string {
  const rows: string[][] = [['folder', 'title', 'type', 'username', 'email', 'password', 'url', 'notes', 'extra', 'tags', 'favorite']];
  for (const e of live(d)) {
    const used = new Set<string>();
    const take = (pred: (l: string, k: string) => boolean) => {
      const f = e.fields.find(f => !used.has(f.id) && f.value && pred(f.label.toLowerCase(), f.kind));
      if (f) used.add(f.id);
      return f?.value ?? '';
    };
    const username = take(l => /user ?name|login|customer id/.test(l));
    const email = take((l, k) => k === 'email' || /e-?mail/.test(l));
    const password = take((_, k) => k === 'password');
    const url = take((_, k) => k === 'url');
    const extra = e.fields.filter(f => !used.has(f.id) && f.value).map(f => `${f.label}: ${f.value}`).join('\n');
    rows.push([folderPath(d.folders, e.folderId), e.title, e.type, username, email, password, url, e.notes, extra, e.tags.join(' '), e.favorite ? '1' : '']);
  }
  return toCSV(rows);
}

/** Full plain JSON (everything except security settings), re-importable. */
export function exportJSON(d: VaultData): string {
  return JSON.stringify({ format: 'local-vault-export', version: 1, exportedAt: new Date().toISOString(), folders: d.folders, entries: live(d) }, null, 2);
}
