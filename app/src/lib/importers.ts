import type { Entry, Field, FieldKind, Folder, VaultData } from '../types';
import { parseCSV } from './csv';
import { uid } from './random';
import { FOLDER_COLORS } from './defaults';

/** What each column of the CSV means. */
export type Role = 'ignore' | 'title' | 'username' | 'email' | 'password' | 'url' | 'notes' | 'folder' | 'favorite' | 'field';

export interface Mapping { header: string; role: Role }

export interface ParsedImport {
  source: string;
  headers: string[];
  rows: string[][];
  mapping: Mapping[];
}

const ALIASES: [Role, RegExp][] = [
  ['title', /^(name|title|login_name|account|item name)$/i],
  ['url', /^(url|website|login_uri|uri|web site|hostname|login url)$/i],
  ['username', /^(username|user ?name|login_username|login|user)$/i],
  ['email', /^(email|e-mail|email address)$/i],
  ['password', /^(password|login_password|pass)$/i],
  ['notes', /^(notes?|extra|comments?)$/i],
  ['folder', /^(folder|grouping|group|category|vault|collection)$/i],
  ['favorite', /^(fav|favorite|favourite)$/i],
];

export function detectSource(headers: string[]): string {
  const h = headers.map(x => x.toLowerCase().trim()).join(',');
  if (h.includes('login_uri') && h.includes('login_password')) return 'Bitwarden';
  if (h.startsWith('url,username,password,totp,extra,name,grouping')) return 'LastPass';
  if (h.startsWith('name,url,username,password')) return 'Chrome / Edge';
  if (h.startsWith('url,username,password,httprealm')) return 'Firefox';
  if (h.includes('title') && h.includes('website') && h.includes('password')) return '1Password';
  if (h.includes('group') && h.includes('title') && h.includes('password')) return 'KeePass / KeePassXC';
  return 'CSV';
}

export function guessRole(header: string): Role {
  const t = header.trim();
  for (const [role, re] of ALIASES) if (re.test(t)) return role;
  return /^(type|reprompt|login_totp|totp|httprealm|formactionorigin|guid|timecreated|timelastused|timepasswordchanged|id|icon|last modified|created)$/i.test(t) ? 'ignore' : 'field';
}

export function parseImport(text: string): ParsedImport {
  const all = parseCSV(text);
  if (all.length < 1) throw new Error('The file is empty');
  const headers = all[0].map(h => h.trim());
  if (headers.length < 2) throw new Error('This does not look like a CSV export');
  const rows = all.slice(1);
  const mapping = headers.map(header => ({ header, role: guessRole(header) }));
  // only one column may be the title / password etc.
  const seen = new Set<Role>();
  for (const m of mapping) {
    if (m.role !== 'field' && m.role !== 'ignore') {
      if (seen.has(m.role)) m.role = 'field';
      seen.add(m.role);
    }
  }
  return { source: detectSource(headers), headers, rows, mapping };
}

const hostTitle = (url: string) => {
  try { return new URL(url.includes('://') ? url : 'https://' + url).hostname.replace(/^www\./, ''); } catch { return url; }
};

/** Converts rows into entries. Folder column values like "Banks/SBI" create nested folders. */
export function buildEntries(p: ParsedImport, data: VaultData, targetFolder: string | null): { entries: Entry[]; folders: Folder[] } {
  const folders = [...data.folders];
  const newFolders: Folder[] = [];
  const findOrMake = (path: string): string | null => {
    let parent = targetFolder;
    for (const name of path.split(/[/\\]/).map(s => s.trim()).filter(Boolean)) {
      let f = folders.find(x => x.parentId === parent && x.name.toLowerCase() === name.toLowerCase());
      if (!f) {
        f = { id: uid(), name, parentId: parent, color: FOLDER_COLORS[folders.length % FOLDER_COLORS.length], order: folders.length };
        folders.push(f);
        newFolders.push(f);
      }
      parent = f.id;
    }
    return parent;
  };
  const now = Date.now();
  const entries: Entry[] = p.rows.map(row => {
    const fields: Field[] = [];
    let title = '', notes = '', folderId = targetFolder, favorite = false;
    const add = (label: string, value: string, kind: FieldKind) => { if (value.trim()) fields.push({ id: uid(), label, value, kind }); };
    p.mapping.forEach((m, i) => {
      const v = (row[i] ?? '').trim();
      switch (m.role) {
        case 'title': title = v; break;
        case 'username': add('Username', v, 'text'); break;
        case 'email': add('Email', v, 'email'); break;
        case 'password': add('Password', v, 'password'); break;
        case 'url': add('Website', v, 'url'); break;
        case 'notes': notes = v; break;
        case 'folder': if (v) folderId = findOrMake(v); break;
        case 'favorite': favorite = /^(1|true|yes|y)$/i.test(v); break;
        case 'field': add(m.header, v, 'text'); break;
      }
    });
    if (!title) title = hostTitle(fields.find(f => f.kind === 'url')?.value ?? '') || fields.find(f => f.label === 'Username')?.value || 'Imported item';
    return {
      id: uid(), folderId, title, type: fields.some(f => f.kind === 'password') ? 'Login' : 'Secure note', fields, notes,
      tags: ['imported'], favorite, attachments: [], history: [], createdAt: now, updatedAt: now, passwordChangedAt: now,
    };
  }).filter(e => e.fields.length || e.notes);
  return { entries, folders: newFolders };
}
