import type { Entry, Field, FieldKind, Folder, VaultData } from '../types';
import { parseCSV, unguard } from './csv';
import { CSV_HEADERS } from './exporters';
import { isSecretKind, TEMPLATES } from './templates';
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

/** Source name for CSV files written by this app's own exportCSV. */
const OWN = 'Vesper Vault';

const ALIASES: [Role, RegExp][] = [
  ['title', /^(name|title|login_name|account|item name)$/i],
  ['url', /^(url|website|login_uri|uri|web site|hostname|login url)$/i],
  ['username', /^(username|user ?name|login_username|login name|login|user)$/i],
  ['email', /^(email|e-mail|email address)$/i],
  ['password', /^(password|login_password|pass)$/i],
  ['notes', /^(notes?|extra|comments?)$/i],
  ['folder', /^(folder|grouping|group|category|vault|collection)$/i],
  ['favorite', /^(fav|favorite|favourite)$/i],
];

export function detectSource(headers: string[]): string {
  const h = headers.map(x => x.toLowerCase().trim()).join(',');
  if (h === CSV_HEADERS.join(',')) return OWN;
  if (h.includes('login_uri') && h.includes('login_password')) return 'Bitwarden';
  if (h.startsWith('url,username,password,totp,extra,name,grouping')) return 'LastPass';
  if (h.startsWith('name,url,username,password')) return 'Chrome / Edge';
  if (h.startsWith('url,username,password,httprealm')) return 'Firefox';
  if (h.includes('title') && (h.includes('website') || h.includes('otpauth')) && h.includes('password')) return '1Password';
  if (h.includes('group') && h.includes('title') && h.includes('password')) return 'KeePass / KeePassXC';
  return 'CSV';
}

export function guessRole(header: string): Role {
  const t = header.trim();
  for (const [role, re] of ALIASES) if (re.test(t)) return role;
  return /^(type|reprompt|login_totp|totp|httprealm|formactionorigin|guid|timecreated|timelastused|timepasswordchanged|id|icon|last modified|created|archived)$/i.test(t) ? 'ignore' : 'field';
}

export function parseImport(text: string): ParsedImport {
  let all = parseCSV(text);
  // spreadsheets in many regions save "CSV" with semicolons or tabs
  for (const d of [';', '\t']) if (all[0]?.length === 1) all = parseCSV(text, d);
  if (all.length < 1) throw new Error('The file is empty');
  const headers = all[0].map(h => h.trim());
  if (headers.length < 2) throw new Error('This does not look like a CSV export');
  const source = detectSource(headers);
  let rows = all.slice(1);
  // "name, url, password" style: the space after each comma is layout, not part of the values
  if (all[0].slice(1).every(h => h.startsWith(' '))) rows = rows.map(r => r.map(c => c.trim()));
  // the title keeps its guard: it is only a label, and stays safe if exported elsewhere
  if (source === OWN) rows = rows.map(r => r.map((c, i) => (headers[i]?.toLowerCase() === 'title' ? c : unguard(c))));
  const mapping = headers.map(header => ({ header, role: guessRole(header) }));
  // only one column may be the title / password etc.
  const seen = new Set<Role>();
  for (const m of mapping) {
    if (m.role !== 'field' && m.role !== 'ignore') {
      if (seen.has(m.role)) m.role = 'field';
      seen.add(m.role);
    }
  }
  return { source, headers, rows, mapping };
}

const TEMPLATE_KINDS = new Map(TEMPLATES.flatMap(t => t.fields.map(([label, kind]) => [label.toLowerCase(), kind] as const)));

/** Best guess for an extra field; anything that sounds secret stays masked. */
function guessKind(label: string, value: string): FieldKind {
  const known = TEMPLATE_KINDS.get(label.toLowerCase());
  if (value.includes('\n') && !(known && isSecretKind(known))) return 'multiline'; // a one-line box would flatten it
  if (known === 'date' && !/^\d{4}-\d\d-\d\d$/.test(value.trim())) return 'text'; // the date box would look empty
  return known ?? (/(password|passphrase)$/i.test(label) ? 'password' : /pass|\bm?pin\b|secret|cv[vc]|seed|private|token|answer|\bkey\b|otp/i.test(label) ? 'hidden' : 'text');
}

/** Splits the "Label: value" lines that exportCSV writes. Lines that do not fit stay with the value above. */
function splitExtra(text: string): { label: string; value: string }[] {
  const out: { label: string; value: string }[] = [];
  for (const line of text.split('\n')) {
    // the label ends at the first ": " not escaped as "\: " (exports before the escaping have no "\:")
    const cont = line.startsWith('  ') && out.length;
    const m = cont ? null : line.match(/^((?:[^\\]|\\.)*?): (.*)$/s);
    // an older export with a label ending in "\" has "\: " there: fall back to the first plain ": "
    const old = cont || m ? null : line.match(/^(.*?): (.*)$/s);
    if (m) out.push({ label: m[1].replace(/\\(\\|: )/g, '$1'), value: m[2] });
    else if (old) out.push({ label: old[1], value: old[2] });
    else if (out.length) out[out.length - 1].value += '\n' + line.replace(/^ {2}/, '');
    else out.push({ label: 'Extra', value: line });
  }
  return out;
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
    for (const name of path.split(p.source === OWN ? ' / ' : /[/\\]/).map(s => s.trim()).filter(Boolean)) {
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
  const own = p.source === OWN;
  const col = (row: string[], name: string) => (own ? (row[CSV_HEADERS.indexOf(name)] ?? '').trim() : '');
  const entries: Entry[] = p.rows.map(row => {
    const fields: Field[] = [];
    let title = '', notes = '', folderId = targetFolder, favorite = false;
    const add = (label: string, value: string, kind: FieldKind) => { if (value.trim()) fields.push({ id: uid(), label, value, kind }); };
    p.mapping.forEach((m, i) => {
      const raw = row[i] ?? '';
      const v = raw.trim();
      switch (m.role) {
        case 'title': if (!title) title = v; else add(m.header, v, 'text'); break;
        // kept exactly, like passwords: spaces can be part of a login
        case 'username': add('Username', raw, 'text'); break;
        case 'email': add('Email', raw, 'email'); break;
        case 'password': add('Password', raw, 'password'); break;
        case 'url':
          if (p.source === 'LastPass' && v === 'http://sn') break; // how LastPass marks a secure note
          // Bitwarden joins several addresses with commas
          for (const u of p.source === 'Bitwarden' ? v.split(/,(?=[a-z][a-z0-9+.-]*:\/\/)/i) : [v]) add('Website', u, 'url');
          break;
        case 'notes': if (v) notes = notes ? `${notes}\n${raw}` : raw; break;
        case 'folder': if (v) folderId = findOrMake(v); break;
        case 'favorite': favorite = /^(1|true|yes|y)$/i.test(v); break;
        case 'field':
          if (own && m.header === 'tags') break;
          if (own && m.header === 'extra') { if (v) for (const x of splitExtra(raw)) add(x.label, x.value, guessKind(x.label, x.value)); }
          else add(m.header || `Column ${i + 1}`, raw, guessKind(m.header, raw));
          break;
      }
    });
    // an unquoted comma in the source file pushes the rest of the value past the last header
    for (let i = p.mapping.length; i < row.length; i++) add(`Column ${i + 1}`, row[i], 'text');
    const named = !!title;
    if (!title) title = hostTitle(fields.find(f => f.kind === 'url')?.value ?? '') || fields.find(f => f.label === 'Username')?.value || 'Imported item';
    return {
      id: uid(), folderId, title, type: col(row, 'type') || (fields.some(f => f.kind === 'password') ? 'Login' : 'Secure note'), fields, notes,
      tags: [...new Set(['imported', ...col(row, 'tags').split(',').map(t => t.trim()).filter(Boolean)])], favorite, attachments: [], history: [], createdAt: now, updatedAt: now, passwordChangedAt: now, named,
    };
  }).filter(e => e.named || e.fields.length || e.notes).map(({ named: _, ...e }) => e);
  return { entries, folders: newFolders };
}
