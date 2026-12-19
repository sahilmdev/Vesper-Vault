import { describe, expect, it } from 'vitest';
import { charsets, passphrase, randomPassword } from './generator';
import { DEFAULT_GENERATOR, mergeConfig } from './defaults';
import { randomInt } from './random';
import { parseCSV, toCSV } from './csv';
import { buildEntries, parseImport } from './importers';
import { exportCSV, exportJSON, exportManagerCSV } from './exporters';
import { renderMarkdown } from './markdown';
import { clearStrengthCache, strength } from './strength';
import { canMoveFolder, childFolders, descendantIds, folderPath, health, matches, normalize, subtitle, withHistory, isPinLike, DAY } from './vaultOps';
import type { Entry, Field, FieldKind, Folder, VaultData } from '../types';

const G = DEFAULT_GENERATOR;
let seq = 0;
const f = (label: string, value: string, kind: FieldKind = 'text'): Field => ({ id: 'f' + seq++, label, value, kind });
const ent = (p: Partial<Entry> = {}): Entry => ({
  id: 'e' + seq++, folderId: null, title: 'T', type: 'Login', fields: [], notes: '', tags: [], favorite: false,
  attachments: [], history: [], createdAt: 1000, updatedAt: 1000, ...p,
});
const fold = (id: string, parentId: string | null, name = id): Folder => ({ id, name, parentId, color: '#fff', order: 0 });
const vault = (entries: Entry[] = [], folders: Folder[] = []): VaultData => ({ version: 1, createdAt: 0, folders, entries, settings: {}, audit: [] });
const imp = (csv: string, d = vault(), target: string | null = null) => buildEntries(parseImport(csv), d, target);
const val = (e: Entry, label: string) => e.fields.find(x => x.label === label)?.value;
const ms = (fn: () => void) => { const t = performance.now(); fn(); return performance.now() - t; };

/** Small seeded PRNG so a failing random case can be reproduced. */
function rng(seed: number) {
  const next = () => { seed = (seed + 0x6d2b79f5) | 0; let t = Math.imul(seed ^ (seed >>> 15), 1 | seed); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
  const int = (n: number) => Math.floor(next() * n);
  const PIECES = ['"', '""', ',', ';', '\n', '\r\n', '\r', '\t', "'", '=', '+', '-', '@', ' ', 'a', 'Z', '9', ': ', '/', '\\', 'é', 'e\u0301', '日本', '🔐', '\u200b', '\uFEFF', '<b>', '__proto__', '\u0000', '\ud83d'];
  return { int, text: (max = 8) => Array.from({ length: int(max + 1) }, () => PIECES[int(PIECES.length)]).join('') };
}

describe('stress: csv parser', () => {
  it('a stray quote inside an unquoted cell does not swallow later rows', () => {
    const rows = parseCSV('name,password\na,pa"ss\nb,second\nc,third\n');
    expect(rows).toEqual([['name', 'password'], ['a', 'pa"ss'], ['b', 'second'], ['c', 'third']]);
  });
  it('whitespace around a quoted cell is not part of the value', () => {
    expect(parseCSV('a, "x, y" ,b')).toEqual([['a', 'x, y', 'b']]);
  });
  it('seeded random cells survive a write and parse', () => {
    const r = rng(11);
    for (let i = 0; i < 1500; i++) {
      const rows = Array.from({ length: 1 + r.int(4) }, () => ['k', ...Array.from({ length: 1 + r.int(4) }, () => r.text())]);
      const back = parseCSV(toCSV(rows));
      const unguard = (s: string) => s.replace(/^'(?='*[=+\-@\t\r])/, '');
      expect(back.map(x => x.map(unguard)), `case ${i}`).toEqual(rows);
    }
  });
  it('20,000 rows parse quickly', () => {
    const text = 'name,url,username,password\n' + '"a ""q""",https://x.test,user,"p,w"\n'.repeat(20000);
    let n = 0;
    expect(ms(() => { n = parseCSV(text).length; })).toBeLessThan(2000);
    expect(n).toBe(20001);
  });
});

describe('stress: csv import', () => {
  it('keeps leading and trailing spaces in passwords', () => {
    expect(val(imp('name,url,username,password\nx,https://a.test,me,"  pw with edges  "\n').entries[0], 'Password')).toBe('  pw with edges  ');
  });
  it('still trims padding when the file puts a space after every comma', () => {
    expect(val(imp('name, url, username, password\nx, https://a.test, me, FakePw1\n').entries[0], 'Password')).toBe('FakePw1');
  });
  it('a row with more cells than the header keeps the overflow', () => {
    const e = imp('name,url,username,password\nx,https://a.test,me,pa,ss\n').entries[0];
    expect(e.fields.map(x => x.value)).toContain('ss');
  });
  it('a row with only a title is not dropped', () => {
    expect(imp('name,url,username,password\nLocker at gym,,,\n').entries.map(e => e.title)).toEqual(['Locker at gym']);
  });
  it('multi-line extra columns become long text, so editing cannot flatten them', () => {
    expect(imp('name,password,Backup codes\nx,p,"111\n222"\n').entries[0].fields.find(x => x.label === 'Backup codes')).toMatchObject({ kind: 'multiline', value: '111\n222' });
  });
  it('a column without a header still gets a usable label', () => {
    const e = imp('name,,password\nx,orphan,p\n').entries[0];
    expect(e.fields.find(x => x.value === 'orphan')!.label).toBe('Column 2');
  });
  for (const [n, d] of [['semicolon', ';'], ['tab', '\t']]) it(`reads ${n}-separated files`, () => {
    const e = imp(`name${d}url${d}username${d}password\nx${d}https://a.test${d}me${d}a,b\n`).entries[0];
    expect(val(e, 'Password')).toBe('a,b');
    expect(val(e, 'Username')).toBe('me');
  });
  it('KeePass 2 headers map to the right roles', () => {
    const e = imp('"Account","Login Name","Password","Web Site","Comments"\n"x","me","p","https://a.test","n"\n').entries[0];
    expect(e).toMatchObject({ title: 'x', notes: 'n' });
    expect(e.fields.map(x => x.label)).toEqual(['Username', 'Password', 'Website']);
  });
  it('repeated folders are created once and hostile paths are harmless', () => {
    const { entries, folders } = imp('folder,name,password\nA/B,1,p\na/b,2,p\n///,3,p\n__proto__/constructor,4,p\n');
    expect(folders.map(x => x.name)).toEqual(['A', 'B', '__proto__', 'constructor']);
    expect(entries[0].folderId).toBe(entries[1].folderId);
    expect(entries[2].folderId).toBeNull();
  });
});

describe('stress: csv export', () => {
  const cell = (e: Entry, col: string, d = vault([e])) => { const [h, r] = parseCSV(exportCSV(d)); return r[h.indexOf(col)]; };
  const roundTrip = (d: VaultData) => imp(exportCSV(d));

  for (const p of ['=abc', '+abc', '-abc', '@abc', "'=abc", "''=abc", "'plain", '\tabc']) it(`password ${JSON.stringify(p)} survives export and re-import`, () => {
    expect(val(roundTrip(vault([ent({ fields: [f('Password', p, 'password')] })])).entries[0], 'Password')).toBe(p);
  });
  it('our own file with an extra cell in a row still imports', () => {
    const csv = exportCSV(vault([ent({ fields: [f('Password', 'p', 'password')] })])).trimEnd() + ',stray\r\n';
    expect(imp(csv).entries[0].fields.map(x => x.value)).toEqual(['p', 'stray']);
  });
  it('does not strip an apostrophe from another app\'s export', () => {
    expect(val(imp("name,url,username,password\nx,u,me,'=abc\n").entries[0], 'Password')).toBe("'=abc");
  });
  it('a password labelled "Login password" goes in the password column', () => {
    const e = ent({ fields: [f('Login password', 'Secret-1', 'password'), f('Username', 'bob')] });
    expect([cell(e, 'username'), cell(e, 'password')]).toEqual(['bob', 'Secret-1']);
  });
  it('"Email password" and "Login URL" go in their own columns', () => {
    const e = ent({ fields: [f('Email password', 'Secret-2', 'password'), f('Login URL', 'https://a.test', 'url')] });
    expect([cell(e, 'username'), cell(e, 'email'), cell(e, 'password'), cell(e, 'url')]).toEqual(['', '', 'Secret-2', 'https://a.test']);
  });
  it('links are written as the linked title, not an internal id', () => {
    const t = ent({ title: 'Recovery mail' });
    const e = ent({ fields: [f('Related', t.id, 'link')] });
    expect(cell(e, 'extra', vault([e, t]))).toBe('Related: Recovery mail');
  });
  it('re-import restores type, tags and separate extra fields, keeping secrets secret', () => {
    const e = ent({ title: 'Bank', type: 'Card', tags: ['money', 'home'], fields: [f('PIN', '4821', 'password'), f('CVV', '987', 'hidden'), f('Address', 'line 1\nline 2', 'multiline')] });
    const b = roundTrip(vault([e])).entries[0];
    expect(b.type).toBe('Card');
    expect(b.tags).toEqual(expect.arrayContaining(['money', 'home']));
    expect(b.fields.find(x => x.label === 'CVV')).toMatchObject({ value: '987', kind: 'hidden' });
    expect(val(b, 'Address')).toBe('line 1\nline 2');
    expect(b.fields.map(x => x.label)).not.toContain('tags');
  });
  it('a slash in a folder name does not split the folder', () => {
    const d = vault([ent({ folderId: 'b', fields: [f('Username', 'u')] })], [fold('a', null, 'Music'), fold('b', 'a', 'AC/DC')]);
    expect(roundTrip(d).folders.map(x => x.name)).toEqual(['Music', 'AC/DC']);
  });
  it('seeded random entries: no password, username or note is altered', () => {
    const r = rng(22);
    for (let i = 0; i < 500; i++) {
      const p = r.text() + 'x', n = 'n' + r.text(20) + 'n', u = 'u' + r.text() + 'u';
      const b = roundTrip(vault([ent({ title: 't' + i, notes: n, fields: [f('Username', u), f('Password', p, 'password')] })])).entries[0];
      expect([val(b, 'Password'), b.notes, val(b, 'Username')], `case ${i}`).toEqual([p, n, u]);
    }
  });
});

describe('stress: normalize', () => {
  const KINDS: FieldKind[] = ['text', 'password', 'hidden', 'email', 'url', 'phone', 'number', 'date', 'multiline', 'link'];
  it('seeded random vaults are unchanged by export JSON + normalize', () => {
    const r = rng(33);
    for (let i = 0; i < 100; i++) {
      const folders = Array.from({ length: r.int(6) }, (_, k) => ({ ...fold('d' + k, k ? (r.int(2) ? 'd' + r.int(k) : null) : null, r.text()), order: k }));
      const entries = Array.from({ length: 1 + r.int(5) }, () => ent({
        title: r.text(), notes: r.text(30), favorite: !!r.int(2), folderId: folders.length ? folders[r.int(folders.length)].id : null,
        tags: [r.text()], fields: KINDS.map(k => f(r.text(), r.text(), k)), icon: 'data:image/png;base64,AAAA', lastUsedAt: 5, passwordChangedAt: 6, expiresAt: 7,
        attachments: [{ id: 'a' + seq++, name: r.text(), size: 3, mime: 'x/y', data: 'QUJD', addedAt: 9 }],
        history: [{ at: 3, title: r.text(), notes: r.text(), fields: [f('p', r.text(), 'password')] }],
      }));
      const j = JSON.parse(exportJSON(vault(entries, folders)));
      const n = normalize(j);
      expect(JSON.parse(JSON.stringify({ folders: n.folders, entries: n.entries })), `case ${i}`).toEqual({ folders: j.folders, entries: j.entries });
    }
  });
  it('entries sharing an id get separate ids (editing one would overwrite both)', () => {
    const n = normalize({ entries: [{ id: 'x', title: 'a' }, { id: 'x', title: 'b' }] });
    expect(n.entries.map(e => e.title)).toEqual(['a', 'b']);
    expect(n.entries[0].id).toBe('x');
    expect(n.entries[1].id).not.toBe('x');
  });
  it('fields sharing an id are all exported', () => {
    const n = normalize({ entries: [{ title: 'a', fields: [{ id: '1', label: 'Username', value: 'bob' }, { id: '1', label: 'Hint', value: 'kept' }] }] });
    expect(exportCSV(n)).toContain('kept');
  });
  it('cyclic and orphan folders stay reachable from the top level', () => {
    const n = normalize({ folders: [fold('a', 'b'), fold('b', 'a'), fold('self', 'self'), fold('lost', 'gone'), fold('kid', 'b')], entries: [] });
    const seen = new Set<string>();
    const walk = (p: string | null) => childFolders(n.folders, p).forEach(x => { seen.add(x.id); walk(x.id); });
    walk(null);
    expect([...seen].sort()).toEqual(['a', 'b', 'kid', 'lost', 'self']);
  });
  it('numeric ids still link folders and entries', () => {
    const n = normalize({ folders: [{ id: 1, name: 'A' }, { id: 2, name: 'B', parentId: 1 }], entries: [{ folderId: 2 }] });
    expect(folderPath(n.folders, n.entries[0].folderId)).toBe('A / B');
  });
  it('an entry in a missing folder becomes unfiled', () => {
    expect(normalize({ entries: [{ folderId: 'gone' }] }).entries[0].folderId).toBeNull();
  });
  it('bad dates cannot crash the editor, and trashed stays trashed', () => {
    const e = normalize({ entries: [{ expiresAt: 'soon', createdAt: {}, updatedAt: 1e300, deletedAt: 'yes' }] }).entries[0];
    expect(e.expiresAt).toBeUndefined();
    for (const t of [e.createdAt, e.updatedAt, e.deletedAt!]) expect(() => new Date(t).toISOString()).not.toThrow();
  });
  it('wrong types never throw and never reach the UI as objects', () => {
    const evil = JSON.parse('{"toString":1,"valueOf":2}');
    const n = normalize({ settings: 'x', folders: [{ id: evil, name: evil, color: evil, order: 'z' }], entries: [{ id: evil, title: evil, type: evil, notes: evil, tags: [evil], fields: [{ label: evil, value: evil, kind: evil }], history: [{ at: evil, fields: [{ value: evil }] }] }] });
    const e = n.entries[0];
    for (const v of [e.id, e.title, e.type, e.notes, e.tags[0], e.fields[0].label, e.fields[0].value, n.folders[0].name, n.folders[0].color]) expect(typeof v).toBe('string');
    expect(e.fields[0].kind).toBe('text');
    expect(n.settings).toEqual({});
    expect(Number.isFinite(n.folders[0].order)).toBe(true);
  });
});

describe('stress: generator', () => {
  it('a blank length falls back to the default, not the 4-character minimum', () => {
    for (const length of [null, '', undefined, [], false]) expect(randomPassword({ ...G, length: length as any })).toHaveLength(24);
  });
  it('every option combination yields only allowed characters and every enabled class', () => {
    for (let m = 1; m < 32; m++) {
      const o = { ...G, upper: !!(m & 1), lower: !!(m & 2), digits: !!(m & 4), symbols: !!(m & 8), avoidAmbiguous: !!(m & 16), length: 4 };
      const sets = charsets(o);
      for (let i = 0; i < 20; i++) {
        const p = randomPassword(o);
        for (const s of sets) expect([...p].some(c => s.includes(c))).toBe(true);
        if (sets.length) expect([...p].every(c => sets.join('').includes(c))).toBe(true);
      }
    }
  });
  it('randomInt is uniform (chi-square) for a range that does not divide 2^32', () => {
    const k = 85, n = 85000, c = new Array(k).fill(0);
    for (let i = 0; i < n; i++) c[randomInt(k)]++;
    // df = 84; 160 is far beyond the 1-in-100,000 tail
    expect(c.reduce((a, x) => a + (x - n / k) ** 2 / (n / k), 0)).toBeLessThan(160);
  });
  it('required classes are not stuck in fixed positions', () => {
    const at = [0, 0, 0, 0];
    for (let i = 0; i < 4000; i++) at[randomPassword({ ...G, length: 4 }).search(/\d/)]++;
    for (const n of at) expect(n).toBeGreaterThan(800);
  });
  it('passphrase keeps odd separators verbatim', () => {
    expect(passphrase({ ...G, words: 3, separator: '$&🔐', addNumber: false }).split('$&🔐')).toHaveLength(3);
  });
});

describe('stress: markdown', () => {
  it('asterisks inside code are shown, not eaten', () => {
    expect(renderMarkdown('pin `a*b*c **d**`')).toBe('<p>pin <code>a*b*c **d**</code></p>');
  });
  it('code cannot overlap other formatting into broken HTML', () => {
    expect(renderMarkdown('**a `b** c`')).toBe('<p>**a <code>b** c</code></p>');
  });
  for (const s of ['[', '[x](', '**a', '*a', '`', '`a', '> ', '# ', '1. ', ' ', '&', '[[](']) it(`stays fast on repeated ${JSON.stringify(s)}`, () => {
    expect(ms(() => renderMarkdown(s.repeat(Math.ceil(120000 / s.length))))).toBeLessThan(1500);
  });
  it('seeded random input never emits an unexpected tag or attribute', () => {
    const r = rng(44);
    const bits = ['<', '>', '"', "'", '&', '&lt;', '&#60;', '`', '*', '**', '[', '](', ')', 'javascript:', 'onerror=', '<script>', '<img src=x ', '\n', '\r', '- ', '1. ', '# ', '> ', 'a', ' ', '\u0000', '$1', '$&', '$`'];
    for (let i = 0; i < 4000; i++) {
      const h = renderMarkdown(Array.from({ length: r.int(25) }, () => bits[r.int(bits.length)]).join(''));
      expect(h.replace(/<\/?(p|h4|h5|h6|ul|ol|li|blockquote|strong|em|code|span|div)( class="md-(link|gap)")?>/g, ''), `case ${i}`).not.toMatch(/[<>"']/);
    }
  });
});

describe('stress: search and list text', () => {
  it('the list subtitle never shows a password', () => {
    expect(subtitle(ent({ fields: [f('Login', 'Hunter-Secret', 'password')] }))).toBe('Login');
  });
  it('a short hidden value is not fully revealed by "ending"', () => {
    expect(subtitle(ent({ type: 'Card', fields: [f('Account', '9876', 'hidden')] }))).not.toContain('9876');
  });
  it('a link to another entry is not searched by its internal id', () => {
    expect(matches(ent({ title: 'Mail', fields: [f('Related', 'cafe1234beef', 'link')] }), 'cafe', [], false)).toBe(false);
  });
  it('accents match however they were typed', () => {
    expect(matches(ent({ title: 'Cafe\u0301' }), 'caf\u00e9', [], false)).toBe(true);
  });
  it('odd searches are treated literally', () => {
    const e = ent({ title: 'a.b (c) [d] \\ 🔐' });
    for (const q of ['(', '[', '\\', '🔐', 'a.b']) expect(matches(e, q, [], false)).toBe(true);
    for (const q of ['a?b', '.*', '__proto__']) expect(matches(e, q, [], false)).toBe(false);
  });
});

describe('stress: history and health', () => {
  it('adding an empty password field does not make an old password look new', () => {
    const e = ent({ passwordChangedAt: 5, fields: [f('Password', 'a', 'password')] });
    expect(withHistory(e, { ...e, fields: [...e.fields, f('PIN', '', 'password')] }).passwordChangedAt).toBe(5);
    expect(withHistory(e, { ...e, fields: [{ ...e.fields[0], value: 'b' }] }).passwordChangedAt).toBeGreaterThan(5);
  });
  it('age and expiry boundaries', () => {
    const now = 1e12;
    const at = (d: number) => health(vault([ent({ passwordChangedAt: now - d, fields: [f('Password', 'k7#Rq!vZ2m@Lp9$wX4', 'password')] })]), now).old.length;
    expect([at(365 * DAY), at(365 * DAY + 1)]).toEqual([0, 1]);
    const exp = (t: number) => health(vault([ent({ expiresAt: t })]), now).expiring.length;
    expect([exp(now + 30 * DAY), exp(now + 30 * DAY - 1), exp(now - 1)]).toEqual([0, 1, 1]);
  });
  it('5,000 entries: repeat health checks and searches are quick', () => {
    const folders = Array.from({ length: 300 }, (_, i) => fold('d' + i, i % 10 ? 'd' + (i - 1) : null));
    const d = vault(Array.from({ length: 5000 }, (_, i) => ent({ title: 'Site ' + i, folderId: 'd' + (i % 300), fields: [f('Username', 'u' + i), f('Password', (i + 20000).toString(26).replace(/\d/g, c => 'qrstuvwxyz'[+c]), 'password')] })), folders);
    const first = ms(() => health(d));
    const again = ms(() => health(d));
    const search = ms(() => d.entries.filter(e => matches(e, 'site 49', d.folders, false)));
    const norm = ms(() => normalize(d));
    expect(first).toBeLessThan(60000);
    expect(again).toBeLessThan(500);
    expect(search).toBeLessThan(1000);
    expect(norm).toBeLessThan(1000);
  }, 90000);
  it('strength judges long input by its first 64 characters, so cost is bounded', () => {
    for (const p of ['\ud83d\udd10'.repeat(5000), '12/31/1999'.repeat(1000), '\u0000'.repeat(1000)]) expect(strength(p)).toEqual(strength(p.slice(0, 64)));
  }, 60000);
  it('deep folder chains: descendants, paths and move checks terminate', () => {
    const chain = Array.from({ length: 2000 }, (_, i) => fold('c' + i, i ? 'c' + (i - 1) : null)).reverse();
    expect(ms(() => { expect(descendantIds(chain, 'c0').size).toBe(2000); expect(canMoveFolder(chain, 'c0', 'c1999')).toBe(false); folderPath(chain, 'c1999'); })).toBeLessThan(2000);
  });
});

describe('stress: config', () => {
  it('a damaged recent-vaults list cannot crash startup', () => {
    for (const x of ['C:/x.vault', { length: 2 }, 5]) expect(mergeConfig({ recentVaults: x } as any).recentVaults ?? []).toEqual([]);
    expect(mergeConfig({ recentVaults: ['a', null, 3, 'b'] } as any).recentVaults).toEqual(['a', 'b']);
  });
});

describe('stress: strength cache', () => {
  it('clearing the strength cache keeps scores the same', () => {
    const before = strength('summer2014');
    clearStrengthCache();
    expect(strength('summer2014')).toEqual(before);
  });
});

describe('strength: disguised dictionary words', () => {
  it.each(['f007b411!2024', '311z4b37h!2024', '$471$f4c710n!2024', '$@7!$f4c7!0n!2024'])('%s is still weak', p => {
    expect(strength(p).score).toBeLessThanOrEqual(1);
  });
});

describe('csv for another password manager', () => {
  const row = (e: Entry) => parseCSV(exportManagerCSV(vault([e])))[1];
  it('writes every password exactly as stored, and reads it back', () => {
    for (const p of ['=abc', '+abc', '-abc', '@abc', "'=abc", "'plain", '\tabc', ' sp ', 'a"b,c', '"q"', 'l1\nl2']) {
      const d = vault([ent({ fields: [f('Password', p, 'password')] })]);
      expect(row(d.entries[0])[3]).toBe(p);
      expect(val(imp(exportManagerCSV(d)).entries[0], 'Password')).toBe(p);
    }
  });
  it('keeps fields without a column in the note', () => {
    const r = row(ent({ title: 'T', notes: 'hi', tags: ['x'], fields: [f('Username', 'u'), f('Email', 'e@x.test', 'email'), f('Password', 'p', 'password'), f('PIN', '1234', 'password')] }));
    expect(r).toEqual(['T', '', 'u', 'p', 'hi\nEmail: e@x.test\nPIN: 1234\nTags: x']);
  });
  it('uses the email when there is no username, and leaves out the Trash', () => {
    expect(row(ent({ fields: [f('Email', 'e@x.test', 'email')] }))[2]).toBe('e@x.test');
    expect(parseCSV(exportManagerCSV(vault([ent({ deletedAt: 5 })])))).toHaveLength(1);
  });
});

describe('round 3: exports', () => {
  const row = (e: Entry) => parseCSV(exportManagerCSV(vault([e])))[1];
  const own = (e: Entry) => imp(exportCSV(vault([e]))).entries[0];
  const bank = () => ent({ fields: [f('Customer ID', 'c1'), f('Username', 'bob'), f('MPIN', '4821', 'password'), f('Password', 'Real-Pw-1', 'password')] });

  it('a PIN above the password never takes the password column', () => {
    expect(row(bank())[3]).toBe('Real-Pw-1');
    expect(row(bank())[4]).toContain('MPIN: 4821');
    expect([val(own(bank()), 'Password'), val(own(bank()), 'MPIN')]).toEqual(['Real-Pw-1', '4821']);
  });
  it('a PIN on its own keeps its name', () => {
    const e = ent({ type: 'Card', fields: [f('PIN', '4821', 'password')] });
    expect(own(e).fields).toMatchObject([{ label: 'PIN', value: '4821', kind: 'password' }]);
    expect(row(e).slice(3)).toEqual(['', 'PIN: 4821']);
  });
  it('a field named Username wins over a similar one above it', () => {
    expect(row(bank())[2]).toBe('bob');
  });
  it('an address without https:// is completed for other managers, which reject it otherwise', () => {
    const url = (v: string) => row(ent({ fields: [f('Website', v, 'url')] }))[1];
    expect(['example.com', 'localhost:8080', 'http://a.test', 'android://x@com.app/'].map(url)).toEqual(['https://example.com', 'https://localhost:8080', 'http://a.test', 'android://x@com.app/']);
  });
  it('the spreadsheet CSV starts with a BOM, or Excel garbles every non-English letter', () => {
    expect(exportCSV(vault([ent({ title: 'Café' })])).startsWith('﻿folder,')).toBe(true);
  });
  it('a label with a colon, or odd spacing, does not spill into the field above', () => {
    const b = own(ent({ fields: [f('CVV', '987', 'hidden'), f('Code at 10:30', 'x'), f('  Padded', 'y')] }));
    expect(b.fields.map(x => [x.label, x.value])).toEqual([['CVV', '987'], ['Code at 10:30', 'x'], ['Padded', 'y']]);
  });
  it('secret answers and extra passwords stay secret after re-import', () => {
    const b = own(ent({ fields: [f('Answer', 'fido', 'hidden'), f('API key', 'k', 'hidden'), f('Password', 'a', 'password'), f('Admin password', 'b', 'password')] }));
    expect(b.fields.map(x => [x.label, x.kind])).toEqual([['Password', 'password'], ['Answer', 'hidden'], ['API key', 'hidden'], ['Admin password', 'password']]);
  });
  it('a multi-line Address comes back as long text, so editing cannot flatten it', () => {
    expect(own(ent({ fields: [f('Address', '1 Road\nTown', 'multiline')] })).fields[0].kind).toBe('multiline');
  });
});

describe('round 3: imports', () => {
  it('extra secret columns are masked', () => {
    const e = imp('name,password,PIN,Security answer,OTPAuth,Colour\nx,p,1234,fido,otpauth://totp/x,red\n').entries[0];
    expect(e.fields.map(x => x.kind)).toEqual(['password', 'password', 'hidden', 'hidden', 'text']);
  });
  it('a date in another format stays text: the date box would show it as empty', () => {
    const e = imp('name,password,Purchase date\nx,p,31/12/2024\ny,p,2024-12-31\n').entries;
    expect(e.map(x => x.fields[1].kind)).toEqual(['text', 'date']);
  });
  it('1Password 8 export is recognised and adds no "Archived: false" to every entry', () => {
    const p = parseImport('Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\nx,https://a.test,me,p,,true,false,,n\n');
    expect(p.source).toBe('1Password');
    const e = buildEntries(p, vault(), null).entries[0];
    expect(e.fields.map(x => x.label)).toEqual(['Website', 'Username', 'Password']);
    expect(e.favorite).toBe(true);
  });
  it('Bitwarden entries with several addresses get one working field each', () => {
    const e = imp('folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,,login,x,,,0,"https://a.test/p?q=1,2,https://b.test",u,p,\n').entries[0];
    expect(e.fields.filter(x => x.kind === 'url').map(x => x.value)).toEqual(['https://a.test/p?q=1,2', 'https://b.test']);
  });
  it('a LastPass secure note gets no fake http://sn website', () => {
    const e = imp('url,username,password,totp,extra,name,grouping,fav\nhttp://sn,,,,my note,Safe,Home\\Docs,0\n').entries[0];
    expect(e).toMatchObject({ title: 'Safe', notes: 'my note', type: 'Secure note', fields: [] });
  });
  it('two columns mapped to Notes or Title are both kept', () => {
    const p = parseImport('a,b,c,d\nt1,t2,n1,n2\nt1,,n1,\n');
    p.mapping.forEach((m, i) => { m.role = i < 2 ? 'title' : 'notes'; });
    const [x, y] = buildEntries(p, vault(), null).entries;
    expect([x.title, x.notes, val(x, 'b')]).toEqual(['t1', 'n1\nn2', 't2']);
    expect([y.title, y.notes]).toEqual(['t1', 'n1']);
  });
});

describe('round 3: health, history, damaged data, notes', () => {
  const strong = 'k7#Rq!vZ2m@Lp9$wX4';
  it('a weak second password is reported', () => {
    const e = ent({ passwordChangedAt: Date.now(), fields: [f('Password', strong, 'password'), f('Transaction password', 'password1', 'password')] });
    expect(health(vault([e])).weak).toEqual([e]);
  });
  it('digits in "Shopping password" are a weak password, not a PIN', () => {
    for (const l of ['Shopping password', 'Pinterest', 'Spinning club']) expect(isPinLike(f(l, '123456', 'password')), l).toBe(false);
    for (const l of ['TPIN', 'ATMPIN', 'Pincode', 'PIN2', 'CVV2']) expect(isPinLike(f(l, '123456', 'password')), l).toBe(true);
  });
  it('reordering or removing passwords, or changing a PIN, does not make an old password look new', () => {
    const [a, b, p] = [f('Password', 'a', 'password'), f('Second', 'b', 'password'), f('PIN', '1111', 'password')];
    const e = ent({ passwordChangedAt: 5, fields: [a, b, p] });
    for (const fields of [[b, a, p], [a, p], [a, b, { ...p, value: '2222' }]]) expect(withHistory(e, { ...e, fields }).passwordChangedAt).toBe(5);
    const pin = ent({ passwordChangedAt: 5, fields: [p] });
    expect(withHistory(pin, { ...pin, fields: [{ ...p, value: '2222' }] }).passwordChangedAt).toBeGreaterThan(5);
  });
  it('damaged activity records cannot crash Settings', () => {
    const [a] = normalize({ audit: [{ at: 'x', type: { a: 1 }, detail: { b: 2 } }] }).audit;
    expect([typeof a.at, typeof a.type, typeof a.detail]).toEqual(['number', 'string', 'string']);
    expect(normalize({ audit: [{ at: 5, type: 'unlock' }] }).audit).toEqual([{ at: 5, type: 'unlock' }]);
  });
  it('notes never show a different number from the one typed', () => {
    expect(renderMarkdown('4821) SBI')).toBe('<p>4821) SBI</p>');
    expect(renderMarkdown('1. a\n\n2. b')).toContain('<p>2. b</p>');
    expect(renderMarkdown('1. a\n2. b')).toBe('<ol><li>a</li><li>b</li></ol>');
  });
});

describe('round 3: seeded exports', () => {
  it('no extra field leaks into another, and no password changes in either CSV', () => {
    const r = rng(55);
    const kinds: FieldKind[] = ['text', 'hidden', 'multiline', 'password'];
    for (let i = 0; i < 500; i++) {
      const extra = Array.from({ length: r.int(6) }, (_, k) => f(['Seat 10:30', ' Odd', 'Q: A', 'PIN', ''][k], 'v' + r.text(12) + 'v', kinds[r.int(4)]));
      const p = r.text() + 'x';
      const d = vault([ent({ title: 'x', fields: [f('Password', p, 'password'), ...extra] })]);
      const b = imp(exportCSV(d)).entries[0];
      expect(b.fields.length, `case ${i}`).toBe(1 + extra.length);
      const back = b.fields.map(x => (x.label.startsWith('Q') ? x.value.replace(/^A: /, '') : x.value));
      expect([...back].sort(), `case ${i}`).toEqual([p, ...extra.map(x => x.value)].sort());
      expect(val(imp(exportManagerCSV(d)).entries[0], 'Password'), `case ${i}`).toBe(p);
    }
  });
});
