import { describe, expect, it } from 'vitest';
import { charsets, entropyBits, generate, passphrase, pin, randomPassword } from './generator';
import { DEFAULT_GENERATOR, emptyVault, mergeConfig } from './defaults';
import { randomInt, uid } from './random';
import { parseCSV, toCSV } from './csv';
import { buildEntries, detectSource, parseImport } from './importers';
import { exportCSV, exportJSON } from './exporters';
import { renderMarkdown } from './markdown';
import { strength } from './strength';
import { canMoveFolder, descendantIds, folderPath, health, matches, normalize, subtitle, withHistory } from './vaultOps';
import { fieldsFor, TEMPLATES } from './templates';
import { WORDS } from './words';
import type { Entry, VaultData } from '../types';

const G = DEFAULT_GENERATOR;

describe('random', () => {
  it('randomInt stays in range and covers it', () => {
    const seen = new Set<number>();
    for (let i = 0; i < 2000; i++) { const n = randomInt(7); expect(n).toBeGreaterThanOrEqual(0); expect(n).toBeLessThan(7); seen.add(n); }
    expect(seen.size).toBe(7);
  });
  it('rejects bad ranges', () => { expect(() => randomInt(0)).toThrow(); expect(() => randomInt(1.5)).toThrow(); });
  it('uid is unique hex', () => { const a = new Set(Array.from({ length: 500 }, uid)); expect(a.size).toBe(500); expect([...a][0]).toMatch(/^[0-9a-f]{24}$/); });
});

describe('generator', () => {
  it('produces requested length with every enabled class', () => {
    for (let i = 0; i < 200; i++) {
      const p = randomPassword({ ...G, length: 20 });
      expect(p).toHaveLength(20);
      expect(p).toMatch(/[A-Z]/); expect(p).toMatch(/[a-z]/); expect(p).toMatch(/[0-9]/); expect(p).toMatch(/[^A-Za-z0-9]/);
    }
  });
  it('avoids look-alike characters when asked', () => {
    for (let i = 0; i < 200; i++) expect(randomPassword({ ...G, length: 40, avoidAmbiguous: true })).not.toMatch(/[0O1lIo|]/);
  });
  it('respects disabled classes', () => {
    const p = randomPassword({ ...G, symbols: false, digits: false, length: 50 });
    expect(p).toMatch(/^[A-Za-z]+$/);
  });
  it('never returns empty even with every class off', () => {
    expect(randomPassword({ ...G, upper: false, lower: false, digits: false, symbols: false }).length).toBeGreaterThan(0);
  });
  it('is not repetitive', () => {
    const set = new Set(Array.from({ length: 300 }, () => generate(G)));
    expect(set.size).toBe(300);
  });
  it('default password is strong (score 4) and high entropy', () => {
    expect(entropyBits(G)).toBeGreaterThan(120);
    for (let i = 0; i < 20; i++) expect(strength(generate(G)).score).toBe(4);
  });
  it('passphrase has the right number of words and separator', () => {
    const p = passphrase({ ...G, mode: 'passphrase', words: 6, separator: '.', addNumber: false, capitalize: false });
    expect(p.split('.')).toHaveLength(6);
    p.split('.').forEach(w => expect(WORDS).toContain(w));
  });
  it('pin is digits only', () => { expect(pin({ ...G, pinLength: 8 })).toMatch(/^\d{8}$/); });
  it('charsets are non-empty', () => { charsets(G).forEach(s => expect(s.length).toBeGreaterThan(5)); });
  it('word list is large and clean', () => {
    expect(WORDS.length).toBe(8192);
    expect(new Set(WORDS).size).toBe(WORDS.length);
    WORDS.forEach(w => expect(w).toMatch(/^[a-z]{4,8}$/));
  });
});

describe('strength', () => {
  it('ranks obvious passwords weak and random ones strong', () => {
    expect(strength('password').score).toBeLessThanOrEqual(1);
    expect(strength('summer2014').score).toBeLessThanOrEqual(2);
    expect(strength('qwerty123').score).toBeLessThanOrEqual(1);
    expect(strength('k7#Rq!vZ2m@Lp9$wX4').score).toBe(4);
    expect(strength('').label).toBe('Empty');
  });
});

describe('csv', () => {
  it('parses quotes, commas, newlines, CRLF and BOM', () => {
    const rows = parseCSV('﻿a,b,c\r\n"x, y","he said ""hi""","line1\nline2"\r\n\r\n1,2,3');
    expect(rows).toEqual([['a', 'b', 'c'], ['x, y', 'he said "hi"', 'line1\nline2'], ['1', '2', '3']]);
  });
  it('round-trips through toCSV', () => {
    const rows = [['name', 'note'], ['a,b', 'multi\nline "q"']];
    expect(parseCSV(toCSV(rows))).toEqual(rows);
  });
  it('neutralises spreadsheet formulas on export', () => {
    expect(toCSV([['=HYPERLINK("x")']])).toContain("'=HYPERLINK");
  });
});

describe('import', () => {
  it('detects common exporters', () => {
    expect(detectSource(['name', 'url', 'username', 'password', 'note'])).toBe('Chrome / Edge');
    expect(detectSource(['folder', 'favorite', 'type', 'name', 'notes', 'fields', 'reprompt', 'login_uri', 'login_username', 'login_password', 'login_totp'])).toBe('Bitwarden');
    expect(detectSource(['url', 'username', 'password', 'totp', 'extra', 'name', 'grouping', 'fav'])).toBe('LastPass');
    expect(detectSource(['url', 'username', 'password', 'httpRealm', 'formActionOrigin', 'guid'])).toBe('Firefox');
  });
  it('maps a Chrome CSV into entries', () => {
    const p = parseImport('name,url,username,password,note\nGmail,https://mail.google.com,me@x.com,Pw!12345,hello\n,https://www.github.com,dev,Gh!9,\n');
    const { entries, folders } = buildEntries(p, emptyVault(), null);
    expect(folders).toHaveLength(0);
    expect(entries).toHaveLength(2);
    expect(entries[0].title).toBe('Gmail');
    expect(entries[0].fields.find(f => f.kind === 'password')?.value).toBe('Pw!12345');
    expect(entries[0].notes).toBe('hello');
    expect(entries[1].title).toBe('github.com');
  });
  it('creates nested folders from a Bitwarden folder column', () => {
    const p = parseImport('folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nBanks/SBI,1,login,SBI,,,,https://onlinesbi.sbi,u1,p1,\nBanks/SBI,,login,SBI 2,,,,,u2,p2,\n');
    const { entries, folders } = buildEntries(p, emptyVault(), null);
    expect(folders.map(f => f.name)).toEqual(['Banks', 'SBI']);
    expect(folders[1].parentId).toBe(folders[0].id);
    expect(entries.every(e => e.folderId === folders[1].id)).toBe(true);
    expect(entries[0].favorite).toBe(true);
  });
  it('rejects non-CSV input', () => { expect(() => parseImport('just one column\nx')).toThrow(); expect(() => parseImport('')).toThrow(); });
});

function vault(): VaultData {
  const d = emptyVault();
  d.folders = [
    { id: 'a', name: 'Banks', parentId: null, color: '#000', order: 0 },
    { id: 'b', name: 'SBI', parentId: 'a', color: '#000', order: 0 },
    { id: 'c', name: 'Branch', parentId: 'b', color: '#000', order: 0 },
  ];
  const mk = (id: string, folderId: string | null, pw: string, extra: Partial<Entry> = {}): Entry => ({
    id, folderId, title: `T${id}`, type: 'Login', fields: [{ id: 'u' + id, label: 'Username', value: `user${id}`, kind: 'text' }, { id: 'p' + id, label: 'Password', value: pw, kind: 'password' }],
    notes: 'some note', tags: ['x'], favorite: false, attachments: [], history: [], createdAt: Date.now(), updatedAt: Date.now(), passwordChangedAt: Date.now(), ...extra,
  });
  d.entries = [mk('1', 'b', 'k7#Rq!vZ2m@Lp9$wX4'), mk('2', 'c', 'summer2014'), mk('3', null, 'summer2014'), mk('4', null, 'Gh#5vN9!qW2@xT7', { passwordChangedAt: Date.now() - 400 * 86400000 })];
  return d;
}

describe('vault operations', () => {
  it('folder paths and descendants', () => {
    const d = vault();
    expect(folderPath(d.folders, 'c')).toBe('Banks / SBI / Branch');
    expect([...descendantIds(d.folders, 'a')].sort()).toEqual(['a', 'b', 'c']);
  });
  it('prevents moving a folder into its own child', () => {
    const d = vault();
    expect(canMoveFolder(d.folders, 'a', 'c')).toBe(false);
    expect(canMoveFolder(d.folders, 'c', 'a')).toBe(true);
    expect(canMoveFolder(d.folders, 'a', null)).toBe(true);
  });
  it('search matches title, fields, folder; skips secrets unless enabled', () => {
    const d = vault(); const e = d.entries[0];
    expect(matches(e, 'user1', d.folders, false)).toBe(true);
    expect(matches(e, 'sbi', d.folders, false)).toBe(true);
    expect(matches(e, 'k7#Rq', d.folders, false)).toBe(false);
    expect(matches(e, 'k7#Rq', d.folders, true)).toBe(true);
    expect(matches(e, 'user1 nomatch', d.folders, false)).toBe(false);
  });
  it('health finds weak, reused and old passwords', () => {
    const h = health(vault());
    expect(h.weak.map(e => e.id).sort()).toEqual(['2', '3']);
    expect(h.reused.map(e => e.id).sort()).toEqual(['2', '3']);
    expect(h.old.map(e => e.id)).toEqual(['4']);
    expect(h.score).toBe(25);
  });
  it('deleted entries are ignored by health', () => {
    const d = vault(); d.entries[1].deletedAt = Date.now();
    expect(health(d).reused).toHaveLength(0);
  });
  it('history keeps old versions and tracks password change', () => {
    const d = vault(); const prev = d.entries[0];
    const next = { ...prev, fields: prev.fields.map(f => f.kind === 'password' ? { ...f, value: 'new-Pass-123!' } : f), passwordChangedAt: 1 };
    const r = withHistory(prev, next);
    expect(r.history).toHaveLength(1);
    expect(r.history[0].fields.find(f => f.kind === 'password')?.value).toBe('k7#Rq!vZ2m@Lp9$wX4');
    expect(r.passwordChangedAt).toBeGreaterThan(1);
    expect(withHistory(prev, { ...prev }).history).toHaveLength(0);
  });
  it('history is capped at 20', () => {
    let e = vault().entries[0];
    for (let i = 0; i < 30; i++) e = withHistory(e, { ...e, notes: `n${i}` });
    expect(e.history).toHaveLength(20);
  });
  it('subtitle prefers username/email and masks numbers', () => {
    const d = vault();
    expect(subtitle(d.entries[0])).toBe('user1');
    const card = { ...d.entries[0], fields: [{ id: 'x', label: 'Card number', value: '4375 1180 2290 9012', kind: 'hidden' as const }] };
    expect(subtitle(card)).toBe('Card number ending 9012');
  });
  it('normalize repairs partial data', () => {
    const n = normalize({ entries: [{ id: 1, title: 'x' }], folders: [{ id: 'f' }] });
    expect(n.entries[0].fields).toEqual([]);
    expect(n.entries[0].tags).toEqual([]);
    expect(n.folders[0].parentId).toBeNull();
    expect(normalize(null).entries).toEqual([]);
  });
});

describe('export', () => {
  it('CSV contains each live entry with password column', () => {
    const d = vault(); d.entries[3].deletedAt = Date.now();
    const rows = parseCSV(exportCSV(d));
    expect(rows[0]).toContain('password');
    expect(rows).toHaveLength(4);
    expect(rows[1][0]).toBe('Banks / SBI');
    expect(rows[1][5]).toBe('k7#Rq!vZ2m@Lp9$wX4');
  });
  it('JSON excludes security settings', () => {
    const d = vault(); d.settings.pinHash = 'secret-hash';
    const j = exportJSON(d);
    expect(j).not.toContain('secret-hash');
    expect(JSON.parse(j).entries).toHaveLength(4);
  });
});

describe('markdown', () => {
  it('escapes HTML (no script injection)', () => {
    const h = renderMarkdown('<img src=x onerror=alert(1)> **b**');
    expect(h).not.toContain('<img');
    expect(h).toContain('&lt;img');
    expect(h).toContain('<strong>b</strong>');
  });
  it('renders lists and headings', () => {
    const h = renderMarkdown('# Title\n- one\n- two\n1. first');
    expect(h).toContain('<h4>Title</h4>');
    expect(h).toContain('<ul><li>one</li><li>two</li></ul>');
    expect(h).toContain('<ol><li>first</li></ol>');
  });
  it('links become inert text', () => {
    expect(renderMarkdown('[click](javascript:alert(1))')).not.toContain('href');
  });
});

describe('templates & config', () => {
  it('every template field starts empty (nothing required)', () => {
    for (const t of TEMPLATES) fieldsFor(t.type).forEach(f => expect(f.value).toBe(''));
    expect(fieldsFor('Bank account').map(f => f.label)).toContain('IFSC');
  });
  it('mergeConfig fills defaults and clamps font size', () => {
    const c = mergeConfig({ fontSize: 99, theme: 'paper' } as any);
    expect(c.fontSize).toBe(20);
    expect(c.theme).toBe('paper');
    expect(c.autoLockMinutes).toBe(30);
    expect(mergeConfig({ fontSize: 3 } as any).fontSize).toBe(12);
  });
});
