import { describe, expect, it, vi } from 'vitest';
import { charsets, entropyBits, generate, passphrase, pin, randomPassword } from './generator';
import { DEFAULT_CONFIG, DEFAULT_GENERATOR, mergeConfig } from './defaults';
import { pick, randomInt, shuffle, uid } from './random';
import { parseCSV, toCSV } from './csv';
import { buildEntries, detectSource, guessRole, parseImport } from './importers';
import { exportCSV } from './exporters';
import { renderMarkdown } from './markdown';
import { strength } from './strength';
import { canMoveFolder, descendantIds, folderPath, health, isPinLike, live, matches, normalize, withHistory, DAY } from './vaultOps';
import type { Entry, Folder, VaultData } from '../types';

const G = DEFAULT_GENERATOR;
const ent = (p: Partial<Entry> = {}): Entry => ({
  id: uid(), folderId: null, title: 'T', type: 'Login', fields: [], notes: '', tags: [], favorite: false,
  attachments: [], history: [], createdAt: Date.now(), updatedAt: Date.now(), ...p,
});
const vault = (entries: Entry[], folders: Folder[] = []): VaultData => ({ version: 1, createdAt: 0, folders, entries, settings: {}, audit: [] });
const pw = (value: string, label = 'Password') => ({ id: uid(), label, value, kind: 'password' as const });

describe('random edge', () => {
  it('rejects bad ranges', () => {
    for (const b of [0, -1, 1.5, NaN, 2 ** 32 + 1]) expect(() => randomInt(b)).toThrow();
    expect(randomInt(1)).toBe(0);
    expect(randomInt(2 ** 32)).toBeLessThan(2 ** 32);
  });
  it('uses crypto.getRandomValues, not Math.random', () => {
    const spy = vi.spyOn(Math, 'random');
    randomPassword(G); passphrase(G); pin(G); uid(); shuffle([1, 2, 3]);
    expect(spy).not.toHaveBeenCalled();
    spy.mockRestore();
  });
  it('rejection sampling retries values above the limit', () => {
    const vals = [0xffffffff, 7];
    const spy = vi.spyOn(crypto, 'getRandomValues').mockImplementation((b: any) => { b[0] = vals.shift()!; return b; });
    expect(randomInt(3)).toBe(1);
    spy.mockRestore();
  });
  it('roughly uniform', () => {
    const c = [0, 0, 0];
    for (let i = 0; i < 6000; i++) c[randomInt(3)]++;
    for (const n of c) expect(n).toBeGreaterThan(1700);
  });
  it('pick/shuffle/uid', () => {
    expect(pick(['x'])).toBe('x');
    expect(shuffle([3, 1, 2]).sort()).toEqual([1, 2, 3]);
    expect(uid()).toMatch(/^[0-9a-f]{24}$/);
  });
});

describe('generator edge', () => {
  it('clamps length to 4..128 and honours it exactly', () => {
    expect(randomPassword({ ...G, length: 1 })).toHaveLength(4);
    expect(randomPassword({ ...G, length: 999 })).toHaveLength(128);
    expect(randomPassword({ ...G, length: 37 })).toHaveLength(37);
  });
  it('survives garbage numbers', () => {
    expect(randomPassword({ ...G, length: NaN })).toHaveLength(24);
    expect(passphrase({ ...G, words: NaN as any }).split('-')).toHaveLength(5);
    expect(pin({ ...G, pinLength: 'x' as any })).toMatch(/^\d{6}$/);
    expect(Number.isFinite(entropyBits({ ...G, length: NaN }))).toBe(true);
  });
  it('every enabled charset appears at least once', () => {
    for (let i = 0; i < 200; i++) {
      const p = randomPassword({ ...G, length: 4 });
      expect(p).toMatch(/[A-Z]/); expect(p).toMatch(/[a-z]/); expect(p).toMatch(/\d/); expect(p).toMatch(/[^A-Za-z0-9]/);
    }
  });
  it('respects disabled sets and ambiguous exclusion', () => {
    for (let i = 0; i < 100; i++) {
      expect(randomPassword({ ...G, upper: false, lower: false, symbols: false, length: 30 })).toMatch(/^[2-9]+$/);
      expect(randomPassword({ ...G, length: 128 })).not.toMatch(/[0Oo1lI|`'"]/);
    }
    expect(randomPassword({ ...G, upper: false, lower: false, digits: false, symbols: false })).toMatch(/^[a-z]+$/);
  });
  it('ambiguous chars allowed when option off', () => {
    expect(charsets({ ...G, avoidAmbiguous: false }).join('')).toContain('0');
  });
  it('passphrase separator / capitalize / number', () => {
    const p = passphrase({ ...G, words: 4, separator: '.', capitalize: false, addNumber: false });
    expect(p.split('.')).toHaveLength(4);
    expect(p).toBe(p.toLowerCase());
    expect(p).not.toMatch(/\d/);
    const q = passphrase({ ...G, words: 4, separator: '', capitalize: true, addNumber: true });
    expect(q).toMatch(/^([A-Z][a-z]*\d*){4}$/);
    expect(q).toMatch(/\d/);
    expect(passphrase({ ...G, words: 1 }).split('-')).toHaveLength(3);
    expect(passphrase({ ...G, words: 50 }).split('-')).toHaveLength(12);
  });
  it('pin bounds', () => {
    expect(pin({ ...G, pinLength: 1 })).toMatch(/^\d{4}$/);
    expect(pin({ ...G, pinLength: 99 })).toMatch(/^\d{12}$/);
    expect(generate({ ...G, mode: 'pin' })).toMatch(/^\d{6}$/);
  });
  it('entropy matches the clamp actually used', () => {
    expect(entropyBits({ ...G, length: 999 })).toBeCloseTo(entropyBits({ ...G, length: 128 }));
    expect(entropyBits({ ...G, mode: 'pin', pinLength: 4 })).toBeCloseTo(4 * Math.log2(10));
  });
});

describe('strength edge', () => {
  it('empty / unicode / very long', () => {
    expect(strength('').score).toBe(0);
    expect(strength('password').score).toBeLessThanOrEqual(1);
    expect(strength('пароль-日本語-🔐-ünïcødé').score).toBeGreaterThanOrEqual(0);
    const long = 'Xy9!'.repeat(10000);
    const t = Date.now();
    expect(strength(long).score).toBeGreaterThanOrEqual(0);
    expect(Date.now() - t).toBeLessThan(5000);
    expect(strength('🔐'.repeat(60)).label).toBeTruthy();
  });
});

describe('csv edge', () => {
  it('quotes, escaped quotes, embedded newlines, CRLF, BOM', () => {
    expect(parseCSV('﻿a,b\r\n"x,""y""","l1\r\nl2"\r\n')).toEqual([['a', 'b'], ['x,"y"', 'l1\r\nl2']]);
  });
  it('empty fields, ragged rows, trailing newline, blank lines', () => {
    expect(parseCSV('a,,c\n\n1\n,2,3,4\n')).toEqual([['a', '', 'c'], ['1'], ['', '2', '3', '4']]);
    expect(parseCSV('a,b')).toEqual([['a', 'b']]);
    expect(parseCSV('a,b,')).toEqual([['a', 'b', '']]);
    expect(parseCSV('')).toEqual([]);
    expect(parseCSV('a\rb')).toEqual([['a'], ['b']]);
  });
  it('unterminated quote keeps content', () => {
    expect(parseCSV('"abc\ndef')).toEqual([['abc\ndef']]);
  });
  it('formula injection guarded', () => {
    for (const v of ['=1+1', '+1', '-1', '@SUM(A1)', '\tx', '\rx']) {
      const out = parseCSV(toCSV([[v]]))[0][0];
      expect(out.startsWith("'")).toBe(true);
    }
    expect(toCSV([['safe']])).toBe('safe\r\n');
  });
  it('round trip of awkward values', () => {
    const rows = [['a"b', 'c,d', 'e\nf', '', ' sp ']];
    expect(parseCSV(toCSV(rows))).toEqual(rows);
  });
});

describe('importers edge', () => {
  const cases: [string, string][] = [
    ['name,url,username,password,note', 'Chrome / Edge'],
    ['url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged', 'Firefox'],
    ['folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp', 'Bitwarden'],
    ['url,username,password,totp,extra,name,grouping,fav', 'LastPass'],
    ['Title,Website,Username,Password,Notes,Favorite,Tags', '1Password'],
    ['Group,Title,Username,Password,URL,Notes,TOTP,Icon,Last Modified,Created', 'KeePass / KeePassXC'],
    ['foo,bar', 'CSV'],
  ];
  for (const [h, s] of cases) it(`detects ${s}`, () => expect(detectSource(h.split(','))).toBe(s));

  it('KeePassXC metadata columns are ignored', () => {
    for (const h of ['Icon', 'Last Modified', 'Created', 'TOTP']) expect(guessRole(h)).toBe('ignore');
    const p = parseImport('Group,Title,Username,Password,URL,Notes,TOTP,Icon,Last Modified,Created\nRoot/Web,Ex,u1,FakePw1!,ex.test,n,,0,2024-01-01,2024-01-01\n');
    const { entries, folders } = buildEntries(p, vault([]), null);
    expect(entries[0].fields.map(f => f.label)).toEqual(['Username', 'Password', 'Website']);
    expect(folders.map(f => f.name)).toEqual(['Root', 'Web']);
  });
  it('missing columns / ragged rows / empty rows', () => {
    const p = parseImport('url,username,password\nhttps://www.example.test/login\n,,\n');
    const { entries } = buildEntries(p, vault([]), null);
    expect(entries).toHaveLength(1);
    expect(entries[0].title).toBe('example.test');
    expect(entries[0].type).toBe('Secure note');
  });
  it('Bitwarden favourite and folders', () => {
    const p = parseImport('folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nBanks,1,login,Bank,,,0,https://bank.test,u,FakePw2!,\n');
    const { entries } = buildEntries(p, vault([]), null);
    expect(entries[0]).toMatchObject({ title: 'Bank', favorite: true });
  });
  it('rejects empty / single-column files', () => {
    expect(() => parseImport('')).toThrow();
    expect(() => parseImport('just one\nx')).toThrow();
  });
  it('duplicate role columns become fields', () => {
    const p = parseImport('name,title,password\na,b,c');
    expect(p.mapping.map(m => m.role)).toEqual(['title', 'field', 'password']);
  });
});

describe('export edge', () => {
  it('round trips through import', () => {
    const d = vault([ent({ title: '=evil', fields: [{ id: 'u', label: 'Username', value: 'bob', kind: 'text' }, pw('FakePw3!'), { id: 'w', label: 'Website', value: 'https://x.test', kind: 'url' }], notes: 'a\nb, "c"' })]);
    const p = parseImport(exportCSV(d));
    const { entries } = buildEntries(p, vault([]), null);
    expect(entries[0].fields.find(f => f.kind === 'password')!.value).toBe('FakePw3!');
    expect(entries[0].notes).toBe('a\nb, "c"');
    expect(entries[0].title).toBe("'=evil");
  });
  it('excludes trashed entries', () => {
    const d = vault([ent({ title: 'gone', deletedAt: 1 })]);
    expect(exportCSV(d)).not.toContain('gone');
  });
});

describe('markdown XSS', () => {
  const evil = [
    '<script>alert(1)</script>', '<img src=x onerror=alert(1)>', '[x](javascript:alert(1))', '[x](data:text/html;base64,PHNjcmlwdD4=)',
    '[a" onmouseover="alert(1)](http://x)', '**<b>x</b>**', '`<svg/onload=alert(1)>`', '> <iframe src=javascript:alert(1)>', '# <a href="javascript:x">',
    '- [*x*](javascript:alert(1))', '*[`x`](vbscript:y)*',
  ];
  for (const s of evil) it(`safe: ${s}`, () => {
    const h = renderMarkdown(s);
    expect(h).not.toMatch(/<(script|img|iframe|svg|a|b)\b/i);
    // the only attribute ever emitted is our own class; user text stays escaped
    for (const m of h.matchAll(/<[a-z0-9]+(\s[^>]*)?>/gi)) expect(m[1] ?? '').toMatch(/^( class="md-(link|gap)")?$/);
    expect(h.replace(/<\/?[a-z0-9]+( class="md-(link|gap)")?>/gi, '')).not.toMatch(/[<>"]/);
  });
  it('all emitted tags are from the allowlist', () => {
    const h = renderMarkdown(evil.join('\n') + '\n1. a\n2) b\n### h\n');
    for (const m of h.matchAll(/<\/?([a-z0-9]+)/gi)) expect(['p', 'h4', 'h5', 'h6', 'ul', 'ol', 'li', 'blockquote', 'div', 'strong', 'em', 'code', 'span']).toContain(m[1]);
  });
});

describe('vaultOps edge', () => {
  const F = (id: string, parentId: string | null): Folder => ({ id, name: id, parentId, color: '', order: 0 });
  const folders = [F('a', null), F('b', 'a'), F('c', 'b'), F('d', null)];
  it('descendants and move checks', () => {
    expect([...descendantIds(folders, 'a')].sort()).toEqual(['a', 'b', 'c']);
    expect(canMoveFolder(folders, 'a', 'c')).toBe(false);
    expect(canMoveFolder(folders, 'a', 'a')).toBe(false);
    expect(canMoveFolder(folders, 'c', 'd')).toBe(true);
    expect(canMoveFolder(folders, 'b', null)).toBe(true);
  });
  it('terminates on pre-existing cycles', () => {
    const cyc = [F('x', 'y'), F('y', 'x')];
    expect([...descendantIds(cyc, 'x')].sort()).toEqual(['x', 'y']);
    expect(folderPath(cyc, 'x').split(' / ').length).toBeLessThanOrEqual(51);
    expect(folderPath(folders, 'missing')).toBe('');
  });
  it('trash / restore via deletedAt', () => {
    const e = ent();
    expect(live(vault([{ ...e, deletedAt: 5 }]))).toHaveLength(0);
    expect(live(vault([{ ...e, deletedAt: undefined }]))).toHaveLength(1);
  });
  it('history capped at 20 and unchanged edits skip snapshot', () => {
    let e = ent({ fields: [pw('v0')] });
    for (let i = 1; i <= 30; i++) e = withHistory(e, { ...e, fields: [pw('v' + i)] });
    expect(e.history).toHaveLength(20);
    expect(withHistory(e, { ...e }).history).toHaveLength(20);
  });
  it('search never matches secrets unless asked', () => {
    const e = ent({ fields: [pw('Zebra-Secret'), { id: 'h', label: 'CVV', value: '987', kind: 'hidden' }] });
    expect(matches(e, 'zebra', [], false)).toBe(false);
    expect(matches(e, '987', [], false)).toBe(false);
    expect(matches(e, 'zebra', [], true)).toBe(true);
    expect(matches(e, 'cvv', [], false)).toBe(true);
    expect(matches(e, '   ', [], false)).toBe(true);
  });
  it('isPinLike', () => {
    expect(isPinLike(pw('1234', 'MPIN'))).toBe(true);
    expect(isPinLike(pw('1234', 'UPI PIN'))).toBe(true);
    expect(isPinLike(pw('abc', 'CVV'))).toBe(true);
    expect(isPinLike(pw('1234', 'Password'))).toBe(false);
    expect(isPinLike(pw('hunter2', 'Pinterest'))).toBe(false);
  });
  it('health: weak / reused / old; PINs excluded from reuse', () => {
    const now = Date.now();
    const strong = 'correct-Horse-battery-Staple-91!';
    const d = vault([
      ent({ id: '1', fields: [pw('password')] }),
      ent({ id: '2', fields: [pw(strong)] }),
      ent({ id: '3', fields: [pw(strong)] }),
      ent({ id: '4', fields: [pw('Unique-Long-Phrase-77-zz')], createdAt: now - 400 * DAY }),
      ent({ id: '5', fields: [pw('1234', 'PIN')] }),
      ent({ id: '6', fields: [pw('1234', 'PIN')] }),
      ent({ id: '7', fields: [pw(strong)], deletedAt: now }),
    ]);
    const h = health(d, now);
    expect(h.weak.map(e => e.id)).toEqual(['1']);
    expect(h.reused.map(e => e.id).sort()).toEqual(['2', '3']);
    expect(h.old.map(e => e.id)).toEqual(['4']);
    expect(h.total).toBe(4);
    expect(health(vault([])).score).toBe(100);
  });
  it('normalize tolerates malformed data', () => {
    for (const raw of [null, undefined, 42, 'x', [], { folders: 'x', entries: {} }]) expect(normalize(raw).entries).toEqual([]);
    const n = normalize({ folders: [null, 5, { name: 'F' }], entries: [null, { fields: [null, { value: 3 }], tags: [1] }], audit: [null, { at: 1, type: 'x' }] });
    expect(n.folders).toHaveLength(1);
    expect(n.folders[0].id).toMatch(/^[0-9a-f]{24}$/);
    expect(n.entries).toHaveLength(1);
    expect(n.entries[0].id).not.toBe('undefined');
    expect(n.entries[0].fields).toEqual([expect.objectContaining({ value: '3', kind: 'text' })]);
    expect(n.entries[0].tags).toEqual(['1']);
    expect(n.audit).toHaveLength(1);
  });
});

describe('mergeConfig edge', () => {
  it('clamps and defaults garbage', () => {
    expect(mergeConfig({ fontSize: 99 } as any).fontSize).toBe(20);
    expect(mergeConfig({ fontSize: 1 } as any).fontSize).toBe(12);
    expect(mergeConfig({ fontSize: 'big' } as any).fontSize).toBe(14);
    expect(mergeConfig({ fontSize: 0 } as any).fontSize).toBe(12);
    expect(mergeConfig({ autoLockMinutes: -5, clipboardClearSeconds: 'x', backupCount: Infinity } as any)).toMatchObject({ autoLockMinutes: 0, clipboardClearSeconds: 30, backupCount: 10 });
    expect(mergeConfig({ autoLockMinutes: null } as any).autoLockMinutes).toBe(DEFAULT_CONFIG.autoLockMinutes);
  });
  it('non-object input', () => {
    for (const c of [undefined, null, 'abc', 5, [1, 2]]) {
      const m = mergeConfig(c as any);
      expect(m.theme).toBe(DEFAULT_CONFIG.theme);
      expect((m as any)[0]).toBeUndefined();
    }
    const m = mergeConfig({ generator: 'x', keyfiles: [1] } as any);
    expect(m.generator).toEqual(DEFAULT_GENERATOR);
    expect(m.keyfiles).toEqual({});
  });
});

describe('adversarial review', () => {
  it('normalize sanitises icon, attachments, history', () => {
    const n = normalize({ entries: [{ title: 'x', icon: 'https://evil.example/p.png', attachments: [null, 5, { name: 1, mime: 7, data: 'QQ==' }, { mime: 'image/png' }], history: [1, { fields: 'x' }] },
      { title: 'y', icon: 'data:image/svg+xml;base64,PHN2Zz4=' }, { title: 'z', icon: 'data:image/png;base64,AAAA' }] });
    expect(n.entries[0].icon).toBeUndefined();
    expect(n.entries[1].icon).toBeUndefined();
    expect(n.entries[2].icon).toBe('data:image/png;base64,AAAA');
    expect(n.entries[0].attachments).toHaveLength(1);
    expect(n.entries[0].attachments[0]).toMatchObject({ name: '1', mime: '7', data: 'QQ==' });
    expect(n.entries[0].history).toEqual([expect.objectContaining({ fields: [], title: '' })]);
  });
  it('normalize / mergeConfig with __proto__ keys do not pollute', () => {
    const raw = JSON.parse('{"__proto__":{"polluted":1},"entries":[{"__proto__":{"polluted":1},"title":"a"}],"theme":"noir"}');
    normalize(raw);
    mergeConfig(raw);
    mergeConfig(JSON.parse('{"generator":{"__proto__":{"polluted":1}},"keyfiles":{"__proto__":{"polluted":1}}}'));
    expect(({} as any).polluted).toBeUndefined();
  });
  it('mergeConfig rejects non-boolean security switches', () => {
    const m = mergeConfig({ captureProtection: 'false', lockOnSystemLock: 0, searchSecrets: 'yes' } as any);
    expect(m.captureProtection).toBe(true);
    expect(m.lockOnSystemLock).toBe(true);
    expect(m.searchSecrets).toBe(false);
    expect(mergeConfig({ captureProtection: false } as any).captureProtection).toBe(false);
  });
  it('csv: hostile headers, many columns, unterminated quotes, BOM', () => {
    const p = parseImport('﻿__proto__,constructor,password\nx,y,z\n');
    expect(p.headers[0]).toBe('__proto__');
    const { entries } = buildEntries(p, normalize({}), null);
    expect(entries[0].fields.map(f => f.label)).toEqual(['__proto__', 'constructor', 'Password']);
    expect(({} as any).x).toBeUndefined();
    const wide = parseCSV(','.repeat(200000) + 'a');
    expect(wide[0]).toHaveLength(200001);
    expect(parseCSV('a,"b\nc,d')).toEqual([['a', 'b\nc,d']]);
    expect(parseCSV('"' + '""'.repeat(50000) + '"')[0][0]).toHaveLength(50000);
  });
  it('markdown never emits attacker tags or attributes', () => {
    const h = renderMarkdown('[x](javascript:alert(1)) <img src=x onerror=alert(1)> `<script>` **"onmouseover=**');
    expect(h).not.toMatch(/<(img|script|a)\b/i);
    expect(h).not.toMatch(/href=/i);
  });
  it('strength score never exceeds crack-time bucket', () => {
    for (const pw of ['password', 'Tr0ub4dor&3', 'correct horse battery staple', 'k7#Rq!vZ2m@Lp9$wX4']) {
      const s = strength(pw);
      expect(s.score).toBeGreaterThanOrEqual(0);
      expect(s.score).toBeLessThanOrEqual(4);
    }
    expect(strength('password').score).toBe(0);
    expect(strength('k7#Rq!vZ2m@Lp9$wX4').score).toBe(4);
  });
});

describe('reuse inside one entry', () => {
  it('flags the same password used twice in one entry', () => {
    const e = ent({ fields: [pw('Same-Pass-91!x', 'Login password'), pw('Same-Pass-91!x', 'Transaction password')] });
    expect(health(vault([e])).reused.map(x => x.id)).toEqual([e.id]);
  });
  it('does not flag two different passwords in one entry, or one alone', () => {
    const e = ent({ fields: [pw('Alpha-Pass-91!x'), pw('Beta-Pass-92!y', 'Transaction password')] });
    expect(health(vault([e, ent({ fields: [pw('Gamma-77!z')] })])).reused).toEqual([]);
  });
  it('ignores PINs that repeat inside one entry', () => {
    const e = ent({ fields: [pw('4821', 'ATM PIN'), pw('4821', 'UPI PIN')] });
    expect(health(vault([e])).reused).toEqual([]);
  });
});

describe('withHistory password change date', () => {
  it('a new password equal to another (non-password) field value still counts as changed', () => {
    const p = normalize({ entries: [{ id: 'e', title: 'T', passwordChangedAt: 1, fields: [{ id: 'u', label: 'Username', value: 'Secret!Pass9', kind: 'text' }, { id: 'p', label: 'Password', value: 'old', kind: 'password' }] }] }).entries[0];
    const n = { ...p, fields: [p.fields[0], { ...p.fields[1], value: 'Secret!Pass9' }] };
    expect(withHistory(p, n).passwordChangedAt).toBeGreaterThan(1);
  });
});

describe('own CSV round trip keeps labels and logins exact', () => {
  it('a label containing ": " or a backslash comes back whole', () => {
    const d = vault([ent({ title: 'Q', fields: [{ id: 'a', label: 'Q: first pet', value: 'Rex: the dog', kind: 'text' }, { id: 'b', label: 'C:\\dir\\', value: 'v', kind: 'text' }, { id: 'c', label: 'x\\: y', value: 'w', kind: 'text' }] })]);
    const { entries } = buildEntries(parseImport(exportCSV(d)), vault([]), null);
    const f = entries[0].fields;
    expect(f.find(x => x.value === 'Rex: the dog')?.label).toBe('Q: first pet');
    expect(f.find(x => x.value === 'v')?.label).toBe('C:\\dir\\');
    expect(f.find(x => x.value === 'w')?.label).toBe('x\\: y');
  });
  it('older exports without escaping still import', () => {
    const csv = 'folder,title,type,username,email,password,url,notes,extra,tags,favorite\n,T,Login,,,,,,"PIN: 1234\nC:\\path: v",,\n';
    const { entries } = buildEntries(parseImport(csv), vault([]), null);
    expect(entries[0].fields.map(x => [x.label, x.value])).toEqual([['PIN', '1234'], ['C:\\path', 'v']]);
  });
  it('spaces around a username or email are kept', () => {
    const d = vault([ent({ title: 'S', fields: [{ id: 'u', label: 'Username', value: '  bob ', kind: 'text' }, { id: 'e', label: 'Email', value: ' a@x.test', kind: 'email' }, pw('FakePw9!')] })]);
    const { entries } = buildEntries(parseImport(exportCSV(d)), vault([]), null);
    expect(entries[0].fields.find(x => x.label === 'Username')?.value).toBe('  bob ');
    expect(entries[0].fields.find(x => x.label === 'Email')?.value).toBe(' a@x.test');
  });
});

describe('extra column escaping', () => {
  const oldCsv = (extra: string) => `${['folder', 'title', 'type', 'username', 'email', 'password', 'url', 'notes', 'extra', 'tags', 'favorite'].join(',')}\r\n,T,Login,,,,,,"${extra}",,\r\n`;
  const fieldsOf = (csv: string) => buildEntries(parseImport(csv), vault([]), null).entries[0].fields.map(f => [f.label, f.value]);
  it('round trips labels with backslashes, ": ", trailing ":" and unicode', () => {
    for (const label of ['a\\', 'C:\\path', 'x: y', 'x:', 'a\\: b', '\\\\', 'é😀 עברית', 'k\\\\: v']) {
      const d = vault([ent({ fields: [{ id: uid(), label, value: 'v: w\n  x', kind: 'text' }] })]);
      expect(fieldsOf(exportCSV(d))).toEqual([[label, 'v: w\n  x']]);
    }
  });
  it('reads exports made before escaping, including a label ending in a backslash', () => {
    expect(fieldsOf(oldCsv('C:\\path: v'))).toEqual([['C:\\path', 'v']]);
    expect(fieldsOf(oldCsv('dir\\: v'))).toEqual([['dir\\', 'v']]);
  });
  it('whitespace-only usernames add no field; spaces in real ones are kept', () => {
    const csv = 'name,url,username,password\r\nA,https://a.com,"  ",pw\r\nB,https://a.com," bob ",pw\r\n';
    const es = buildEntries(parseImport(csv), vault([]), null).entries;
    expect(es[0].fields.some(f => f.label === 'Username')).toBe(false);
    expect(es[1].fields.find(f => f.label === 'Username')?.value).toBe(' bob ');
  });
});
