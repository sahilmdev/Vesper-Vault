import type { GeneratorOptions } from '../types';
import { pick, randomInt, shuffle } from './random';
import { WORDS } from './words';

const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const LOWER = 'abcdefghijklmnopqrstuvwxyz';
const DIGITS = '0123456789';
const SYMBOLS = '!@#$%^&*()-_=+[]{};:,.?/~';
// characters people genuinely confuse when reading or typing a password
const AMBIGUOUS = new Set('0Oo1lI|`\'"');

/** Clamp a possibly garbage numeric option into [lo, hi]. */
const clamp = (v: unknown, lo: number, hi: number, def: number) => {
  // Number(null) and Number('') are 0, which would silently mean "the minimum"
  const n = typeof v === 'number' || (typeof v === 'string' && v.trim()) ? Math.floor(Number(v)) : NaN;
  return Number.isFinite(n) ? Math.min(hi, Math.max(lo, n)) : def;
};

function strip(set: string, avoid: boolean) {
  return avoid ? [...set].filter(c => !AMBIGUOUS.has(c)).join('') : set;
}

export function charsets(o: GeneratorOptions): string[] {
  const sets: string[] = [];
  if (o.upper) sets.push(strip(UPPER, o.avoidAmbiguous));
  if (o.lower) sets.push(strip(LOWER, o.avoidAmbiguous));
  if (o.digits) sets.push(strip(DIGITS, o.avoidAmbiguous));
  if (o.symbols) sets.push(SYMBOLS);
  return sets.filter(s => s.length > 0);
}

/** Random password: at least one character from every enabled set, then filled and shuffled. */
export function randomPassword(o: GeneratorOptions): string {
  let sets = charsets(o);
  if (!sets.length) sets = [strip(LOWER, o.avoidAmbiguous)];
  const length = Math.max(clamp(o.length, 4, 128, 24), sets.length);
  const all = sets.join('');
  const out = sets.map(s => pick([...s]));
  while (out.length < length) out.push(all[randomInt(all.length)]);
  return shuffle(out).join('');
}

export function passphrase(o: GeneratorOptions): string {
  const n = clamp(o.words, 3, 12, 5);
  const words = Array.from({ length: n }, () => {
    const w = pick(WORDS);
    return o.capitalize ? w[0].toUpperCase() + w.slice(1) : w;
  });
  if (o.addNumber) {
    const i = randomInt(words.length);
    words[i] = words[i] + randomInt(100);
  }
  return words.join(o.separator ?? '-');
}

export function pin(o: GeneratorOptions): string {
  const n = clamp(o.pinLength, 4, 12, 6);
  return Array.from({ length: n }, () => String(randomInt(10))).join('');
}

export function generate(o: GeneratorOptions): string {
  return o.mode === 'passphrase' ? passphrase(o) : o.mode === 'pin' ? pin(o) : randomPassword(o);
}

/** Theoretical entropy in bits of what the generator produced (for the UI). */
export function entropyBits(o: GeneratorOptions): number {
  if (o.mode === 'pin') return Math.log2(10) * clamp(o.pinLength, 4, 12, 6);
  if (o.mode === 'passphrase') return Math.log2(WORDS.length) * clamp(o.words, 3, 12, 5) + (o.addNumber ? Math.log2(100) : 0);
  const sets = charsets(o);
  const pool = sets.join('').length || 26;
  return Math.log2(pool) * Math.max(clamp(o.length, 4, 128, 24), sets.length);
}
