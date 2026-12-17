import { zxcvbn, zxcvbnOptions } from '@zxcvbn-ts/core';
import * as common from '@zxcvbn-ts/language-common';
import * as en from '@zxcvbn-ts/language-en';

let ready = false;
function init() {
  if (ready) return;
  zxcvbnOptions.setOptions({
    translations: en.translations,
    graphs: common.adjacencyGraphs,
    dictionary: { ...common.dictionary, ...en.dictionary },
    // l33tMaxSubstitutions stays at its default: lowering it to save time rates "f007b411!2024" as not weak
  });
  ready = true;
}

export interface Strength {
  /** 0 (terrible) – 4 (excellent) */
  score: 0 | 1 | 2 | 3 | 4;
  label: string;
  crackTime: string;
  warning: string;
}

export const STRENGTH_LABELS = ['Very weak', 'Weak', 'Fair', 'Strong', 'Excellent'];

const cache = new Map<string, Strength>();

/** The cache keys are real passwords: call this when the vault locks. */
export const clearStrengthCache = () => cache.clear();

/** The score if this password was already judged; never does the slow work itself. */
export const peekStrength = (pw: string) => cache.get(pw);

/** Offline strength estimate (zxcvbn): dictionary words, patterns, keyboard walks, dates. */
export function strength(pw: string): Strength {
  if (!pw) return { score: 0, label: 'Empty', crackTime: '', warning: '' };
  const hit = cache.get(pw);
  if (hit) return hit;
  init();
  // Cost climbs steeply with length (repeats, 4@$ substitutions); 64 characters is plenty to judge by.
  const r = zxcvbn(pw.slice(0, 64));
  // Score from the same crack-time estimate we display, so label and time never contradict.
  const secs = Number(r.crackTimesSeconds.offlineSlowHashing1e4PerSecond);
  const byTime = secs < 3600 ? 0 : secs < 30 * 86400 ? 1 : secs < 10 * 31557600 ? 2 : secs < 1000 * 31557600 ? 3 : 4;
  const score = Math.min(r.score, byTime) as Strength['score'];
  const s: Strength = {
    score,
    label: STRENGTH_LABELS[score],
    crackTime: String(r.crackTimesDisplay.offlineSlowHashing1e4PerSecond),
    warning: r.feedback.warning || '',
  };
  // Must exceed the size of a big vault, or every health check would rescore everything.
  if (cache.size > 20000) cache.clear();
  cache.set(pw, s);
  return s;
}
