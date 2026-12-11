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

/** Offline strength estimate (zxcvbn): dictionary words, patterns, keyboard walks, dates. */
export function strength(pw: string): Strength {
  if (!pw) return { score: 0, label: 'Empty', crackTime: '', warning: '' };
  const hit = cache.get(pw);
  if (hit) return hit;
  init();
  const r = zxcvbn(pw.slice(0, 100));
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
  if (cache.size > 500) cache.clear();
  cache.set(pw, s);
  return s;
}
