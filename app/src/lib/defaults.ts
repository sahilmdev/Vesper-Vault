import type { AppConfig, GeneratorOptions, VaultData } from '../types';

export const DEFAULT_GENERATOR: GeneratorOptions = {
  mode: 'random',
  length: 24,
  upper: true,
  lower: true,
  digits: true,
  symbols: true,
  avoidAmbiguous: true,
  words: 5,
  separator: '-',
  capitalize: true,
  addNumber: true,
  pinLength: 6,
};

export const DEFAULT_CONFIG: AppConfig = {
  theme: 'noir',
  font: 'geist',
  monoFont: 'jetbrains',
  fontSize: 14,
  density: 'comfortable',
  reduceMotion: false,
  colorCodedPasswords: true,
  autoLockMinutes: 30,
  lockOnMinimize: false,
  lockOnSystemLock: true,
  clipboardClearSeconds: 30,
  captureProtection: true,
  closeToTray: true,
  startWithWindows: false,
  startMinimized: false,
  backupCount: 10,
  backupFolder: '',
  searchSecrets: false,
  rememberKeyfile: true,
  keyfiles: {},
  generator: DEFAULT_GENERATOR,
};

export function mergeConfig(c: Partial<AppConfig> | undefined): AppConfig {
  const obj = (x: unknown) => (x && typeof x === 'object' && !Array.isArray(x) ? (x as any) : {});
  const src = obj(c);
  const m = { ...DEFAULT_CONFIG, ...src } as AppConfig;
  m.generator = { ...DEFAULT_GENERATOR, ...obj(src.generator) };
  m.keyfiles = { ...obj(src.keyfiles) };
  // a hand-edited "false" string is truthy: never let it flip a security switch
  for (const k of Object.keys(DEFAULT_CONFIG) as (keyof AppConfig)[]) {
    if (typeof DEFAULT_CONFIG[k] === 'boolean' && typeof m[k] !== 'boolean') (m as any)[k] = DEFAULT_CONFIG[k];
  }
  if (m.recentVaults !== undefined) m.recentVaults = Array.isArray(m.recentVaults) ? m.recentVaults.filter(x => typeof x === 'string') : [];
  const num = (v: unknown, lo: number, hi: number, def: number) => {
    const n = Number(v);
    return v !== null && v !== '' && Number.isFinite(n) ? Math.min(hi, Math.max(lo, n)) : def;
  };
  m.fontSize = num(m.fontSize, 12, 20, 14);
  m.autoLockMinutes = num(m.autoLockMinutes, 0, 1440, DEFAULT_CONFIG.autoLockMinutes);
  m.clipboardClearSeconds = num(m.clipboardClearSeconds, 0, 3600, DEFAULT_CONFIG.clipboardClearSeconds);
  m.backupCount = num(m.backupCount, 0, 100, DEFAULT_CONFIG.backupCount);
  return m;
}

export const FOLDER_COLORS = ['#c96f4a', '#5c9a6b', '#3f7fcf', '#8a6fc9', '#c9a24a', '#4aa3a8', '#c94a6f', '#7d8590'];

export function emptyVault(): VaultData {
  const now = Date.now();
  return { version: 1, createdAt: now, folders: [], entries: [], settings: {}, audit: [{ at: now, type: 'created' }] };
}

export const FONTS: { id: AppConfig['font']; label: string; stack: string }[] = [
  { id: 'geist', label: 'Geist', stack: '"Geist Sans", "Segoe UI", system-ui, sans-serif' },
  { id: 'inter', label: 'Inter', stack: '"Inter", "Segoe UI", system-ui, sans-serif' },
  { id: 'manrope', label: 'Manrope', stack: '"Manrope", "Segoe UI", system-ui, sans-serif' },
  { id: 'plex', label: 'IBM Plex Sans', stack: '"IBM Plex Sans", "Segoe UI", system-ui, sans-serif' },
  { id: 'source-serif', label: 'Source Serif', stack: '"Source Serif 4", Georgia, serif' },
  { id: 'system', label: 'Windows default (Segoe UI)', stack: '"Segoe UI Variable Text", "Segoe UI", system-ui, sans-serif' },
];

export const MONO_FONTS: { id: AppConfig['monoFont']; label: string; stack: string }[] = [
  { id: 'jetbrains', label: 'JetBrains Mono', stack: '"JetBrains Mono", Consolas, monospace' },
  { id: 'geist-mono', label: 'Geist Mono', stack: '"Geist Mono", Consolas, monospace' },
  { id: 'plex-mono', label: 'IBM Plex Mono', stack: '"IBM Plex Mono", Consolas, monospace' },
];
