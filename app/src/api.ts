// Bridge to the Rust backend. In the real app this calls Tauri commands. When the UI runs in a
// plain browser (design preview / development only) it falls back to an in-memory mock.
import type { AppInfo, UnlockResult } from './types';

export const isTauri = typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;

// loaded lazily so the mock never runs inside the desktop app
const mockInvoke = async (cmd: string, args: unknown) => (await import('./mock')).mockInvoke(cmd, args);
const mockDialog = async (kind: string, title: string, def?: string) => (await import('./mock')).mockDialog(kind, title, def);

async function call<T>(cmd: string, args: Record<string, unknown> = {}): Promise<T> {
  if (!isTauri) return mockInvoke(cmd, args) as Promise<T>;
  const { invoke } = await import('@tauri-apps/api/core');
  return invoke<T>(cmd, args);
}

/** Errors from Rust come as strings. "LOCKED:<secs>" = lockout, "<message>|<attemptsLeft>" = wrong credentials. */
export interface ParsedError { message: string; lockedSeconds?: number; attemptsLeft?: number }
export function parseError(e: unknown): ParsedError {
  const s = typeof e === 'string' ? e : e instanceof Error ? e.message : String(e);
  if (s.startsWith('LOCKED:')) return { message: 'Too many wrong attempts', lockedSeconds: Number(s.slice(7)) || 0 };
  const m = s.match(/^(.*)\|(\d+)$/);
  if (m) return { message: m[1], attemptsLeft: Number(m[2]) };
  return { message: s };
}

export const api = {
  appInfo: () => call<AppInfo>('app_info'),
  setConfig: (config: unknown) => call<void>('set_config', { config }),
  vaultExists: (path: string) => call<boolean>('vault_exists', { path }),
  createVault: (path: string, password: string, keyfile: string | null, initial: string) =>
    call<{ recoveryKey: string; path: string }>('create_vault', { path, password, keyfile, initial }),
  unlock: (path: string, password: string, keyfile: string | null) => call<UnlockResult>('unlock', { path, password, keyfile }),
  unlockRecovery: (path: string, recoveryKey: string, newPassword: string, newKeyfile: string | null) =>
    call<UnlockResult>('unlock_recovery', { path, recoveryKey, newPassword, newKeyfile }),
  quickUnlockPin: (pin: string) => call<UnlockResult>('quick_unlock_pin', { pin }),
  quickUnlockHello: () => call<UnlockResult>('quick_unlock_hello'),
  helloCheck: () => call<boolean>('hello_check'),
  lock: (full: boolean) => call<void>('lock', { full }),
  /** Resolves to a message if the vault was saved but its backups have a problem. */
  save: (data: string) => call<string | null>('save', { data }),
  verifyMaster: (password: string, keyfile: string | null) => call<boolean>('verify_master', { password, keyfile }),
  changePassword: (currentPassword: string, currentKeyfile: string | null, newPassword: string, newKeyfile: string | null) =>
    call<void>('change_password', { currentPassword, currentKeyfile, newPassword, newKeyfile }),
  regenerateRecovery: (password: string, keyfile: string | null) => call<string>('regenerate_recovery', { password, keyfile }),
  /** Puts the key from regenerateRecovery in force; until then the old one keeps working. */
  confirmRecovery: (key: string) => call<void>('confirm_recovery', { key }),
  vaultMeta: () => call<{ path: string; keyfile: boolean; created: number; size: number; backupDir: string }>('vault_meta'),
  hashPin: (pin: string) => call<string>('hash_pin', { pin }),
  generateKeyfile: (path: string) => call<void>('generate_keyfile', { path }),
  copySecret: (text: string, clearAfter: number) => call<void>('copy_secret', { text, clearAfter }),
  clearClipboard: () => call<void>('clear_clipboard'),
  exportEncrypted: (dest: string) => call<void>('export_encrypted', { dest }),
  writeTextFile: (path: string, contents: string) => call<void>('write_text_file', { path, contents }),
  readTextFile: (path: string) => call<string>('read_text_file', { path }),
  readFileBase64: (path: string) => call<{ name: string; size: number; data: string }>('read_file_base64', { path }),
  writeFileBase64: (path: string, data: string) => call<void>('write_file_base64', { path, data }),
  backupsInfo: () => call<{ dir: string; files: { name: string; path: string; size: number }[] }>('backups_info'),
  quit: () => call<void>('quit_app'),
  /** Tells Rust the user is active (resets its backstop auto-lock). */
  touch: () => call<void>('touch'),
  /** Tells Rust whether there are changes not yet in the vault file, so a quit from the tray asks first. */
  setUnsaved: (unsaved: boolean) => call<void>('set_unsaved', { unsaved }),
};

type Filter = { name: string; extensions: string[] };

// The dialogs are opened by Rust, which remembers the chosen path: its file commands only accept
// paths the user picked, so script in the window cannot read or write other files.
const pick = (kind: 'open' | 'save' | 'folder', title: string, defaultPath?: string, filters?: Filter[]) =>
  call<string | null>('pick_path', { kind, title, defaultPath: defaultPath ?? null, filters: filters ?? null });

export const dialogs = {
  async openFile(title: string, filters?: Filter[]): Promise<string | null> {
    if (!isTauri) return mockDialog('open', title);
    return pick('open', title, undefined, filters);
  },
  async openFolder(title: string): Promise<string | null> {
    if (!isTauri) return mockDialog('folder', title);
    return pick('folder', title);
  },
  async saveFile(title: string, defaultPath: string, filters?: Filter[]): Promise<string | null> {
    if (!isTauri) return mockDialog('save', title, defaultPath);
    return pick('save', title, defaultPath, filters);
  },
};

/** Opens a website saved in the vault in the user's normal browser. Only http(s) links are allowed,
 *  and Rust checks the link is stored in the open vault. */
export async function openUrl(url: string) {
  if (!/^https?:\/\//i.test(url)) return;
  if (!isTauri) { window.open(url, '_blank', 'noopener'); return; }
  await call<void>('open_link', { url });
}

export async function setAutostart(on: boolean) {
  if (!isTauri) return;
  const m = await import('@tauri-apps/plugin-autostart');
  if (on) await m.enable();
  else await m.disable();
}

export async function onBackendEvent(name: string, cb: (payload: unknown) => void): Promise<() => void> {
  if (!isTauri) return () => {};
  const { listen } = await import('@tauri-apps/api/event');
  return listen(name, e => cb(e.payload));
}
